"""Production operational telemetry, signal-safe shutdown, bounded queues, and crash state dumping.

Designed for zero hot-path overhead: snapshots, tracemalloc sampling, and emergency state dumps
run off the per-packet critical path (periodic ticks, shutdown, or panic handlers).
"""

from __future__ import annotations

from collections import deque
from datetime import datetime, timezone
import json
import os
import queue
import resource
import signal
import sys
import threading
import time
import traceback
import tracemalloc
from typing import Any, Callable, Sequence

from netsentinel.native_bridge import get_native_accelerator_info

DEFAULT_PACKET_QUEUE_MAXSIZE = 10_000
DEFAULT_CRASH_STATE_FILENAME = "netsentinel_crash_state.json"


def get_process_rss_mb() -> float:
    """Return current/peak process RSS in MiB cross-platform (macOS bytes, Linux /proc or KiB)."""
    if sys.platform.startswith("linux") and os.path.isfile("/proc/self/status"):
        try:
            with open("/proc/self/status", "r", encoding="utf-8") as f:
                for line in f:
                    if line.startswith("VmRSS:"):
                        parts = line.split()
                        if len(parts) >= 2:
                            return round(float(parts[1]) / 1024.0, 3)
        except (OSError, ValueError):
            pass

    usage = resource.getrusage(resource.RUSAGE_SELF)
    # macOS reports ru_maxrss in bytes; Linux/BSD report KiB
    if sys.platform == "darwin":
        return round(float(usage.ru_maxrss) / (1024.0 * 1024.0), 3)
    return round(float(usage.ru_maxrss) / 1024.0, 3)


def get_load_average() -> tuple[float, float, float] | None:
    """Return POSIX 1/5/15-min CPU load average when supported."""
    if hasattr(os, "getloadavg"):
        try:
            la = os.getloadavg()
            return (round(float(la[0]), 3), round(float(la[1]), 3), round(float(la[2]), 3))
        except OSError:
            return None
    return None


class BoundedPacketQueue:
    """Thread-safe bounded queue enforcing strict backpressure with drop telemetry counters."""

    def __init__(self, maxsize: int = DEFAULT_PACKET_QUEUE_MAXSIZE):
        if maxsize < 1:
            raise ValueError("maxsize must be >= 1")
        self.maxsize = int(maxsize)
        self._queue: queue.Queue = queue.Queue(maxsize=self.maxsize)
        self._lock = threading.Lock()
        self.enqueued_total = 0
        self.dropped_total = 0

    def put_nowait_safe(self, item: Any) -> bool:
        """Attempt non-blocking enqueue; drop cleanly with telemetry counter when full."""
        try:
            self._queue.put_nowait(item)
            with self._lock:
                self.enqueued_total += 1
            return True
        except queue.Full:
            with self._lock:
                self.dropped_total += 1
            return False

    def get(self, timeout: float = 0.1) -> Any:
        return self._queue.get(timeout=timeout)

    def get_nowait(self) -> Any:
        return self._queue.get_nowait()

    def task_done(self) -> None:
        self._queue.task_done()

    def qsize(self) -> int:
        return self._queue.qsize()

    def empty(self) -> bool:
        return self._queue.empty()

    def stats(self) -> dict[str, int]:
        with self._lock:
            return {
                "size": self._queue.qsize(),
                "maxsize": self.maxsize,
                "enqueued_total": self.enqueued_total,
                "dropped_total": self.dropped_total,
            }


class ResourceMonitor:
    """Tracks process RSS, tracemalloc heap, threads, CPU load, queue depths, and event latency."""

    def __init__(self, *, latency_window: int = 4096, enable_tracemalloc: bool = False):
        self._latency_ms: deque[float] = deque(maxlen=max(64, int(latency_window)))
        self._lock = threading.Lock()
        self._started_ts = time.time()
        self._owns_tracemalloc = False
        if enable_tracemalloc and not tracemalloc.is_tracing():
            tracemalloc.start()
            self._owns_tracemalloc = True

    def stop_tracemalloc_if_owned(self) -> None:
        if self._owns_tracemalloc and tracemalloc.is_tracing():
            tracemalloc.stop()
            self._owns_tracemalloc = False

    def record_latency_ms(self, elapsed_ms: float) -> None:
        if elapsed_ms >= 0.0:
            with self._lock:
                self._latency_ms.append(float(elapsed_ms))

    def latency_percentiles(self) -> dict[str, float]:
        with self._lock:
            samples = sorted(self._latency_ms)
        if not samples:
            return {"count": 0, "p50_ms": 0.0, "p90_ms": 0.0, "p99_ms": 0.0, "mean_ms": 0.0}
        n = len(samples)

        def _pct(p: float) -> float:
            idx = min(n - 1, max(0, int(round((p / 100.0) * (n - 1)))))
            return round(samples[idx], 4)

        return {
            "count": n,
            "p50_ms": _pct(50.0),
            "p90_ms": _pct(90.0),
            "p99_ms": _pct(99.0),
            "mean_ms": round(sum(samples) / float(n), 4),
        }

    def heap_mb(self) -> tuple[float | None, float | None]:
        if not tracemalloc.is_tracing():
            return None, None
        cur, peak = tracemalloc.get_traced_memory()
        return round(cur / (1024.0 * 1024.0), 4), round(peak / (1024.0 * 1024.0), 4)

    def snapshot(
        self,
        *,
        queues: dict[str, int] | None = None,
        counters: dict[str, int] | None = None,
        accelerator_backend: str | None = None,
        native_core: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        heap_cur, heap_peak = self.heap_mb()
        times = os.times()
        accel_info = get_native_accelerator_info()
        backend_name = accelerator_backend or str(accel_info["accelerator_backend"])
        native_payload = dict(native_core) if native_core is not None else dict(accel_info)
        return {
            "timestamp_utc": datetime.now(timezone.utc).isoformat(),
            "uptime_sec": round(max(0.0, time.time() - self._started_ts), 2),
            "rss_mb": get_process_rss_mb(),
            "heap_current_mb": heap_cur,
            "heap_peak_mb": heap_peak,
            "thread_count": threading.active_count(),
            "load_avg": get_load_average(),
            "process_cpu_sec": round(float(times.user + times.system), 3),
            "accelerator_backend": backend_name,
            "native_core": native_payload,
            "queues": dict(queues or {}),
            "counters": dict(counters or {}),
            "latency": self.latency_percentiles(),
        }


def dump_emergency_state(
    path: str,
    *,
    reason: str,
    metrics: dict[str, Any] | None = None,
    active_ips_blocks: dict[str, Any] | None = None,
    recent_alerts: Sequence[dict[str, Any]] = (),
    exc: BaseException | None = None,
) -> str | None:
    """Atomically write crash/shutdown diagnostic snapshot with metrics, active blocks, and last 100 alerts."""
    signatures = []
    for alert in list(recent_alerts)[-100:]:
        if not isinstance(alert, dict):
            continue
        signatures.append({
            "timestamp": alert.get("timestamp"),
            "severity": alert.get("severity"),
            "mitre": alert.get("mitre"),
            "source": alert.get("source"),
            "action": alert.get("action"),
            "reason": str(alert.get("reason") or "")[:240],
        })

    exc_info = None
    if exc is not None:
        exc_info = {
            "type": type(exc).__name__,
            "message": str(exc),
            "traceback": "".join(traceback.format_exception(type(exc), exc, exc.__traceback__))[-2000:],
        }

    payload = {
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "pid": os.getpid(),
        "reason": reason,
        "exception": exc_info,
        "metrics": metrics or {},
        "active_ips_blocks": dict(active_ips_blocks or {}),
        "last_alert_count": len(signatures),
        "last_alert_signatures": signatures,
    }

    try:
        out_abs = os.path.abspath(path)
        os.makedirs(os.path.dirname(out_abs) or ".", exist_ok=True)
        tmp_path = f"{out_abs}.tmp.{os.getpid()}"
        with open(tmp_path, "w", encoding="utf-8") as f:
            json.dump(payload, f, indent=2)
        os.replace(tmp_path, out_abs)
        return out_abs
    except OSError:
        return None


def cleanup_stale_lock_files(paths: Sequence[str]) -> list[str]:
    """Safely remove lock files owned by this shutdown sequence without crashing on missing files."""
    removed: list[str] = []
    for p in paths:
        if not p:
            continue
        try:
            if os.path.isfile(p):
                os.unlink(p)
                removed.append(p)
        except OSError:
            pass
    return removed


class GracefulShutdownManager:
    """Thread-safe, signal-safe shutdown coordinator for SIGINT, SIGTERM, and SIGHUP."""

    def __init__(self, stop_event: threading.Event | None = None):
        self.stop_event = stop_event if stop_event is not None else threading.Event()
        self._lock = threading.Lock()
        self._callbacks: list[Callable[[str], None]] = []
        self._lock_files: list[str] = []
        self._executed = False
        self.last_signal: int | None = None
        self.last_reason: str | None = None

    def register_cleanup(self, fn: Callable[[str], None]) -> None:
        with self._lock:
            self._callbacks.append(fn)

    def register_lock_file(self, path: str) -> None:
        if path:
            with self._lock:
                self._lock_files.append(path)

    def _signal_handler(self, signum: int, _frame: Any) -> None:
        self.last_signal = signum
        try:
            sig_name = signal.Signals(signum).name
        except ValueError:
            sig_name = f"SIG{signum}"
        self.last_reason = f"signal:{sig_name}"
        self.stop_event.set()

    def install(self) -> list[int]:
        """Install signal handlers safely when invoked on the main thread."""
        if threading.current_thread() is not threading.main_thread():
            return []
        installed: list[int] = []
        for sig_name in ("SIGINT", "SIGTERM", "SIGHUP"):
            sig = getattr(signal, sig_name, None)
            if sig is not None:
                signal.signal(sig, self._signal_handler)
                installed.append(int(sig))
        return installed

    def run_cleanup(self, reason: str | None = None) -> None:
        """Execute all registered cleanup hooks once (idempotent) and remove tracked lock files."""
        with self._lock:
            if self._executed:
                return
            self._executed = True
            callbacks = list(self._callbacks)
            lock_files = list(self._lock_files)
            eff_reason = reason or self.last_reason or "normal_shutdown"

        self.stop_event.set()
        for fn in callbacks:
            try:
                fn(eff_reason)
            except Exception:
                pass
        cleanup_stale_lock_files(lock_files)
