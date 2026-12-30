"""Zero-copy ctypes FFI bridge for NetSentinel's native C++20 hot-path core (`libnetsentinel_core`).

Automatically discovers and loads `native/libnetsentinel_core.{dylib,so}` when compiled,
releasing Python's GIL on contiguous NumPy batch ingestion, and transparently falls back to
an exact-parity pure-Python reference engine when the shared library is unavailable or when
`backend="python"` is explicitly requested.
"""

from __future__ import annotations

import argparse
from collections import Counter, OrderedDict
import ctypes
from dataclasses import dataclass, field
import json
import math
import os
from pathlib import Path
import socket
import struct
import subprocess
import sys
from typing import Any, Sequence

import numpy as np

CORE_ABI_VERSION = 1
NUM_FEATURES = 8

PROTO_ICMP = 1
PROTO_TCP = 6
PROTO_UDP = 17

TCP_FIN = 0x01
TCP_SYN = 0x02
TCP_RST = 0x04
TCP_PSH = 0x08
TCP_ACK = 0x10
TCP_URG = 0x20

FLAG_NONE = 0
FLAG_PORT_SWEEP = 1 << 0
FLAG_SYN_FLOOD = 1 << 1
FLAG_DIST_SLOW_SCAN = 1 << 2

FEATURE_NAMES: tuple[str, ...] = (
    "pkt_rate",
    "byte_rate",
    "syn_ratio",
    "unique_dst_ports",
    "unique_dst_ips",
    "mean_pkt_size",
    "iat_mean",
    "iat_std",
)


class NSEvent(ctypes.Structure):
    """Exact 32-byte C-ABI match for `ns_event_t`."""

    _fields_ = [
        ("timestamp", ctypes.c_double),
        ("src_ip", ctypes.c_uint32),
        ("dst_ip", ctypes.c_uint32),
        ("src_port", ctypes.c_uint16),
        ("dst_port", ctypes.c_uint16),
        ("pkt_len", ctypes.c_uint32),
        ("proto", ctypes.c_uint8),
        ("tcp_flags", ctypes.c_uint8),
        ("reserved", ctypes.c_uint16),
        ("flow_hash", ctypes.c_uint32),
    ]


class NSConfig(ctypes.Structure):
    """Exact C-ABI match for `ns_config_t`."""

    _fields_ = [
        ("max_sources", ctypes.c_uint32),
        ("max_ports_per_src", ctypes.c_uint32),
        ("max_dst_ips_per_src", ctypes.c_uint32),
        ("max_targets", ctypes.c_uint32),
        ("max_dist_pairs_per_target", ctypes.c_uint32),
        ("port_sweep_threshold", ctypes.c_uint32),
        ("syn_flood_threshold", ctypes.c_uint32),
        ("dist_min_sources", ctypes.c_uint32),
        ("dist_min_unique_ports", ctypes.c_uint32),
        ("dist_max_pkt_size", ctypes.c_uint32),
        ("window_sec", ctypes.c_double),
        ("syn_window_sec", ctypes.c_double),
        ("dist_window_sec", ctypes.c_double),
        ("alert_cooldown_sec", ctypes.c_double),
    ]


class NSEngineStats(ctypes.Structure):
    """Exact C-ABI match for `ns_engine_stats_t`."""

    _fields_ = [
        ("events_processed", ctypes.c_uint64),
        ("port_sweep_alerts", ctypes.c_uint64),
        ("syn_flood_alerts", ctypes.c_uint64),
        ("dist_slow_scan_alerts", ctypes.c_uint64),
        ("source_evictions", ctypes.c_uint64),
        ("target_evictions", ctypes.c_uint64),
        ("active_sources", ctypes.c_uint32),
        ("active_targets", ctypes.c_uint32),
        ("max_sources_cap", ctypes.c_uint32),
        ("max_targets_cap", ctypes.c_uint32),
    ]


EVENT_DTYPE = np.dtype(
    [
        ("timestamp", np.float64),
        ("src_ip", np.uint32),
        ("dst_ip", np.uint32),
        ("src_port", np.uint16),
        ("dst_port", np.uint16),
        ("pkt_len", np.uint32),
        ("proto", np.uint8),
        ("tcp_flags", np.uint8),
        ("reserved", np.uint16),
        ("flow_hash", np.uint32),
    ],
    align=True,
)

if ctypes.sizeof(NSEvent) != 32 or EVENT_DTYPE.itemsize != 32:  # pragma: no cover
    raise RuntimeError(f"ABI mismatch: NSEvent={ctypes.sizeof(NSEvent)}, EVENT_DTYPE={EVENT_DTYPE.itemsize}")


def ipv4_to_u32(ip: str | int) -> int:
    """Convert dotted-quad IPv4 string or integer into unsigned 32-bit integer (0 on invalid IPv4)."""
    if isinstance(ip, int):
        return int(ip) & 0xFFFFFFFF
    if not ip:
        return 0
    try:
        return struct.unpack("!I", socket.inet_aton(str(ip)))[0]
    except OSError:
        return 0


def _native_lib_filename() -> str:
    return "libnetsentinel_core.dylib" if sys.platform == "darwin" else "libnetsentinel_core.so"


def _candidate_lib_paths(explicit_path: str | Path | None = None) -> list[Path]:
    lib_name = _native_lib_filename()
    pkg_dir = Path(__file__).resolve().parent
    repo_root = pkg_dir.parent
    candidates: list[Path] = []
    if explicit_path:
        candidates.append(Path(explicit_path))
    env_path = os.environ.get("NETSENTINEL_NATIVE_LIB", "").strip()
    if env_path:
        candidates.append(Path(env_path))
    candidates.extend(
        [
            repo_root / "native" / lib_name,
            pkg_dir / lib_name,
            Path.cwd() / "native" / lib_name,
        ]
    )
    return candidates


def _configure_cdll(lib: ctypes.CDLL) -> ctypes.CDLL:
    lib.ns_abi_version.argtypes = []
    lib.ns_abi_version.restype = ctypes.c_uint32

    lib.ns_default_config.argtypes = []
    lib.ns_default_config.restype = NSConfig

    lib.ns_engine_create.argtypes = [ctypes.POINTER(NSConfig)]
    lib.ns_engine_create.restype = ctypes.c_void_p

    lib.ns_engine_destroy.argtypes = [ctypes.c_void_p]
    lib.ns_engine_destroy.restype = None

    lib.ns_engine_reset.argtypes = [ctypes.c_void_p]
    lib.ns_engine_reset.restype = None

    lib.ns_ingest_event.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(NSEvent),
        ctypes.POINTER(ctypes.c_uint32),
    ]
    lib.ns_ingest_event.restype = ctypes.c_int

    lib.ns_ingest_event_ex.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(NSEvent),
        ctypes.POINTER(ctypes.c_uint32),
        ctypes.POINTER(ctypes.c_double),
    ]
    lib.ns_ingest_event_ex.restype = ctypes.c_int

    lib.ns_ingest_batch.argtypes = [
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_size_t,
        ctypes.c_void_p,
        ctypes.c_void_p,
    ]
    lib.ns_ingest_batch.restype = ctypes.c_int

    lib.ns_engine_get_stats.argtypes = [ctypes.c_void_p, ctypes.POINTER(NSEngineStats)]
    lib.ns_engine_get_stats.restype = ctypes.c_int

    lib.ns_shannon_entropy.argtypes = [ctypes.c_char_p, ctypes.c_size_t]
    lib.ns_shannon_entropy.restype = ctypes.c_double

    lib.ns_shannon_entropy_batch.argtypes = [
        ctypes.POINTER(ctypes.c_char_p),
        ctypes.POINTER(ctypes.c_size_t),
        ctypes.c_size_t,
        ctypes.POINTER(ctypes.c_double),
    ]
    lib.ns_shannon_entropy_batch.restype = ctypes.c_int

    lib.ns_is_tls_client_hello.argtypes = [ctypes.c_char_p, ctypes.c_size_t]
    lib.ns_is_tls_client_hello.restype = ctypes.c_int
    return lib


_CACHED_LIB: ctypes.CDLL | None = None
_CACHED_LIB_PATH: Path | None = None
_CACHED_LIB_CHECKED = False


def load_native_library(
    explicit_path: str | Path | None = None,
    *,
    use_cache: bool = True,
) -> tuple[ctypes.CDLL | None, Path | None]:
    """Load and ABI-verify `libnetsentinel_core`, returning `(None, None)` when absent."""
    global _CACHED_LIB, _CACHED_LIB_PATH, _CACHED_LIB_CHECKED

    if use_cache and explicit_path is None and _CACHED_LIB_CHECKED:
        return _CACHED_LIB, _CACHED_LIB_PATH

    loaded: ctypes.CDLL | None = None
    loaded_path: Path | None = None
    for candidate in _candidate_lib_paths(explicit_path):
        if candidate.is_file():
            try:
                lib = _configure_cdll(ctypes.CDLL(str(candidate)))
                if int(lib.ns_abi_version()) == CORE_ABI_VERSION:
                    loaded = lib
                    loaded_path = candidate.resolve()
                    break
            except OSError:
                continue

    if use_cache and explicit_path is None:
        _CACHED_LIB = loaded
        _CACHED_LIB_PATH = loaded_path
        _CACHED_LIB_CHECKED = True

    return loaded, loaded_path


def reset_native_library_cache() -> None:
    """Reset module-level CDLL cache (useful after building or in tests)."""
    global _CACHED_LIB, _CACHED_LIB_PATH, _CACHED_LIB_CHECKED
    _CACHED_LIB = None
    _CACHED_LIB_PATH = None
    _CACHED_LIB_CHECKED = False


def build_native_library(
    native_dir: str | Path | None = None,
    *,
    run_asan: bool = False,
) -> Path:
    """Compile `libnetsentinel_core` via safe list-arg `make -C native` (zero `shell=True`)."""
    target_dir = Path(native_dir) if native_dir else (Path(__file__).resolve().parent.parent / "native")
    if not (target_dir / "Makefile").is_file():
        raise FileNotFoundError(f"Native Makefile not found in {target_dir}")

    subprocess.run(["make", "-C", str(target_dir)], check=True)
    if run_asan:
        subprocess.run(["make", "-C", str(target_dir), "test-asan"], check=True)

    reset_native_library_cache()
    out_path = target_dir / _native_lib_filename()
    if not out_path.is_file():  # pragma: no cover
        raise RuntimeError(f"Expected compiled shared library missing: {out_path}")
    return out_path.resolve()


def _py_shannon_entropy(data: bytes | bytearray | memoryview | str) -> float:
    if not data:
        return 0.0
    if isinstance(data, str):
        raw: bytes | Sequence[Any] = data.encode("utf-8") if data.isascii() else data
    else:
        raw = bytes(data)
    length = len(raw)
    if length == 0:
        return 0.0
    counts = Counter(raw)
    inv_len = 1.0 / float(length)
    ent = 0.0
    for c in counts.values():
        p = c * inv_len
        ent -= p * math.log2(p)
    return 0.0 if ent <= 0.0 else ent


def _py_is_tls_client_hello(data: bytes | bytearray | memoryview | None) -> bool:
    if not data or len(data) < 44:
        return False
    return data[0] == 0x16 and data[1] == 0x03 and data[2] <= 0x04 and data[5] == 0x01


def fast_shannon_entropy(data: bytes | bytearray | memoryview | str) -> float:
    """Compute Shannon entropy using C++20 when loaded (exact parity with pure-Python fallback)."""
    if not data:
        return 0.0
    if isinstance(data, str):
        if not data.isascii():
            return _py_shannon_entropy(data)
        raw = data.encode("ascii")
    elif isinstance(data, bytes):
        raw = data
    else:
        raw = bytes(data)
    lib, _ = load_native_library()
    if lib is not None:
        return float(lib.ns_shannon_entropy(raw, len(raw)))
    return _py_shannon_entropy(raw)


def fast_is_tls_client_hello(data: bytes | bytearray | memoryview | None) -> bool:
    """Fast TLS ClientHello record+handshake prefilter with automatic C++20/Python dispatch."""
    if not data or len(data) < 44:
        return False
    lib, _ = load_native_library()
    if lib is not None:
        raw = data if isinstance(data, bytes) else bytes(data)
        return bool(lib.ns_is_tls_client_hello(raw, len(raw)))
    return _py_is_tls_client_hello(data)


@dataclass
class _PySourceState:
    win_start_ts: float
    syn_win_start_ts: float
    win_pkts: int = 0
    win_bytes: int = 0
    win_syns: int = 0
    syn_win_count: int = 0
    has_last_ts: bool = False
    last_ts: float = 0.0
    iat_count: int = 0
    iat_mean: float = 0.0
    iat_m2: float = 0.0
    last_sweep_alert_ts: float = -1.0
    last_syn_alert_ts: float = -1.0
    dst_ports: set[int] = field(default_factory=set)
    dst_ips: set[int] = field(default_factory=set)


@dataclass
class _PyTargetState:
    win_start_ts: float
    last_alert_ts: float = -1.0
    src_port_pairs: set[tuple[int, int]] = field(default_factory=set)
    unique_sources: set[int] = field(default_factory=set)
    unique_ports: set[int] = field(default_factory=set)


class _PythonCoreBackend:
    """Exact-parity pure-Python reference engine mirroring `native/netsentinel_core.cpp`."""

    def __init__(self, cfg: NSConfig):
        self.cfg = cfg
        self.sources: OrderedDict[int, _PySourceState] = OrderedDict()
        self.targets: OrderedDict[int, _PyTargetState] = OrderedDict()
        self.events_processed = 0
        self.port_sweep_alerts = 0
        self.syn_flood_alerts = 0
        self.dist_slow_scan_alerts = 0
        self.source_evictions = 0
        self.target_evictions = 0

    def reset(self) -> None:
        self.sources.clear()
        self.targets.clear()
        self.events_processed = 0
        self.port_sweep_alerts = 0
        self.syn_flood_alerts = 0
        self.dist_slow_scan_alerts = 0
        self.source_evictions = 0
        self.target_evictions = 0

    def _get_or_create_source(self, src_ip: int, ts: float) -> _PySourceState:
        state = self.sources.get(src_ip)
        if state is not None:
            self.sources.move_to_end(src_ip, last=False)
            if (ts - state.win_start_ts) >= self.cfg.window_sec or ts < (state.win_start_ts - self.cfg.window_sec):
                state.win_start_ts = ts
                state.win_pkts = 0
                state.win_bytes = 0
                state.win_syns = 0
                state.has_last_ts = False
                state.last_ts = ts
                state.iat_count = 0
                state.iat_mean = 0.0
                state.iat_m2 = 0.0
                state.dst_ports.clear()
                state.dst_ips.clear()
            if (ts - state.syn_win_start_ts) >= self.cfg.syn_window_sec or ts < (
                state.syn_win_start_ts - self.cfg.syn_window_sec
            ):
                state.syn_win_start_ts = ts
                state.syn_win_count = 0
            return state

        if len(self.sources) >= self.cfg.max_sources:
            self.sources.popitem(last=True)
            self.source_evictions += 1

        state = _PySourceState(win_start_ts=ts, syn_win_start_ts=ts, last_ts=ts)
        self.sources[src_ip] = state
        self.sources.move_to_end(src_ip, last=False)
        return state

    def _get_or_create_target(self, dst_ip: int, ts: float) -> _PyTargetState:
        state = self.targets.get(dst_ip)
        if state is not None:
            self.targets.move_to_end(dst_ip, last=False)
            if (ts - state.win_start_ts) >= self.cfg.dist_window_sec or ts < (
                state.win_start_ts - self.cfg.dist_window_sec
            ):
                state.win_start_ts = ts
                state.src_port_pairs.clear()
                state.unique_sources.clear()
                state.unique_ports.clear()
            return state

        if len(self.targets) >= self.cfg.max_targets:
            self.targets.popitem(last=True)
            self.target_evictions += 1

        state = _PyTargetState(win_start_ts=ts)
        self.targets[dst_ip] = state
        self.targets.move_to_end(dst_ip, last=False)
        return state

    def process_one(
        self,
        timestamp: float,
        src_ip: int,
        dst_ip: int,
        dst_port: int,
        pkt_len: int,
        proto: int,
        tcp_flags: int,
        return_features: bool,
    ) -> tuple[int, tuple[float, ...] | None]:
        ts = float(timestamp)
        if not math.isfinite(ts):
            raise ValueError("Event timestamp must be finite")

        flags = FLAG_NONE
        is_tcp = proto == PROTO_TCP
        is_syn_only = is_tcp and bool(tcp_flags & TCP_SYN) and not bool(tcp_flags & TCP_ACK)
        is_scan_flag = is_tcp and bool(tcp_flags & (TCP_SYN | TCP_FIN)) and not bool(tcp_flags & TCP_ACK)

        src = self._get_or_create_source(src_ip, ts)
        if src.has_last_ts:
            dt = (ts - src.last_ts) if ts >= src.last_ts else 0.0
            src.iat_count += 1
            delta = dt - src.iat_mean
            src.iat_mean += delta / float(src.iat_count)
            delta2 = dt - src.iat_mean
            src.iat_m2 += delta * delta2
        src.last_ts = ts
        src.has_last_ts = True

        src.win_pkts += 1
        src.win_bytes += int(pkt_len)
        if is_syn_only:
            src.win_syns += 1
            src.syn_win_count += 1

        if dst_port not in src.dst_ports and len(src.dst_ports) < self.cfg.max_ports_per_src:
            src.dst_ports.add(dst_port)
        if dst_ip not in src.dst_ips and len(src.dst_ips) < self.cfg.max_dst_ips_per_src:
            src.dst_ips.add(dst_ip)

        if is_scan_flag and len(src.dst_ports) >= self.cfg.port_sweep_threshold:
            if src.last_sweep_alert_ts < 0.0 or (ts - src.last_sweep_alert_ts) >= self.cfg.alert_cooldown_sec:
                src.last_sweep_alert_ts = ts
                flags |= FLAG_PORT_SWEEP
                self.port_sweep_alerts += 1

        if is_syn_only and src.syn_win_count >= self.cfg.syn_flood_threshold:
            if src.last_syn_alert_ts < 0.0 or (ts - src.last_syn_alert_ts) >= self.cfg.alert_cooldown_sec:
                src.last_syn_alert_ts = ts
                flags |= FLAG_SYN_FLOOD
                self.syn_flood_alerts += 1

        if is_syn_only and pkt_len <= self.cfg.dist_max_pkt_size:
            tgt = self._get_or_create_target(dst_ip, ts)
            pair = (src_ip, dst_port)
            if pair not in tgt.src_port_pairs and len(tgt.src_port_pairs) < self.cfg.max_dist_pairs_per_target:
                tgt.src_port_pairs.add(pair)
                if len(tgt.unique_sources) < self.cfg.max_dist_pairs_per_target:
                    tgt.unique_sources.add(src_ip)
                if len(tgt.unique_ports) < self.cfg.max_dist_pairs_per_target:
                    tgt.unique_ports.add(dst_port)
            if (
                len(tgt.unique_sources) >= self.cfg.dist_min_sources
                and len(tgt.unique_ports) >= self.cfg.dist_min_unique_ports
            ):
                if tgt.last_alert_ts < 0.0 or (ts - tgt.last_alert_ts) >= self.cfg.alert_cooldown_sec:
                    tgt.last_alert_ts = ts
                    flags |= FLAG_DIST_SLOW_SCAN
                    self.dist_slow_scan_alerts += 1

        self.events_processed += 1

        if not return_features:
            return flags, None

        span = ts - src.win_start_ts
        elapsed = span if span >= 1e-3 else 1.0
        pkts_d = float(src.win_pkts)
        bytes_d = float(src.win_bytes)
        iat_var = max(0.0, src.iat_m2 / float(src.iat_count)) if src.iat_count >= 2 else 0.0
        feats = (
            pkts_d / elapsed,
            bytes_d / elapsed,
            float(src.win_syns) / pkts_d,
            float(len(src.dst_ports)),
            float(len(src.dst_ips)),
            bytes_d / pkts_d,
            src.iat_mean,
            math.sqrt(iat_var),
        )
        return flags, feats

    def stats(self) -> dict[str, Any]:
        return {
            "events_processed": self.events_processed,
            "port_sweep_alerts": self.port_sweep_alerts,
            "syn_flood_alerts": self.syn_flood_alerts,
            "dist_slow_scan_alerts": self.dist_slow_scan_alerts,
            "source_evictions": self.source_evictions,
            "target_evictions": self.target_evictions,
            "active_sources": len(self.sources),
            "active_targets": len(self.targets),
            "max_sources_cap": int(self.cfg.max_sources),
            "max_targets_cap": int(self.cfg.max_targets),
        }


class NativeCoreEngine:
    """High-speed C++20 hot-path detector & feature extractor with automatic pure-Python fallback."""

    def __init__(
        self,
        backend: str = "auto",
        max_sources: int = 4096,
        max_targets: int = 1024,
        *,
        max_ports_per_src: int = 256,
        max_dst_ips_per_src: int = 256,
        max_dist_pairs_per_target: int = 512,
        port_sweep_threshold: int = 15,
        syn_flood_threshold: int = 100,
        dist_min_sources: int = 3,
        dist_min_unique_ports: int = 20,
        dist_max_pkt_size: int = 120,
        window_sec: float = 10.0,
        syn_window_sec: float = 5.0,
        dist_window_sec: float = 180.0,
        alert_cooldown_sec: float = 30.0,
        lib_path: str | Path | None = None,
    ):
        mode = str(backend).strip().lower()
        if mode not in ("auto", "cpp", "cpp20", "python"):
            raise ValueError(f"Unsupported backend '{backend}'; expected 'auto', 'cpp', or 'python'")

        self._config = NSConfig(
            max_sources=max(1, int(max_sources)),
            max_ports_per_src=max(1, int(max_ports_per_src)),
            max_dst_ips_per_src=max(1, int(max_dst_ips_per_src)),
            max_targets=max(1, int(max_targets)),
            max_dist_pairs_per_target=max(1, int(max_dist_pairs_per_target)),
            port_sweep_threshold=max(1, int(port_sweep_threshold)),
            syn_flood_threshold=max(1, int(syn_flood_threshold)),
            dist_min_sources=max(1, int(dist_min_sources)),
            dist_min_unique_ports=max(1, int(dist_min_unique_ports)),
            dist_max_pkt_size=max(1, int(dist_max_pkt_size)),
            window_sec=float(window_sec),
            syn_window_sec=float(syn_window_sec),
            dist_window_sec=float(dist_window_sec),
            alert_cooldown_sec=max(0.0, float(alert_cooldown_sec)),
        )

        self._lib: ctypes.CDLL | None = None
        self._handle: int | None = None
        self._py: _PythonCoreBackend | None = None
        self.lib_path: str | None = None
        self.backend: str = "python"
        self._closed = False

        if mode in ("auto", "cpp", "cpp20"):
            lib, resolved = load_native_library(explicit_path=lib_path, use_cache=(lib_path is None))
            if lib is not None:
                handle = lib.ns_engine_create(ctypes.byref(self._config))
                if handle:
                    self._lib = lib
                    self._handle = int(handle)
                    self.lib_path = str(resolved) if resolved else None
                    self.backend = "cpp20"
            if self.backend != "cpp20" and mode in ("cpp", "cpp20"):
                raise RuntimeError(
                    f"Native C++20 library '{_native_lib_filename()}' could not be loaded. "
                    "Build it via `make -C native` or `python -m netsentinel.native_bridge --build`."
                )

        if self.backend == "python":
            self._py = _PythonCoreBackend(self._config)

        # Reusable C buffers for low-overhead single-event calls
        self._ev_buf = NSEvent()
        self._flag_buf = ctypes.c_uint32(0)
        self._feat_buf = (ctypes.c_double * NUM_FEATURES)()

    def __enter__(self) -> NativeCoreEngine:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        if self._lib is not None and self._handle:
            self._lib.ns_engine_destroy(ctypes.c_void_p(self._handle))
            self._handle = None

    def __del__(self) -> None:
        try:
            self.close()
        except Exception:
            pass

    def _ensure_open(self) -> None:
        if self._closed:
            raise RuntimeError("NativeCoreEngine handle is closed")

    def reset(self) -> None:
        self._ensure_open()
        if self._lib is not None and self._handle:
            self._lib.ns_engine_reset(ctypes.c_void_p(self._handle))
        elif self._py is not None:
            self._py.reset()

    def ingest_event(
        self,
        timestamp: float,
        src_ip: str | int,
        dst_ip: str | int,
        src_port: int,
        dst_port: int,
        pkt_len: int,
        proto: int = PROTO_TCP,
        tcp_flags: int = 0,
        *,
        return_features: bool = False,
    ) -> int | tuple[int, tuple[float, ...]]:
        """Ingest a single event, returning alert flags (or `(flags, 8-feature tuple)`)."""
        self._ensure_open()
        src_u32 = ipv4_to_u32(src_ip)
        dst_u32 = ipv4_to_u32(dst_ip)
        sport = int(src_port) & 0xFFFF
        dport = int(dst_port) & 0xFFFF
        plen = max(0, int(pkt_len)) & 0xFFFFFFFF
        proto_u8 = int(proto) & 0xFF
        tflags_u8 = int(tcp_flags) & 0xFF

        if self._lib is not None and self._handle:
            ev = self._ev_buf
            ev.timestamp = float(timestamp)
            ev.src_ip = src_u32
            ev.dst_ip = dst_u32
            ev.src_port = sport
            ev.dst_port = dport
            ev.pkt_len = plen
            ev.proto = proto_u8
            ev.tcp_flags = tflags_u8
            ev.reserved = 0
            ev.flow_hash = 0
            if return_features:
                rc = self._lib.ns_ingest_event_ex(
                    ctypes.c_void_p(self._handle),
                    ctypes.byref(ev),
                    ctypes.byref(self._flag_buf),
                    self._feat_buf,
                )
                if rc != 0:
                    raise ValueError(f"Native ingest_event failed (rc={rc})")
                return int(self._flag_buf.value), tuple(float(self._feat_buf[i]) for i in range(NUM_FEATURES))

            rc = self._lib.ns_ingest_event(
                ctypes.c_void_p(self._handle),
                ctypes.byref(ev),
                ctypes.byref(self._flag_buf),
            )
            if rc != 0:
                raise ValueError(f"Native ingest_event failed (rc={rc})")
            return int(self._flag_buf.value)

        assert self._py is not None
        flags, feats = self._py.process_one(
            timestamp=float(timestamp),
            src_ip=src_u32,
            dst_ip=dst_u32,
            dst_port=dport,
            pkt_len=plen,
            proto=proto_u8,
            tcp_flags=tflags_u8,
            return_features=return_features,
        )
        if return_features:
            assert feats is not None
            return flags, feats
        return flags

    def ingest_batch_numpy(
        self,
        events: np.ndarray,
        *,
        return_features: bool = True,
    ) -> tuple[np.ndarray, np.ndarray | None]:
        """Zero-copy contiguous NumPy batch ingestion (releases GIL under C++20)."""
        self._ensure_open()
        arr = np.ascontiguousarray(events, dtype=EVENT_DTYPE)
        if arr.ndim != 1:
            raise ValueError("events must be a 1D structured NumPy array of EVENT_DTYPE")
        n = int(arr.shape[0])
        out_flags = np.zeros(n, dtype=np.uint32)
        out_features = np.zeros((n, NUM_FEATURES), dtype=np.float64) if return_features else None

        if n == 0:
            return out_flags, out_features

        if self._lib is not None and self._handle:
            feat_ptr = ctypes.c_void_p(out_features.ctypes.data) if out_features is not None else ctypes.c_void_p(0)
            rc = self._lib.ns_ingest_batch(
                ctypes.c_void_p(self._handle),
                ctypes.c_void_p(arr.ctypes.data),
                ctypes.c_size_t(n),
                ctypes.c_void_p(out_flags.ctypes.data),
                feat_ptr,
            )
            if rc != 0:
                raise ValueError(f"Native ingest_batch failed (rc={rc})")
            return out_flags, out_features

        assert self._py is not None
        ts_col = arr["timestamp"].tolist()
        src_col = arr["src_ip"].tolist()
        dst_col = arr["dst_ip"].tolist()
        dport_col = arr["dst_port"].tolist()
        plen_col = arr["pkt_len"].tolist()
        proto_col = arr["proto"].tolist()
        tflags_col = arr["tcp_flags"].tolist()

        for i in range(n):
            fl, ft = self._py.process_one(
                timestamp=ts_col[i],
                src_ip=src_col[i],
                dst_ip=dst_col[i],
                dst_port=dport_col[i],
                pkt_len=plen_col[i],
                proto=proto_col[i],
                tcp_flags=tflags_col[i],
                return_features=return_features,
            )
            out_flags[i] = fl
            if out_features is not None and ft is not None:
                out_features[i] = ft
        return out_flags, out_features

    def shannon_entropy(self, data: bytes | bytearray | memoryview | str) -> float:
        """Compute Shannon entropy via the engine's configured backend."""
        if not data:
            return 0.0
        if self._lib is not None:
            if isinstance(data, str):
                if not data.isascii():
                    return _py_shannon_entropy(data)
                raw = data.encode("ascii")
            elif isinstance(data, bytes):
                raw = data
            else:
                raw = bytes(data)
            return float(self._lib.ns_shannon_entropy(raw, len(raw)))
        return _py_shannon_entropy(data)

    def shannon_entropy_batch(self, buffers: Sequence[bytes]) -> list[float]:
        """Compute Shannon entropy across a batch of byte buffers."""
        n = len(buffers)
        if n == 0:
            return []
        if self._lib is not None:
            ptrs = (ctypes.c_char_p * n)(*buffers)
            lens = (ctypes.c_size_t * n)(*(len(b) for b in buffers))
            out = (ctypes.c_double * n)()
            rc = self._lib.ns_shannon_entropy_batch(ptrs, lens, ctypes.c_size_t(n), out)
            if rc != 0:  # pragma: no cover
                raise RuntimeError(f"Native shannon_entropy_batch failed (rc={rc})")
            return [float(out[i]) for i in range(n)]
        return [_py_shannon_entropy(b) for b in buffers]

    def is_tls_client_hello(self, data: bytes | bytearray | memoryview | None) -> bool:
        """Check TLS ClientHello record+handshake prefilter via configured backend."""
        if not data or len(data) < 44:
            return False
        if self._lib is not None:
            raw = data if isinstance(data, bytes) else bytes(data)
            return bool(self._lib.ns_is_tls_client_hello(raw, len(raw)))
        return _py_is_tls_client_hello(data)

    def stats(self) -> dict[str, Any]:
        """Return operational telemetry counters and backend identity."""
        self._ensure_open()
        if self._lib is not None and self._handle:
            st = NSEngineStats()
            rc = self._lib.ns_engine_get_stats(ctypes.c_void_p(self._handle), ctypes.byref(st))
            if rc != 0:  # pragma: no cover
                raise RuntimeError(f"ns_engine_get_stats failed (rc={rc})")
            return {
                "backend": self.backend,
                "abi_version": CORE_ABI_VERSION,
                "lib_path": self.lib_path,
                "events_processed": int(st.events_processed),
                "port_sweep_alerts": int(st.port_sweep_alerts),
                "syn_flood_alerts": int(st.syn_flood_alerts),
                "dist_slow_scan_alerts": int(st.dist_slow_scan_alerts),
                "source_evictions": int(st.source_evictions),
                "target_evictions": int(st.target_evictions),
                "active_sources": int(st.active_sources),
                "active_targets": int(st.active_targets),
                "max_sources_cap": int(st.max_sources_cap),
                "max_targets_cap": int(st.max_targets_cap),
            }

        assert self._py is not None
        out = self._py.stats()
        out["backend"] = self.backend
        out["abi_version"] = CORE_ABI_VERSION
        out["lib_path"] = None
        return out


def get_native_accelerator_info() -> dict[str, Any]:
    """Return lightweight status summary of the active native accelerator backend."""
    lib, path = load_native_library()
    return {
        "accelerator_backend": "cpp20" if lib is not None else "python",
        "native_loaded": lib is not None,
        "abi_version": CORE_ABI_VERSION if lib is not None else None,
        "lib_path": str(path) if path is not None else None,
    }


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="NetSentinel Native C++20 Accelerator Manager")
    parser.add_argument("--build", action="store_true", help="Compile native/libnetsentinel_core via make")
    parser.add_argument("--asan", action="store_true", help="Also run C++20 ASan/UBSan test harness after build")
    parser.add_argument("--info", action="store_true", help="Print JSON summary of active accelerator backend")
    args = parser.parse_args(argv)

    if args.build:
        out = build_native_library(run_asan=args.asan)
        print(f"Built native C++20 core: {out}")

    if args.info or not args.build:
        print(json.dumps(get_native_accelerator_info(), indent=2))
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
