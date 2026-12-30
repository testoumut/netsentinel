"""Head-to-head throughput & latency benchmark: Pure Python vs. Native C++20 (`libnetsentinel_core`).

Evaluates 500,000 realistic mixed network events (3 warmup-excluded runs, mean +/- std)
across:
  1. Pure Python reference engine (`backend="python"`)
  2. Native C++20 single-event FFI (`ns_ingest_event_ex` per event — exposes FFI call overhead)
  3. Native C++20 zero-copy contiguous NumPy batch (`ns_ingest_batch`, GIL released)
plus a 100,000-buffer Shannon entropy microbenchmark (Python vs. C++20 single-call vs. C++20 batch).

Saves verbatim JSON to `benchmarks/results/v120_native_bench.json` and optionally renders
`docs/figures/native_vs_python_throughput.png` when matplotlib is installed.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import platform
import statistics
import time
from typing import Any

import numpy as np

from netsentinel import __version__
from netsentinel.native_bridge import (
    EVENT_DTYPE,
    PROTO_TCP,
    PROTO_UDP,
    TCP_ACK,
    TCP_SYN,
    NativeCoreEngine,
    _py_shannon_entropy,
)
from netsentinel.telemetry import get_process_rss_mb

DEFAULT_JSON_OUT = "benchmarks/results/v120_native_bench.json"
DEFAULT_FIG_OUT = "docs/figures/native_vs_python_throughput.png"


def _mean_std(vals: list[float], digits: int = 2) -> dict[str, float]:
    if not vals:
        return {"mean": 0.0, "std": 0.0}
    mean_v = float(statistics.fmean(vals))
    std_v = float(statistics.stdev(vals)) if len(vals) >= 2 else 0.0
    return {"mean": round(mean_v, digits), "std": round(std_v, digits)}


def generate_mixed_events(n_events: int, seed: int = 42) -> np.ndarray:
    """Generate deterministic realistic mixed TCP/UDP events exercising scans, floods, and LRU churn."""
    rng = np.random.default_rng(seed)
    events = np.zeros(n_events, dtype=EVENT_DTYPE)

    # Monotonic jittered timestamps (~50,000 events/sec simulated stream)
    deltas = rng.uniform(0.000005, 0.000035, size=n_events)
    events["timestamp"] = 1_700_000_000.0 + np.cumsum(deltas)

    # 85% normal LAN hosts (2,000 active sources), 10% scanning/flooding hosts, 5% high-cardinality churn
    src_base = np.uint32(0x0A000000)
    dst_base = np.uint32(0xC0A80000)
    src_offsets = rng.integers(1, 2000, size=n_events, dtype=np.uint32)
    churn_mask = rng.random(size=n_events) < 0.05
    src_offsets[churn_mask] = rng.integers(2000, 12000, size=int(churn_mask.sum()), dtype=np.uint32)
    events["src_ip"] = src_base + src_offsets
    events["dst_ip"] = dst_base + rng.integers(1, 300, size=n_events, dtype=np.uint32)
    events["src_port"] = rng.integers(1024, 65000, size=n_events, dtype=np.uint16)

    # Mix common web ports (80/443/22/53) with scan port ranges
    common_ports = np.array([80, 443, 22, 53, 8080, 8443], dtype=np.uint16)
    dst_ports = common_ports[rng.integers(0, len(common_ports), size=n_events)]
    scan_mask = rng.random(size=n_events) < 0.12
    dst_ports[scan_mask] = rng.integers(1, 4096, size=int(scan_mask.sum()), dtype=np.uint16)
    events["dst_port"] = dst_ports

    events["pkt_len"] = rng.integers(54, 1460, size=n_events, dtype=np.uint32)
    events["pkt_len"][scan_mask] = 60

    proto = np.full(n_events, PROTO_TCP, dtype=np.uint8)
    udp_mask = rng.random(size=n_events) < 0.15
    proto[udp_mask] = PROTO_UDP
    events["proto"] = proto

    flags = np.full(n_events, TCP_ACK, dtype=np.uint8)
    syn_mask = (proto == PROTO_TCP) & ((rng.random(size=n_events) < 0.20) | scan_mask)
    flags[syn_mask] = TCP_SYN
    flags[udp_mask] = 0
    events["tcp_flags"] = flags

    return np.ascontiguousarray(events, dtype=EVENT_DTYPE)


def generate_entropy_buffers(n_buffers: int, seed: int = 1337) -> list[bytes]:
    """Generate deterministic mixed DNS subdomain (32B-64B) and ICMP/encrypted payload (160B) buffers."""
    rng = np.random.default_rng(seed)
    pool_size = min(2048, max(64, n_buffers))
    pool: list[bytes] = []
    alphabet = np.frombuffer(b"abcdefghijklmnopqrstuvwxyz0123456789.-", dtype=np.uint8)
    for i in range(pool_size):
        if i % 3 == 0:
            # High-entropy encrypted / ICMP payload (160B)
            pool.append(rng.integers(0, 256, size=160, dtype=np.uint8).tobytes())
        elif i % 3 == 1:
            # High-entropy DNS tunnel subdomain (48B ASCII)
            pool.append(rng.choice(alphabet, size=48).tobytes())
        else:
            # Normal readable DNS query (32B ASCII)
            pool.append(f"api-cdn-{i % 97:02d}.service.example.com".encode("ascii"))
    return [pool[i % pool_size] for i in range(n_buffers)]


def _benchmark_single_event_cpp(
    eng: NativeCoreEngine,
    events: np.ndarray,
) -> tuple[float, int, np.ndarray]:
    """Run C++20 single-event FFI loop over every event (candidly measuring FFI call overhead)."""
    ts_col = events["timestamp"].tolist()
    src_col = events["src_ip"].tolist()
    dst_col = events["dst_ip"].tolist()
    sport_col = events["src_port"].tolist()
    dport_col = events["dst_port"].tolist()
    plen_col = events["pkt_len"].tolist()
    proto_col = events["proto"].tolist()
    tflags_col = events["tcp_flags"].tolist()
    n = len(ts_col)
    flags_out = np.empty(n, dtype=np.uint32)

    eng.reset()
    t0 = time.perf_counter()
    for i in range(n):
        fl, _ = eng.ingest_event(
            ts_col[i],
            src_col[i],
            dst_col[i],
            sport_col[i],
            dport_col[i],
            plen_col[i],
            proto_col[i],
            tflags_col[i],
            return_features=True,
        )
        flags_out[i] = fl
    elapsed = time.perf_counter() - t0
    return elapsed, int(np.count_nonzero(flags_out)), flags_out


def _benchmark_microbatch_latencies(
    eng: NativeCoreEngine,
    events: np.ndarray,
    chunk_size: int = 10_000,
) -> dict[str, float]:
    """Measure streaming micro-batch latency percentiles (P50, P90, P99 ms per chunk)."""
    n = len(events)
    chunk_ms: list[float] = []
    eng.reset()
    for start in range(0, n, chunk_size):
        chunk = events[start : start + chunk_size]
        t0 = time.perf_counter()
        eng.ingest_batch_numpy(chunk, return_features=True)
        chunk_ms.append((time.perf_counter() - t0) * 1000.0)
    chunk_ms.sort()
    k = len(chunk_ms)
    if k == 0:
        return {"chunk_size": chunk_size, "p50_ms": 0.0, "p90_ms": 0.0, "p99_ms": 0.0}
    return {
        "chunk_size": chunk_size,
        "p50_ms": round(chunk_ms[int(round(0.50 * (k - 1)))], 4),
        "p90_ms": round(chunk_ms[int(round(0.90 * (k - 1)))], 4),
        "p99_ms": round(chunk_ms[int(round(0.99 * (k - 1)))], 4),
    }


def _plot_benchmark(results: dict[str, Any], fig_out: str) -> bool:
    try:
        import matplotlib

        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except ImportError:
        return False

    ev = results["event_ingestion"]
    ent = results["shannon_entropy"]

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(11.2, 4.4), dpi=160)

    # Panel 1: Event Ingestion Throughput (Log Scale)
    labels_1 = ["Pure Python\nReference", "C++20 Single-Event\n(Per-Call FFI)", "C++20 Zero-Copy\nBatch (GIL-Free)"]
    means_1 = [
        ev["python_reference"]["throughput_eps"]["mean"] / 1e3,
        ev["cpp20_single_event_ffi"]["throughput_eps"]["mean"] / 1e3,
        ev["cpp20_zero_copy_batch"]["throughput_eps"]["mean"] / 1e3,
    ]
    stds_1 = [
        ev["python_reference"]["throughput_eps"]["std"] / 1e3,
        ev["cpp20_single_event_ffi"]["throughput_eps"]["std"] / 1e3,
        ev["cpp20_zero_copy_batch"]["throughput_eps"]["std"] / 1e3,
    ]
    colors_1 = ["#64748b", "#f59e0b", "#10b981"]
    bars_1 = ax1.bar(labels_1, means_1, yerr=stds_1, capsize=4, color=colors_1, edgecolor="#1e293b", linewidth=0.8)
    ax1.set_yscale("log")
    ax1.set_ylabel("Throughput (k events/sec, log scale)")
    ax1.set_title(f"Event Pipeline ({results['meta']['n_events']:,} Mixed Events)")
    ax1.grid(axis="y", linestyle="--", alpha=0.35)
    for bar, val in zip(bars_1, means_1):
        txt = f"{val / 1e3:.2f}M/s" if val >= 1000.0 else f"{val:.1f}k/s"
        ax1.text(bar.get_x() + bar.get_width() / 2.0, val * 1.18, txt, ha="center", va="bottom", fontsize=8.5, fontweight="bold")
    ax1.set_ylim(top=max(means_1) * 3.0)

    # Panel 2: Shannon Entropy Microbenchmark (Log Scale)
    labels_2 = ["Pure Python\nCounter + log2", "C++20 Single-Call\n(Per-Call FFI)", "C++20 Batch\n(Zero-Alloc Hist.)"]
    means_2 = [
        ent["python_counter"]["throughput_bps"]["mean"] / 1e3,
        ent["cpp20_single_call"]["throughput_bps"]["mean"] / 1e3,
        ent["cpp20_batch"]["throughput_bps"]["mean"] / 1e3,
    ]
    stds_2 = [
        ent["python_counter"]["throughput_bps"]["std"] / 1e3,
        ent["cpp20_single_call"]["throughput_bps"]["std"] / 1e3,
        ent["cpp20_batch"]["throughput_bps"]["std"] / 1e3,
    ]
    colors_2 = ["#64748b", "#3b82f6", "#10b981"]
    bars_2 = ax2.bar(labels_2, means_2, yerr=stds_2, capsize=4, color=colors_2, edgecolor="#1e293b", linewidth=0.8)
    ax2.set_yscale("log")
    ax2.set_ylabel("Throughput (k buffers/sec, log scale)")
    ax2.set_title(f"Shannon Entropy ({results['meta']['n_entropy_buffers']:,} Payloads)")
    ax2.grid(axis="y", linestyle="--", alpha=0.35)
    for bar, val in zip(bars_2, means_2):
        txt = f"{val / 1e3:.2f}M/s" if val >= 1000.0 else f"{val:.1f}k/s"
        ax2.text(bar.get_x() + bar.get_width() / 2.0, val * 1.18, txt, ha="center", va="bottom", fontsize=8.5, fontweight="bold")
    ax2.set_ylim(top=max(means_2) * 3.0)

    fig.suptitle("NetSentinel v1.2.0 — Pure Python vs. Native C++20 Hot-Path Throughput", fontsize=11.5, fontweight="bold")
    fig.tight_layout(rect=[0, 0, 1, 0.94])
    out_path = Path(fig_out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(out_path, dpi=160)
    plt.close(fig)
    return True


def run_benchmark(
    n_events: int = 500_000,
    n_entropy: int = 100_000,
    runs: int = 3,
    json_out: str = DEFAULT_JSON_OUT,
    fig_out: str | None = DEFAULT_FIG_OUT,
) -> dict[str, Any]:
    events = generate_mixed_events(n_events, seed=42)
    entropy_bufs = generate_entropy_buffers(n_entropy, seed=1337)

    py_eng = NativeCoreEngine(backend="python", max_sources=4096, max_targets=1024)
    cpp_eng = NativeCoreEngine(backend="cpp", max_sources=4096, max_targets=1024)

    try:
        # 1. Parity sanity check on first 5,000 events before timed runs
        probe = events[: min(5_000, n_events)]
        py_eng.reset()
        cpp_eng.reset()
        fl_py, ft_py = py_eng.ingest_batch_numpy(probe, return_features=True)
        fl_cpp, ft_cpp = cpp_eng.ingest_batch_numpy(probe, return_features=True)
        assert np.array_equal(fl_py, fl_cpp), "Python vs C++20 alert flags diverged!"
        assert ft_py is not None and ft_cpp is not None
        max_feat_diff = float(np.max(np.abs(ft_py - ft_cpp)))
        assert max_feat_diff < 1e-9, f"Python vs C++20 features diverged: max_diff={max_feat_diff}"

        # 2. Warmup run (excluded from timing)
        warmup_slice = events[: min(20_000, n_events)]
        py_eng.reset()
        py_eng.ingest_batch_numpy(warmup_slice, return_features=True)
        cpp_eng.reset()
        cpp_eng.ingest_batch_numpy(warmup_slice, return_features=True)
        _benchmark_single_event_cpp(cpp_eng, warmup_slice)
        for b in entropy_bufs[: min(2_000, n_entropy)]:
            _py_shannon_entropy(b)
            cpp_eng.shannon_entropy(b)
        cpp_eng.shannon_entropy_batch(entropy_bufs[: min(2_000, n_entropy)])

        # 3. Timed Event Ingestion Runs (3 warmup-excluded runs)
        py_times: list[float] = []
        py_eps: list[float] = []
        cpp_single_times: list[float] = []
        cpp_single_eps: list[float] = []
        cpp_batch_times: list[float] = []
        cpp_batch_eps: list[float] = []

        last_py_stats: dict[str, Any] = {}
        last_cpp_stats: dict[str, Any] = {}

        for _ in range(runs):
            py_eng.reset()
            t0 = time.perf_counter()
            fl_p, _ = py_eng.ingest_batch_numpy(events, return_features=True)
            dt_py = time.perf_counter() - t0
            py_times.append(dt_py)
            py_eps.append(n_events / dt_py)
            last_py_stats = py_eng.stats()

            dt_cs, _, fl_cs = _benchmark_single_event_cpp(cpp_eng, events)
            cpp_single_times.append(dt_cs)
            cpp_single_eps.append(n_events / dt_cs)

            cpp_eng.reset()
            t0 = time.perf_counter()
            fl_cb, _ = cpp_eng.ingest_batch_numpy(events, return_features=True)
            dt_cb = time.perf_counter() - t0
            cpp_batch_times.append(dt_cb)
            cpp_batch_eps.append(n_events / dt_cb)
            last_cpp_stats = cpp_eng.stats()

            assert np.array_equal(fl_p, fl_cb), "Full-run Python vs C++20 batch flags diverged!"
            assert np.array_equal(fl_cs, fl_cb), "Full-run C++20 single vs batch flags diverged!"

        batch_latency = _benchmark_microbatch_latencies(cpp_eng, events, chunk_size=min(10_000, max(1, n_events // 10)))

        # 4. Timed Shannon Entropy Microbenchmark (100,000 buffers x runs)
        ent_py_times: list[float] = []
        ent_py_bps: list[float] = []
        ent_cs_times: list[float] = []
        ent_cs_bps: list[float] = []
        ent_cb_times: list[float] = []
        ent_cb_bps: list[float] = []

        for _ in range(runs):
            t0 = time.perf_counter()
            res_py = [_py_shannon_entropy(b) for b in entropy_bufs]
            dt = time.perf_counter() - t0
            ent_py_times.append(dt)
            ent_py_bps.append(n_entropy / dt)

            t0 = time.perf_counter()
            res_cs = [cpp_eng.shannon_entropy(b) for b in entropy_bufs]
            dt = time.perf_counter() - t0
            ent_cs_times.append(dt)
            ent_cs_bps.append(n_entropy / dt)

            t0 = time.perf_counter()
            res_cb = cpp_eng.shannon_entropy_batch(entropy_bufs)
            dt = time.perf_counter() - t0
            ent_cb_times.append(dt)
            ent_cb_bps.append(n_entropy / dt)

            max_ent_diff = max(abs(a - b) for a, b in zip(res_py[:500], res_cb[:500]))
            assert max_ent_diff < 1e-12, f"Entropy mismatch: {max_ent_diff}"
            assert abs(res_cs[0] - res_cb[0]) < 1e-12

        py_mean_eps = statistics.fmean(py_eps)
        cs_mean_eps = statistics.fmean(cpp_single_eps)
        cb_mean_eps = statistics.fmean(cpp_batch_eps)

        ent_py_mean = statistics.fmean(ent_py_bps)
        ent_cs_mean = statistics.fmean(ent_cs_bps)
        ent_cb_mean = statistics.fmean(ent_cb_bps)

        results: dict[str, Any] = {
            "meta": {
                "version": __version__,
                "timestamp_utc": datetime.now(timezone.utc).isoformat(),
                "platform": f"{platform.system()} {platform.machine()}",
                "python_version": platform.python_version(),
                "n_events": n_events,
                "n_entropy_buffers": n_entropy,
                "runs_per_mode": runs,
                "peak_rss_mb": get_process_rss_mb(),
                "parity_verified": True,
                "max_feature_abs_diff": max_feat_diff,
            },
            "event_ingestion": {
                "python_reference": {
                    "elapsed_sec": _mean_std(py_times, 4),
                    "throughput_eps": _mean_std(py_eps, 1),
                    "speedup_vs_python": 1.0,
                    "stats": last_py_stats,
                },
                "cpp20_single_event_ffi": {
                    "elapsed_sec": _mean_std(cpp_single_times, 4),
                    "throughput_eps": _mean_std(cpp_single_eps, 1),
                    "speedup_vs_python": round(cs_mean_eps / py_mean_eps, 2),
                },
                "cpp20_zero_copy_batch": {
                    "elapsed_sec": _mean_std(cpp_batch_times, 4),
                    "throughput_eps": _mean_std(cpp_batch_eps, 1),
                    "speedup_vs_python": round(cb_mean_eps / py_mean_eps, 2),
                    "microbatch_latency_ms": batch_latency,
                    "stats": last_cpp_stats,
                },
            },
            "shannon_entropy": {
                "python_counter": {
                    "elapsed_sec": _mean_std(ent_py_times, 4),
                    "throughput_bps": _mean_std(ent_py_bps, 1),
                    "speedup_vs_python": 1.0,
                },
                "cpp20_single_call": {
                    "elapsed_sec": _mean_std(ent_cs_times, 4),
                    "throughput_bps": _mean_std(ent_cs_bps, 1),
                    "speedup_vs_python": round(ent_cs_mean / ent_py_mean, 2),
                },
                "cpp20_batch": {
                    "elapsed_sec": _mean_std(ent_cb_times, 4),
                    "throughput_bps": _mean_std(ent_cb_bps, 1),
                    "speedup_vs_python": round(ent_cb_mean / ent_py_mean, 2),
                },
            },
        }
    finally:
        py_eng.close()
        cpp_eng.close()

    out_p = Path(json_out)
    out_p.parent.mkdir(parents=True, exist_ok=True)
    out_p.write_text(json.dumps(results, indent=2), encoding="utf-8")

    fig_written = _plot_benchmark(results, fig_out) if fig_out else False
    results["meta"]["figure_written"] = fig_out if fig_written else None
    out_p.write_text(json.dumps(results, indent=2), encoding="utf-8")

    ev = results["event_ingestion"]
    ent = results["shannon_entropy"]
    print(f"=== NetSentinel Python vs. C++20 Benchmark ({n_events:,} events x {runs} runs) ===")
    print(
        f"Pure Python Reference     : {ev['python_reference']['throughput_eps']['mean']:12,.1f} "
        f"+/- {ev['python_reference']['throughput_eps']['std']:9,.1f} events/sec (1.00x)"
    )
    print(
        f"C++20 Single-Event FFI    : {ev['cpp20_single_event_ffi']['throughput_eps']['mean']:12,.1f} "
        f"+/- {ev['cpp20_single_event_ffi']['throughput_eps']['std']:9,.1f} events/sec "
        f"({ev['cpp20_single_event_ffi']['speedup_vs_python']:.2f}x)"
    )
    print(
        f"C++20 Zero-Copy Batch     : {ev['cpp20_zero_copy_batch']['throughput_eps']['mean']:12,.1f} "
        f"+/- {ev['cpp20_zero_copy_batch']['throughput_eps']['std']:9,.1f} events/sec "
        f"({ev['cpp20_zero_copy_batch']['speedup_vs_python']:.2f}x)"
    )
    lat = ev["cpp20_zero_copy_batch"]["microbatch_latency_ms"]
    print(
        f"C++20 10k-Batch Latency   : P50={lat['p50_ms']} ms | P90={lat['p90_ms']} ms | P99={lat['p99_ms']} ms"
    )
    print(f"=== Shannon Entropy Microbenchmark ({n_entropy:,} payloads x {runs} runs) ===")
    print(
        f"Pure Python Counter+log2  : {ent['python_counter']['throughput_bps']['mean']:12,.1f} "
        f"+/- {ent['python_counter']['throughput_bps']['std']:9,.1f} bufs/sec (1.00x)"
    )
    print(
        f"C++20 Single-Call FFI     : {ent['cpp20_single_call']['throughput_bps']['mean']:12,.1f} "
        f"+/- {ent['cpp20_single_call']['throughput_bps']['std']:9,.1f} bufs/sec "
        f"({ent['cpp20_single_call']['speedup_vs_python']:.2f}x)"
    )
    print(
        f"C++20 Batch FFI           : {ent['cpp20_batch']['throughput_bps']['mean']:12,.1f} "
        f"+/- {ent['cpp20_batch']['throughput_bps']['std']:9,.1f} bufs/sec "
        f"({ent['cpp20_batch']['speedup_vs_python']:.2f}x)"
    )
    print(
        f"Parity verified: exact flags match | max_feature_diff={max_feat_diff:.2e} | "
        f"Peak RSS={results['meta']['peak_rss_mb']:.2f} MB | Saved: {json_out}"
    )
    return results


def main() -> int:
    parser = argparse.ArgumentParser(description="NetSentinel Pure Python vs. Native C++20 Benchmark")
    parser.add_argument("--events", type=int, default=500_000, help="Mixed network events per run (default: 500000)")
    parser.add_argument("--entropy-iters", type=int, default=100_000, help="Payload buffers per entropy run (default: 100000)")
    parser.add_argument("--runs", type=int, default=3, help="Warmup-excluded timed runs per mode (default: 3)")
    parser.add_argument("--out", default=DEFAULT_JSON_OUT, help="Output JSON path")
    parser.add_argument("--fig", default=DEFAULT_FIG_OUT, help="Output PNG figure path")
    parser.add_argument("--no-fig", action="store_true", help="Skip matplotlib figure generation")
    args = parser.parse_args()

    run_benchmark(
        n_events=args.events,
        n_entropy=args.entropy_iters,
        runs=args.runs,
        json_out=args.out,
        fig_out=None if args.no_fig else args.fig,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
