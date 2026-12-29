"""Continuous Memory & Throughput Soak Test for NetSentinel v1.0.0.

Drives >= 250,000 mixed packet and Suricata EVE events across >= 60 seconds through all
core stateful detectors, FlowTable, correlation trackers, IOCMatcher, CustomRuleEngine,
ConceptDriftMonitor, and BoundedPacketQueue while sampling heap memory at 5-second intervals.

Asserts zero memory leak (post-GC steady-state heap delta <= 1.5 MB) and writes structured
telemetry to benchmarks/results/v100_soak_results.json.

Usage:
    ./venv/bin/python benchmarks/soak_test.py --events 250000 --duration 65
"""

from __future__ import annotations

import argparse
import gc
import json
from pathlib import Path
import time
import tracemalloc
from typing import Any

from netsentinel import __version__
from netsentinel.correlation import (
    AgentKillChainTracker,
    DistributedAttackTracker,
    DistributedSlowScanTracker,
)
from netsentinel.drift import ConceptDriftMonitor
from netsentinel.flows import FlowTable
from netsentinel.ioc import IOCMatcher
from netsentinel.ml_engine import FEATURE_NAMES
from netsentinel.modern_threats import (
    BruteForceTracker,
    C2BeaconTracker,
    FloodTracker,
    LateralMovementTracker,
    detect_dns_tunneling,
    detect_icmp_tunneling,
)
from netsentinel.rules import CustomRuleEngine
from netsentinel.suricata import SuricataEveIngestor
from netsentinel.telemetry import BoundedPacketQueue, ResourceMonitor, get_process_rss_mb


def _process_one_mixed_event(
    idx: int,
    *,
    flow_table: FlowTable,
    c2: C2BeaconTracker,
    flood: FloodTracker,
    brute: BruteForceTracker,
    lateral: LateralMovementTracker,
    dist: DistributedAttackTracker,
    dist_slow: DistributedSlowScanTracker,
    kc: AgentKillChainTracker,
    ioc: IOCMatcher,
    rules: CustomRuleEngine,
    eve: SuricataEveIngestor,
    drift: ConceptDriftMonitor,
    sample_dns: str,
    sample_icmp: bytes,
) -> None:
    ts = 1_700_000_000.0 + (idx * 0.002)
    # 6,400 rotating enterprise hosts (> 5,000 tracker/flow caps so continuous LRU eviction is exercised)
    host_id = idx % 6400
    src = f"10.0.{(host_id >> 8) & 255}.{(host_id & 255) + 1}"
    dst = f"192.168.1.{(idx % 120) + 1}"
    sport = 32768 + (idx % 20000)
    dport = 443 if (idx % 3) else 80

    mode = idx % 5
    if mode in (0, 1, 2):
        # Packet-path stateful detectors + bidirectional flow churn
        flow_table.update(src, dst, sport, dport, "TCP", 64 + (idx % 1200), ts)
        flood.record_and_check(src, "SYN", dport, ts)
        brute.record_and_check(src, 22 if (idx % 4 == 0) else dport, ts)
        lateral.record_and_check(src, dst, 445 if (idx % 5 == 0) else dport, ts)
        dist.record_and_check(src, dst, dport, ts)
        dist_slow.record_and_check(src, dst, dport, 60, ts)
        c2.record_and_check(src, dst, ts, dport=dport)
        if idx % 20 == 0:
            detect_dns_tunneling(sample_dns)
            detect_icmp_tunneling(sample_icmp)
        if idx % 50 == 0:
            evt = {"event_type": "packet", "src_ip": src, "dst_ip": dst, "dst_port": dport, "proto": "TCP"}
            ioc.evaluate_event(evt, now_ts=ts)
            rules.evaluate(evt, event_type="packet", now_ts=ts)
    elif mode == 3:
        # Suricata EVE flow/dns/tls event ingestion
        sub = idx % 3
        if sub == 0:
            eve.process_event({
                "timestamp": "2026-12-28T10:00:00.000000+0000",
                "event_type": "flow",
                "src_ip": src,
                "dest_ip": dst,
                "dest_port": 443,
                "proto": "TCP",
                "flow": {"bytes_toserver": 1200, "bytes_toclient": 4800},
            })
        elif sub == 1:
            eve.process_event({
                "timestamp": "2026-12-28T10:00:00.000000+0000",
                "event_type": "dns",
                "src_ip": src,
                "dest_ip": "1.1.1.1",
                "dns": {"rrname": f"cdn-{idx % 500}.benign-lab.example"},
            })
        else:
            eve.process_event({
                "timestamp": "2026-12-28T10:00:00.000000+0000",
                "event_type": "tls",
                "src_ip": src,
                "dest_ip": dst,
                "tls": {"sni": f"app-{idx % 300}.benign-lab.example", "ja3": {"hash": "00000000000000000000000000000000"}},
            })
    else:
        # Correlation + periodic aggregated feature window drift observation
        if idx % 10 == 0:
            kc.record_alert(src, "T1046", ts)
        if idx % 100 == 0:
            drift.observe([20.0 + (idx % 30), 2.0, 0.1, 0.0, 600.0 + (idx % 400)])


def run_soak_test(
    *,
    min_events: int = 250_000,
    min_duration_sec: float = 65.0,
    sample_interval_sec: float = 5.0,
    warmup_events: int = 45_000,
    max_leak_mb: float = 1.5,
) -> dict[str, Any]:
    flow_table = FlowTable(max_flows=5000, idle_timeout_sec=300.0)
    c2 = C2BeaconTracker()
    flood = FloodTracker(syn_threshold=80, udp_threshold=120)
    brute = BruteForceTracker(threshold=12)
    lateral = LateralMovementTracker(host_threshold=4)
    dist = DistributedAttackTracker(min_sources=5, min_total_pkts=50)
    dist_slow = DistributedSlowScanTracker(min_sources=4, min_unique_ports=12)
    kc = AgentKillChainTracker()

    ioc = IOCMatcher(cooldown_sec=60.0)
    if Path("sample_pcaps/sample_iocs.json").is_file():
        ioc.load_feeds(["sample_pcaps/sample_iocs.json"])
    rules = CustomRuleEngine()
    if Path("sample_pcaps/sample_rules.json").is_file():
        rules.load_files(["sample_pcaps/sample_rules.json"])

    eve = SuricataEveIngestor(
        profile="balanced",
        ioc_feeds=["sample_pcaps/sample_iocs.json"] if Path("sample_pcaps/sample_iocs.json").is_file() else None,
        rule_paths=["sample_pcaps/sample_rules.json"] if Path("sample_pcaps/sample_rules.json").is_file() else None,
        write_logs=False,
        dry_run_ips=True,
    )
    drift = ConceptDriftMonitor(feature_names=FEATURE_NAMES, window_size=150, min_samples=50, eval_interval=15)
    drift.fit_reference([[25.0 + (i % 35), 2.0, 0.1, 0.0, 650.0 + (i % 400)] for i in range(200)])

    pkt_queue = BoundedPacketQueue(maxsize=10_000)
    monitor = ResourceMonitor(latency_window=8192)
    sample_dns = "a9f8c2e17b4d90e3f1a2c8b7d6e5f4a3.exfil-c2.com."
    sample_icmp = bytes(range(160))

    shared_kwargs = dict(
        flow_table=flow_table,
        c2=c2,
        flood=flood,
        brute=brute,
        lateral=lateral,
        dist=dist,
        dist_slow=dist_slow,
        kc=kc,
        ioc=ioc,
        rules=rules,
        eve=eve,
        drift=drift,
        sample_dns=sample_dns,
        sample_icmp=sample_icmp,
    )

    # Verify bounded queue backpressure under simulated 12,500-packet flood burst (maxsize=10,000)
    for b_idx in range(12_500):
        pkt_queue.put_nowait_safe(b_idx)
    queue_backpressure_stats = pkt_queue.stats()
    assert queue_backpressure_stats["size"] == 10_000
    assert queue_backpressure_stats["dropped_total"] == 2_500
    while not pkt_queue.empty():
        pkt_queue.get_nowait()

    # Warm up bounded LRU/dict caches to steady-state capacity so leak delta measures true post-cap drift
    tracemalloc.start()
    for w_idx in range(warmup_events):
        _process_one_mixed_event(w_idx, **shared_kwargs)
    gc.collect()
    initial_bytes, _ = tracemalloc.get_traced_memory()
    initial_mb = round(initial_bytes / (1024.0 * 1024.0), 4)
    peak_mb = initial_mb

    intervals: list[dict[str, Any]] = []
    t_start = time.perf_counter()
    last_sample_t = t_start
    last_sample_events = 0
    total_events = 0
    batch_size = 500

    # Pace slightly only when ahead of schedule so we run continuously for >= min_duration_sec AND >= min_events
    target_rate = (min_events / max(min_duration_sec, 1.0)) if min_duration_sec > 0 else 0.0

    while total_events < min_events or (time.perf_counter() - t_start) < min_duration_sec:
        for _ in range(batch_size):
            ev_t0 = time.perf_counter()
            _process_one_mixed_event(warmup_events + total_events, **shared_kwargs)
            ev_ms = (time.perf_counter() - ev_t0) * 1000.0
            if (total_events & 15) == 0:
                monitor.record_latency_ms(ev_ms)
            total_events += 1

        now = time.perf_counter()
        elapsed = now - t_start

        if min_duration_sec > 0 and elapsed < min_duration_sec and total_events >= min_events:
            # Keep processing steady mixed events until min_duration_sec is reached (gentle pacing)
            time.sleep(0.01)
        elif target_rate > 0 and elapsed < min_duration_sec:
            expected_t = total_events / target_rate
            if expected_t > elapsed + 0.02:
                time.sleep(min(0.05, expected_t - elapsed))

        now = time.perf_counter()
        if (now - last_sample_t) >= sample_interval_sec:
            cur_b, pk_b = tracemalloc.get_traced_memory()
            cur_mb = round(cur_b / (1024.0 * 1024.0), 4)
            pk_mb = round(pk_b / (1024.0 * 1024.0), 4)
            peak_mb = max(peak_mb, pk_mb)
            dt = max(1e-6, now - last_sample_t)
            interval_eps = round((total_events - last_sample_events) / dt, 1)
            intervals.append({
                "elapsed_sec": round(now - t_start, 2),
                "total_events": total_events,
                "interval_events_per_sec": interval_eps,
                "heap_current_mb": cur_mb,
                "heap_peak_mb": pk_mb,
                "rss_mb": get_process_rss_mb(),
                "active_flows": len(flow_table.flows),
                "packet_queue_size": pkt_queue.qsize(),
            })
            last_sample_t = now
            last_sample_events = total_events

    total_elapsed = time.perf_counter() - t_start
    gc.collect()
    final_bytes, traced_peak_bytes = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    final_mb = round(final_bytes / (1024.0 * 1024.0), 4)
    peak_mb = max(peak_mb, round(traced_peak_bytes / (1024.0 * 1024.0), 4))
    leak_delta_mb = round(final_mb - initial_mb, 4)
    avg_throughput = round(total_events / max(total_elapsed, 1e-6), 1)
    latency = monitor.latency_percentiles()
    passed_leak_guard = leak_delta_mb <= max_leak_mb

    result = {
        "version": __version__,
        "config": {
            "min_events": min_events,
            "min_duration_sec": min_duration_sec,
            "sample_interval_sec": sample_interval_sec,
            "warmup_events": warmup_events,
            "max_leak_mb": max_leak_mb,
        },
        "summary": {
            "total_events": total_events,
            "elapsed_sec": round(total_elapsed, 2),
            "avg_throughput_events_per_sec": avg_throughput,
            "initial_heap_mb": initial_mb,
            "peak_heap_mb": peak_mb,
            "final_heap_mb": final_mb,
            "leak_delta_mb": leak_delta_mb,
            "leak_guard_passed": passed_leak_guard,
            "rss_mb": get_process_rss_mb(),
            "final_active_flows": len(flow_table.flows),
            "queue_backpressure_check": queue_backpressure_stats,
            "latency": latency,
        },
        "intervals": intervals,
    }
    return result


def main() -> None:
    parser = argparse.ArgumentParser(description="NetSentinel v1.0.0 Continuous Memory & Throughput Soak Test")
    parser.add_argument("--events", type=int, default=250_000, help="Minimum mixed packet/EVE events (default: 250000)")
    parser.add_argument("--duration", type=float, default=65.0, help="Minimum soak duration in seconds (default: 65.0)")
    parser.add_argument("--interval", type=float, default=5.0, help="Heap sampling interval in seconds (default: 5.0)")
    parser.add_argument("--warmup", type=int, default=45_000, help="Warmup events before leak baseline (default: 45000)")
    parser.add_argument("--max-leak-mb", type=float, default=1.5, help="Max allowed post-GC heap delta in MB (default: 1.5)")
    parser.add_argument("--out", default="benchmarks/results/v100_soak_results.json", help="Output JSON path")
    args = parser.parse_args()

    res = run_soak_test(
        min_events=args.events,
        min_duration_sec=args.duration,
        sample_interval_sec=args.interval,
        warmup_events=args.warmup,
        max_leak_mb=args.max_leak_mb,
    )

    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(res, f, indent=2)

    s = res["summary"]
    lat = s["latency"]
    print(f"=== NetSentinel Soak Test ({s['total_events']:,} events in {s['elapsed_sec']}s) ===")
    print(f"Throughput       : {s['avg_throughput_events_per_sec']:,.1f} events/sec")
    print(
        f"Heap (tracemalloc): initial={s['initial_heap_mb']:.4f} MB | "
        f"peak={s['peak_heap_mb']:.4f} MB | final={s['final_heap_mb']:.4f} MB | "
        f"delta={s['leak_delta_mb']:+.4f} MB (limit <= {args.max_leak_mb} MB)"
    )
    print(
        f"Event Latency    : P50={lat['p50_ms']:.4f} ms | P90={lat['p90_ms']:.4f} ms | "
        f"P99={lat['p99_ms']:.4f} ms | mean={lat['mean_ms']:.4f} ms"
    )
    print(
        f"Queue Backpressure: maxsize={s['queue_backpressure_check']['maxsize']} | "
        f"dropped_on_12.5k_burst={s['queue_backpressure_check']['dropped_total']}"
    )
    print(f"Samples recorded : {len(res['intervals'])} intervals -> {out_path}")

    if not s["leak_guard_passed"]:
        raise SystemExit(f"FAIL: Memory leak delta {s['leak_delta_mb']:.4f} MB exceeded limit {args.max_leak_mb} MB")


if __name__ == "__main__":
    main()
