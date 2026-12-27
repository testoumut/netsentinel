import time
import tracemalloc
from netsentinel.modern_threats import (
    detect_dns_tunneling,
    detect_icmp_tunneling,
    C2BeaconTracker,
    FloodTracker,
    BruteForceTracker,
    LateralMovementTracker,
)


def run_stress_test(n_events: int = 50_000) -> None:
    c2 = C2BeaconTracker()
    flood = FloodTracker(syn_threshold=10_000, udp_threshold=10_000)
    brute = BruteForceTracker(threshold=10_000)
    lateral = LateralMovementTracker(host_threshold=10_000)

    sample_dns = "a9f8c2e17b4d90e3f1a2c8b7d6e5f4a3.exfil-c2.com."
    sample_icmp = bytes(range(160))

    tracemalloc.start()
    t0 = time.perf_counter()

    for i in range(n_events):
        ts = 1_700_000_000.0 + (i * 0.001)
        src = f"10.0.{(i >> 8) & 255}.{i & 255}"
        dst = f"192.168.1.{(i % 250) + 1}"

        flood.record_and_check(src, "SYN", 80, ts)
        brute.record_and_check(src, 22, ts)
        lateral.record_and_check(src, dst, 445, ts)
        c2.record_and_check(src, dst, ts)
        if i % 10 == 0:
            detect_dns_tunneling(sample_dns)
            detect_icmp_tunneling(sample_icmp)

    elapsed = time.perf_counter() - t0
    current_mb, peak_mb = [x / (1024 * 1024) for x in tracemalloc.get_traced_memory()]
    tracemalloc.stop()

    throughput = n_events / elapsed
    print(f"Events processed : {n_events:,}")
    print(f"Elapsed time     : {elapsed:.2f} s")
    print(f"Throughput       : {throughput:,.0f} events/sec")
    print(f"Peak RAM (engine): {peak_mb:.2f} MB (current: {current_mb:.2f} MB)")


if __name__ == "__main__":
    run_stress_test()
