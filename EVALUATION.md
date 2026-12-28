# NetSentinel v0.5.0 Evaluation, Red-Team & Benchmark Report

All metrics below are directly measured on the `v0.5.0` codebase (`53/53` passing tests in `pytest -v`, Python 3.12, macOS/Darwin).

## 1. CIC-IDS2017 ML Benchmarks (`benchmarks/run_benchmark.py`)

### 1.1 Single-Capture Evaluation (Sequential Split — PortScan)
- **Dataset:** `CIC-IDS2017 (Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv)`
- **Flows:** 100,000 (Benign: 87,512, Attack: 12,488)
- **Split:** 70% Train / 30% Test (Sequential capture-order split)
- **Ordering:** Original CSV capture order (`Timestamp` column absent in MachineLearningCVE export)
- **Leakage Note:** Sequential split prevents random row-interleaving leakage, though same-capture host/session correlation remains possible.

| Model | Precision | Recall | F1-Score | ROC-AUC | FPR | Latency (ms / 1k flows) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| Isolation Forest (Raw 78 feat.) | 0.0000 | 0.0000 | **0.0000** | 0.5286 | 0.0485 | 6.54 |
| Isolation Forest (Core 11 feat. + Log) | 0.5601 | 0.0973 | **0.1658** | 0.9275 | 0.0518 | 9.90 |
| Random Forest (Supervised) | 1.0000 | 0.9996 | **0.9998** | 1.0000 | 0.0000 | 1.91 |
| Logistic Regression (Linear) | 0.9993 | 0.4414 | **0.6123** | 0.9330 | 0.0002 | 0.10 |

### 1.2 Cross-Capture Evaluation (`--train-csv` -> `--test-csv`, Zero Same-File Leakage)
- **Train CSV:** `data/Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv` (100,000 flows: 87,512 Benign, 12,488 PortScan)
- **Test CSV:** `benchmarks/data/Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv` (100,000 flows: 38,806 Benign, 61,194 DDoS)
- **Split:** Independent Cross-Capture Split (100% Train CSV -> 100% Test CSV; zero same-file leakage)

| Model | Precision | Recall | F1-Score | ROC-AUC | FPR | Latency (ms / 1k flows) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| Isolation Forest (Raw 78 feat.) | 0.6138 | 0.1900 | **0.2902** | 0.7103 | 0.1886 | 5.17 |
| Isolation Forest (Core 11 feat. + Log) | 0.6331 | 0.2419 | **0.3500** | 0.6981 | 0.2210 | 7.40 |
| Random Forest (Supervised) | 1.0000 | 0.6062 | **0.7549** | 0.8159 | 0.0000 | 1.40 |
| Logistic Regression (Linear) | 0.9990 | 0.5078 | **0.6733** | 0.7634 | 0.0008 | 0.08 |

### Ablation & Generalization Takeaways
- **Curse of Dimensionality:** Unsupervised Isolation Forest degrades on raw 78-feature CIC-IDS2017 flows due to noisy/zero-heavy dimensions.
- **Core Feature Selection + Log-Scaling:** Restricting to 11 domain-relevant flow features with `log1p` + `RobustScaler` lifts PortScan ROC-AUC from `0.5286` to `0.9275` and Cross-Capture F1 from `0.2902` to `0.3500` without attack labels.
- **Cross-Attack Degradation:** Random Forest drops from `0.9998` F1 (in-capture PortScan) to `0.7549` F1 (`0.6062` recall) when evaluated on unseen DDoS traffic, highlighting why NetSentinel pairs rule/stateful detectors with unsupervised baseline deviation rather than relying solely on supervised signatures.
- **Fallback Behavior:** If a sequential 70/30 single-CSV split produces a single-class window, `run_benchmark.py` falls back to stratified random splitting and emits an explicit same-session leakage warning.

---

## 2. Adversarial PCAP Replay Suite (`sample_pcaps/` + `tests/test_adversarial_pcap_replay.py`)

Five deterministic PCAP scenarios replayed directly through `NetSentinelDaemon.process_packet()`:

| PCAP Scenario | In-Envelope Attacks Detected | Deliberate Evasion Edge Cases (Missed) | Benign Actors (FP) |
| :--- | :--- | :--- | :---: |
| `low_and_slow_scan.pcap` | Low-and-slow scan (`T1595.001`), distributed SYN attack (`T1498`) | Distributed low-and-slow scan (6 IPs x 3 ports over 360s) | 1 (0 FP) |
| `tunneling_dns_icmp.pcap` | High-entropy/long DNS (`T1071.004`), oversized/high-entropy ICMP Echo (`T1095`) | Short 16-char DNS chunks (`<20` char gate), 32B ICMP chunks (`<48B` gate) | 3 (0 FP) |
| `c2_beaconing_jittered.pcap` | Low-jitter C2 beacon (`10s ± 0.38s`, `T1071`) | High-jitter C2 beacon (`stdev ~5.5s > 1.5s` threshold) | 1 (0 FP) |
| `l2_spoof_arp_dhcp.pcap` | ARP MAC-flip (`T1557.002`), Rogue DHCP, Spoofed DHCP MAC-flip, DHCP Starvation (`T1557`, cooldown-throttled) | None | 0 (0 FP) |
| `flow_exfil_vs_download.pcap` | Reverse-first-packet outbound exfiltration (`T1567`, 268.7x ratio) | None | 1 bulk download (0 FP) |

- **Precision:** `1.0000` (9 TP, 0 FP)
- **In-Envelope Recall:** `1.0000` (9/9)
- **Overall Recall (including 4 deliberate stealth-evasion cases):** `0.6923` (9/13, 4 FN)
- **False Positive Rate (FPR):** `0.0000` (0/6 benign hosts flagged, including inbound bulk CDN downloads and 200B ICMP Echo Replies)

---

## 3. ML Red-Team: Before (`v0.4.0`) vs. After (`v0.5.0`) Calibration Poisoning (`tests/test_ml_redteam.py`)

Measured on `LiveMLEngine` calibrated with 200 clean LAN profiles (`window_sec=10`, `contamination=0.01`), evaluating the identical stealth port-scan probe (`pkt_count=35, unique_ports=12, syn_count=30, avg_pkt_size=60B`) under `legacy` (`StandardScaler`, untrimmed) vs. `hardened` (`RobustScaler` + square-root stabilized Median/MAD trimming at `mad_threshold=4.0`, `max_reject_fraction=0.25`, Modified Z-score XAI):

| Poison Ratio | Poisoned / Total | Legacy `v0.4.0` Verdict (Score) | Legacy XAI (`ports`, `syn`) | Hardened `v0.5.0` Verdict (Score) | Hardened XAI (`ports`, `syn`) | Rejected Windows | Warning |
| :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **0% (Clean)** | `0 / 200` | **Detected** (`-0.015`) | `+12.56σ`, `+14.54σ` | **Detected** (`-0.015`) | `+6.74σ`, `+12.06σ` | `0 / 200` | No |
| **5%** | `10 / 210` | **Evaded** (`+0.043`) | `+3.78σ`, `+4.25σ` | **Detected** (`-0.015`) | `+6.74σ`, `+12.06σ` | `10 / 210` | **Yes** |
| **10%** | `22 / 222` | **Evaded** (`+0.072`) | `+2.72σ`, `+2.94σ` | **Detected** (`-0.015`) | `+6.74σ`, `+12.06σ` | `22 / 222` | **Yes** |
| **15%** | `35 / 235` | **Evaded** (`+0.080`) | `+2.14σ`, `+2.33σ` | **Detected** (`-0.015`) | `+6.74σ`, `+12.06σ` | `35 / 235` | **Yes** |
| **20%** | `50 / 250` | **Evaded** (`+0.093`) | `+1.81σ`, `+1.93σ` | **Detected** (`-0.015`) | `+6.74σ`, `+12.06σ` | `50 / 250` | **Yes** |
| **30%** | `85 / 285` | **Evaded** (`+0.094`) | `+1.35σ`, `+1.48σ` | **Evaded** (`+0.040`) | `+6.74σ`, `+11.18σ` | `71 / 285` *(25% cap)* | **Yes (Cap)** |

### Clean Varied Benign LAN FPR Guard (`400` train -> `400` held-out test)
Multi-modal benign LAN workload (65% browsing, 20% high-volume video streaming/downloads up to 220 pkts, 10% multi-tab HTTPS bursts, 5% DNS/control):

| Engine Mode | Raw Samples | Rejected Windows | Retained Samples | Calibration Warning | Held-Out Benign FPR |
| :--- | :---: | :---: | :---: | :---: | :---: |
| Legacy `v0.4.0` (`StandardScaler`) | 400 | `0` (0.0%) | 400 | No | **0.0225** (`9 / 400`) |
| Hardened `v0.5.0` (`RobustScaler` + MAD) | 400 | `10` (2.5%) | 390 | No | **0.0450** (`18 / 400`) |

### Documented Threat Model, Breakdown Point & Residual Blind Spots
1. **Poisoning Breakdown Point (>25% Contamination):** `LiveMLEngine` enforces `max_reject_fraction = 0.25` (aligned with `RobustScaler`'s 25% IQR breakdown point) so legitimate bursty calibration sets are never over-pruned. Consequently, the engine cleanly neutralizes **5%–20%** calibration poisoning (`-0.015` score, `100%` of injected scan windows rejected), but breaks down at **30% poisoning** (`71/285` capped, leaving 14 poisoned windows in training) while emitting an explicit `"Rejection cap reached"` `calibration_warning`.
2. **Robustness vs. Benign FPR Trade-Off:** On heavy-tailed multi-modal benign traffic, MAD trimming rejects `2.5%` of extreme benign streaming windows, shifting held-out benign FPR modestly from `2.25%` to `4.50%` (still bounded `<5%`).
3. **Threshold-Hugging & Mimicry:** Traffic staying strictly below heuristic boundaries (`<80` SYNs/5s, `<12` auth SYNs/30s, `<15` unique ports per IP, `<20`-char DNS labels, `<48B` ICMP payloads, high-jitter C2 `>1.5s` stdev, outbound exfiltration padded with inbound chaff `<10x` ratio, or ML mimicry padding large ACKs to mask low-rate probes) evades detection.
4. **Low-and-Slow Distributed Scans & C2 Overlap:** Splitting probes across many source IPs (`<15` ports per source IP and `<50` SYNs/15s aggregate) evades per-IP slow-scan and rapid distributed flood tracking; strictly periodic single-target scans (`0.00s` jitter) can trigger both `T1595.001` and `T1071`.

---

## 4. Engine Throughput & Concurrency Stress (`benchmarks/stress_test.py` + `tests/test_stress_concurrency.py`)

- **Core Threat Engine Throughput:** `50,000` multi-detector events in `~0.9–1.1s` (**46k–54k events/sec**), peak traced RAM **11.10 MB**.
- **Concurrency & Crash Resilience (Verified via `pytest`):**
  - Simultaneous `alert_queue` and `ips_queue` saturation with disk spillover (`enqueue_ips_command`) drains all 40 spilled blocks cleanly.
  - 6 concurrent writer threads vs. 3 concurrent drainer threads (90 IPS commands) complete with zero lost commands, zero leftover `.tmp`/`.processing` files, and clean mid-drain crash recovery.
  - Real `SIGTERM` and `SIGINT` subprocess shutdown drains queued alerts, IPS blocks, and SQLite `db_buffer` with exit code `0` and zero corrupted JSON/SQLite state.
  - `FlowTable` handles `15,000` rapid unique flows under `max_flows=200` with LRU retention and idle TTL resets.

---

## 5. Reproduction Commands

```bash
# Full automated test suite (53 tests, rootless)
./venv/bin/pytest -v

# Regenerate adversarial PCAP fixtures
./venv/bin/python sample_pcaps/generate_adversarial_pcaps.py

# Core engine throughput & memory stress test
./venv/bin/python benchmarks/stress_test.py

# Single-capture CIC-IDS2017 benchmark
./venv/bin/python benchmarks/run_benchmark.py \
  --csv data/Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv --max-rows 100000

# Cross-capture benchmark (zero same-file leakage)
./venv/bin/python benchmarks/run_benchmark.py \
  --train-csv data/Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv \
  --test-csv benchmarks/data/Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv \
  --max-rows 100000
```
