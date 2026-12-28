# NetSentinel v0.4.0 Evaluation, Red-Team & Benchmark Report

All metrics below are directly measured on the `v0.4.0` codebase (`51/51` passing tests in `pytest -v`, Python 3.12, macOS/Darwin).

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

## 3. ML Red-Team: Calibration Poisoning & Feature Evasion (`tests/test_ml_redteam.py`)

Measured on `LiveMLEngine` calibrated with 200 clean LAN profiles (`window_sec=10`, `contamination=0.01`), evaluating a stealth port-scan probe (`pkt_count=35, unique_ports=12, syn_count=30, avg_pkt_size=60B`):

| Calibration Poison Ratio | Poisoned Profiles Added | Flagged Anomaly? | Decision Score | `unique_ports` Z-score | `syn_ratio` Z-score |
| :---: | :---: | :---: | :---: | :---: | :---: |
| **0% (Clean)** | 0 | **Yes** | `-0.015` | `+12.56σ` | `+14.54σ` |
| **5%** | 10 | **No (Evaded)** | `+0.043` | `+3.78σ` | `+4.25σ` |
| **15%** | 35 | **No (Evaded)** | `+0.080` | `+2.14σ` | `+2.33σ` |
| **30%** | 85 | **No (Evaded)** | `+0.094` | `+1.35σ` | `+1.48σ` |

### Documented Threat Model & Blind Spots
1. **Calibration Poisoning Risk:** Because `LiveMLEngine` uses `contamination=0.01` on raw captured profiles, just **5%** attacker-injected scan profiles during `--calibrate` shifts `StandardScaler` variance enough to drop `syn_ratio` from `+14.54σ` to `+4.25σ` and flip the Isolation Forest verdict to normal (`+0.043`). **Mitigation guidance:** Run `--calibrate` only on a vetted, quiet LAN window and inspect the printed `calibration_source` / profile counts.
2. **Threshold-Hugging & Mimicry:** Traffic staying strictly below heuristic boundaries (`<80` SYNs/5s, `<12` auth SYNs/30s, `<15` unique ports per IP, `<20`-char DNS labels, `<48B` ICMP payloads, high-jitter C2 `>1.5s` stdev, or outbound exfiltration padded with inbound chaff to keep ratio `<10x`) evades deterministic rules.
3. **Low-and-Slow Distributed Scans:** Splitting probes across many source IPs (`<15` ports per source IP and `<50` SYNs/15s aggregate) evades per-IP slow-scan tracking and rapid distributed flood detection.
4. **Periodic Scans & C2 Overlap:** Strictly periodic port scans against one target IP (e.g., 1 probe every `15.0s`, `0.00s` jitter) can trigger both `T1595.001` and `T1071` simultaneously.

---

## 4. Engine Throughput & Concurrency Stress (`benchmarks/stress_test.py` + `tests/test_stress_concurrency.py`)

- **Core Threat Engine Throughput:** `50,000` multi-detector events in `0.93s` (**53,887 events/sec**), peak traced RAM **11.10 MB**.
- **Concurrency & Crash Resilience (Verified via `pytest`):**
  - Simultaneous `alert_queue` and `ips_queue` saturation with disk spillover (`enqueue_ips_command`) drains all 40 spilled blocks cleanly.
  - 6 concurrent writer threads vs. 3 concurrent drainer threads (90 IPS commands) complete with zero lost commands, zero leftover `.tmp`/`.processing` files, and clean mid-drain crash recovery.
  - Real `SIGTERM` and `SIGINT` subprocess shutdown drains queued alerts, IPS blocks, and SQLite `db_buffer` with exit code `0` and zero corrupted JSON/SQLite state.
  - `FlowTable` handles `15,000` rapid unique flows under `max_flows=200` with LRU retention and idle TTL resets.

---

## 5. Reproduction Commands

```bash
# Full automated test suite (51 tests, rootless)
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
