# NetSentinel v0.6.0 Evaluation, Red-Team & Benchmark Report

All metrics below are directly measured on the `v0.6.0` codebase (`58/58` passing tests in `pytest -v`, Python 3.12, macOS/Darwin).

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
- **Cross-Attack Degradation:** Random Forest drops from `0.9998` F1 (in-capture PortScan) to `0.7549` F1 (`0.6062` recall) when evaluated on unseen DDoS traffic, motivating NetSentinel's hybrid rule/stateful + unsupervised baseline architecture.

---

## 2. Adversarial PCAP Replay Delta: `v0.5.0` vs. `v0.6.0` (`sample_pcaps/` + `tests/test_adversarial_pcap_replay.py`)

Five deterministic PCAP scenarios (14 labeled attacks: 11 in-envelope + 3 remaining stealth blind spots; 7 benign actor groups) replayed rootless through `NetSentinelDaemon.process_packet()` under the default `balanced` policy:

| PCAP Scenario | Detected Attacks (`v0.6.0`) | Newly Closed in `v0.6.0` | Remaining Stealth Blind Spots | Benign Actors (FP) |
| :--- | :--- | :--- | :--- | :---: |
| `low_and_slow_scan.pcap` | Single-source slow scan (`T1595.001`), distributed SYN flood (`T1498`), **distributed low-and-slow scan (`T1595.001`)** | Distributed low-and-slow scan (6 IPs x 3 ports / 340s) + eliminated periodic-scan C2 false double-alert | None | 2 groups incl. 10 web clients (0 FP) |
| `tunneling_dns_icmp.pcap` | High-entropy/long DNS (`T1071.004`), oversized/high-entropy ICMP Echo (`T1095`) | — | Short 16-char DNS chunks (`<20` char gate), 32B ICMP chunks (`<48B` gate) | 3 (0 FP) |
| `c2_beaconing_jittered.pcap` | Tight low-jitter C2 (`10s ± 0.38s`, `T1071`), **proportional-jitter C2 (`20s ± 25%`, `CV=0.20`, `T1071`)** | Cobalt Strike / Sliver style 20%–35% proportional-jitter C2 | Ultra-high `>60%` jitter C2 (`CV=0.72`, `spread=6.2x`) | 1 irregular browser (0 FP) |
| `l2_spoof_arp_dhcp.pcap` | ARP MAC-flip (`T1557.002`), Rogue DHCP, Spoofed DHCP MAC-flip, DHCP Starvation (`T1557`) | — | None | 0 (0 FP) |
| `flow_exfil_vs_download.pcap` | Reverse-first-packet outbound exfiltration (`T1567`, 268.7x ratio) | — | None | 1 bulk CDN download (0 FP) |

### Summary Delta (`v0.5.0` -> `v0.6.0`, Identical 14-Attack / 7-Benign-Group Suite)

| Metric | `v0.5.0` Baseline | `v0.6.0` Hardened | Delta |
| :--- | :---: | :---: | :---: |
| **Precision** | `1.0000` (9 TP, 0 FP) | **`1.0000`** (11 TP, 0 FP) | `0.0000` |
| **In-Envelope Recall** | `1.0000` (9 / 9) | **`1.0000`** (11 / 11) | +2 attack classes covered |
| **Overall Recall (incl. blind spots)** | `0.6429` (9 / 14) | **`0.7857`** (11 / 14) | **+14.29 pp** |
| **PCAP Suite Benign FPR** | `0.0000` (0 / 7) | **`0.0000`** (0 / 7) | `0.0000` |
| **Extended C2 Irregular-Browsing Guard (203 sessions)** | — | **`0.0000`** (`0 / 203` FP) | Verified |
| **Extended Multi-Client Server Guard (50 clients -> 80/443/22)** | — | **`0.0000`** (`0 / 50` FP) | Verified |

### Rootless Demo Mode Verification (`python -m netsentinel.replay --demo`, `lab` profile)
- **Packets Replayed:** `244` across all 5 bundled PCAPs in **`0.30s`** (zero `sudo`, `dry_run_ips=True`).
- **Alerts Persisted (JSONL + CEF + SQLite):** `18` total (`CRITICAL=7, HIGH=11`) across 8 MITRE ATT&CK codes: `T1071(2)`, `T1071.004(1)`, `T1095(1)`, `T1498(1)`, `T1557(3)`, `T1557.002(1)`, `T1567(1)`, `T1595.001(8)`.

---

## 3. ML Red-Team: Before (`v0.4.0`) vs. After (`v0.5.0`/`v0.6.0`) Calibration Poisoning (`tests/test_ml_redteam.py`)

Measured on `LiveMLEngine` calibrated with 200 clean LAN profiles (`window_sec=10`, `contamination=0.01`), evaluating the identical stealth port-scan probe (`pkt_count=35, unique_ports=12, syn_count=30, avg_pkt_size=60B`) under `legacy` (`StandardScaler`, untrimmed) vs. `hardened` (`RobustScaler` + square-root stabilized Median/MAD trimming at `mad_threshold=4.0`, `max_reject_fraction=0.25`, Modified Z-score XAI):

| Poison Ratio | Poisoned / Total | Legacy `v0.4.0` Verdict (Score) | Legacy XAI (`ports`, `syn`) | Hardened Verdict (Score) | Hardened XAI (`ports`, `syn`) | Rejected Windows | Warning |
| :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **0% (Clean)** | `0 / 200` | **Detected** (`-0.015`) | `+12.56σ`, `+14.54σ` | **Detected** (`-0.015`) | `+6.74σ`, `+12.06σ` | `0 / 200` | No |
| **5%** | `10 / 210` | **Evaded** (`+0.043`) | `+3.78σ`, `+4.25σ` | **Detected** (`-0.015`) | `+6.74σ`, `+12.06σ` | `10 / 210` | **Yes** |
| **10%** | `22 / 222` | **Evaded** (`+0.072`) | `+2.72σ`, `+2.94σ` | **Detected** (`-0.015`) | `+6.74σ`, `+12.06σ` | `22 / 222` | **Yes** |
| **15%** | `35 / 235` | **Evaded** (`+0.080`) | `+2.14σ`, `+2.33σ` | **Detected** (`-0.015`) | `+6.74σ`, `+12.06σ` | `35 / 235` | **Yes** |
| **20%** | `50 / 250` | **Evaded** (`+0.093`) | `+1.81σ`, `+1.93σ` | **Detected** (`-0.015`) | `+6.74σ`, `+12.06σ` | `50 / 250` | **Yes** |
| **30%** | `85 / 285` | **Evaded** (`+0.094`) | `+1.35σ`, `+1.48σ` | **Evaded** (`+0.040`) | `+6.74σ`, `+11.18σ` | `71 / 285` *(25% cap)* | **Yes (Cap)** |

### Clean Varied Benign LAN FPR Guard (`400` train -> `400` held-out test)
- **Legacy (`StandardScaler`):** `0/400` trimmed (`0.0%`), `warn=False`, **FPR = `0.0225` (`9/400`)**
- **Hardened (`RobustScaler` + MAD):** `10/400` trimmed (`2.5%`), `warn=False`, **FPR = `0.0450` (`18/400`)**

### Honest Remaining Limitations & Residual Blind Spots
1. **Ultra-High-Jitter & Port-Hopping C2:** Beacons with `>50%–60%` jitter (`CV > 0.35`, `spread > 3.0x`) or beacons rotating destination ports on every callback evade `C2BeaconTracker` (port keying prevents periodic port scans from falsely firing C2 alerts).
2. **Low-Volume Covert Channels:** Short DNS tunnel labels (`<20` chars under `balanced`) and small ICMP Echo chunks (`<48B`) stay below entropy gates to preserve zero benign FPR.
3. **Encrypted Payload Inspection & Packet-Layer Visibility:** NetSentinel inspects metadata/SNI/JA4/flow ratios rather than decrypting TLS/SSH payloads (`BruteForceTracker` observes TCP SYN connection bursts, not application-layer login failures).
4. **High-Contamination Calibration Poisoning (>25%):** `max_reject_fraction=0.25` prevents over-pruning bursty benign networks, so 30%+ calibration poisoning causes evasion while emitting a `"Rejection cap reached"` warning.
5. **Threshold-Hugging & Mimicry:** Staying strictly under heuristic thresholds (`<80` SYNs/5s, `<12` auth SYNs/30s, chaff-padded exfiltration `<10x` ratio, or ACK-padded ML mimicry) remains an inherent boundary of metadata-only NDR.

---

## 4. Engine Throughput & Concurrency Stress (`benchmarks/stress_test.py` + `tests/test_stress_concurrency.py`)

- **Core Threat Engine Throughput:** `50,000` multi-detector events in `~0.9–1.0s` (**~48k–54k events/sec**), peak traced RAM **11.10 MB**.
- **Concurrency & Crash Resilience:** Queue saturation + disk spillover (`40/40` blocked), 6 writers vs 3 drainers (`90/90` commands, zero lost commands, mid-drain crash recovery), real `SIGTERM`/`SIGINT` subprocess drain with exit code `0`, and `15,000`-flow `FlowTable` LRU/TTL churn all verified via `pytest`.

---

## 5. Reproduction Commands

```bash
# 30-second rootless demo (no sudo required)
./venv/bin/python -m netsentinel.replay --demo

# Rootless demo with live Web SOC Console (http://127.0.0.1:8000)
./venv/bin/python -m netsentinel.run --demo --replay-speed 2.0

# Full automated test suite (58 tests, rootless)
./venv/bin/pytest -v

# Core engine throughput & memory stress test
./venv/bin/python benchmarks/stress_test.py

# Cross-capture CIC-IDS2017 benchmark (zero same-file leakage)
./venv/bin/python benchmarks/run_benchmark.py \
  --train-csv data/Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv \
  --test-csv benchmarks/data/Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv \
  --max-rows 100000
```
