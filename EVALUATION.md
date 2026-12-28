# NetSentinel v0.7.0 Evaluation, Red-Team & Benchmark Report

All metrics below are directly measured on the `v0.7.0` codebase (`64/64` passing tests in `pytest -v`, Python 3.12, macOS/Darwin).

## 1. Suricata `eve.json` Hybrid Mode, Local IOC & Custom Rules (`tests/test_v070_hybrid_ioc_rules.py`)

### 1.1 Hybrid Ingestion Throughput & Benign FPR (`10,000` mixed EVE events)
Measured via `SuricataEveIngestor.ingest_file()` over `10,000` benign `flow`, `dns`, `tls`, and `http` Suricata `eve.json` records with BOTH `IOCMatcher` (`sample_pcaps/sample_iocs.json`) and `CustomRuleEngine` (`sample_pcaps/sample_rules.json`) active:

| Workload | Events Parsed | Elapsed | Throughput | Benign False Positives |
| :--- | :---: | :---: | :---: | :---: |
| Suricata `eve.json` (mixed `flow`/`dns`/`tls`/`http` + IOC + Custom Rules) | `10,000` | `0.1235s` | **`80,947 events/sec`** | **`0 / 10,000` (0.0000 FPR)** |

### 1.2 Multi-Stage `sample_eve.json` Hybrid Replay (1-Second Rootless Verification)
Replaying `sample_pcaps/sample_eve.json` (`10` events: 4 benign, 6 multi-stage attack events across `alert`, `dns`, `tls`, `http`, `flow`) with `sample_iocs.json` and `sample_rules.json`:
- **Kill-Chain Correlation:** Automatically triggers `CRITICAL | KILL-CHAIN` on `10.50.0.15` spanning Suricata recon `alert` (`T1046`) -> NetSentinel DNS tunneling (`T1071.004`) + IOC domain -> IOC TLS SNI/JA3 (`T1071.001`) + HTTP implant custom rule (`NS-CUSTOM-003`) -> asymmetric outbound flow exfiltration (`T1567`) + reverse-shell port rule (`NS-CUSTOM-001`), using original Suricata ISO-8601 timestamps.
- **Benign Guard:** `0 / 3` benign hosts (`192.168.1.40`–`192.168.1.42`) flagged; `0 / 4` alerts on benign-only EVE replay.
- **Operational Resilience:** Malformed/truncated NDJSON lines counted and skipped cleanly; live `--follow` handles both inode rotation (`mv` + recreate) and copytruncate shrink without losing events.

### 1.3 Local IOC Matcher & Declarative Custom Rule Engine Validation
- **IOC Formats:** JSON, CSV, newline TXT (comments/blanks/auto-detection), and directory loading; malformed entries safely skipped (`malformed_entries` counter).
- **Exact Boundary Verification:** Parent-domain suffix matching (`c2.evil.example` -> matches `evil.example`) with **0 substring false matches** (`notevil.example` -> no match), O(1) IPv4/IPv6 & JA3 lookup, CIDR subnet matching, and bounded per-`(src_ip, indicator)` cooldowns.
- **Declarative Rule Safety:** 14 operators (`eq`, `neq`, `in`, `not_in`, `contains`, `icontains`, `startswith`, `endswith`, `regex`, `gt`, `gte`, `lt`, `lte`, `cidr_match`) with zero `eval`/`exec`, strict load-time schema/regex/CIDR validation, dotted nested field resolution, and bounded cooldown maps.

### 1.4 Hybrid-Mode Boundaries & Honest Limitations
- **Sensor Telemetry Dependence:** In hybrid `eve.json` mode, detection fidelity depends on upstream Suricata sensor visibility, signature sets, and enabled EVE loggers (`alert`, `dns`, `flow`, `tls`, `http`).
- **Offline IOC Hygiene:** Local IOC feeds have zero API-key/network dependencies by design, so operators are responsible for curating, refreshing, and expiring local indicator files to avoid stale matches.

---

## 2. CIC-IDS2017 ML Benchmarks (`benchmarks/run_benchmark.py`)

### 2.1 Single-Capture Evaluation (Sequential Split — PortScan)
- **Dataset:** `CIC-IDS2017 (Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv)`
- **Flows:** 100,000 (Benign: 87,512, Attack: 12,488)
- **Split:** 70% Train / 30% Test (Sequential capture-order split; `Timestamp` column absent in MachineLearningCVE export)

| Model | Precision | Recall | F1-Score | ROC-AUC | FPR | Latency (ms / 1k flows) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| Isolation Forest (Raw 78 feat.) | 0.0000 | 0.0000 | **0.0000** | 0.5286 | 0.0485 | 6.54 |
| Isolation Forest (Core 11 feat. + Log) | 0.5601 | 0.0973 | **0.1658** | 0.9275 | 0.0518 | 9.90 |
| Random Forest (Supervised) | 1.0000 | 0.9996 | **0.9998** | 1.0000 | 0.0000 | 1.91 |
| Logistic Regression (Linear) | 0.9993 | 0.4414 | **0.6123** | 0.9330 | 0.0002 | 0.10 |

### 2.2 Cross-Capture Evaluation (`--train-csv` -> `--test-csv`, Zero Same-File Leakage)
- **Train CSV:** `data/Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv` (100,000 flows)
- **Test CSV:** `benchmarks/data/Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv` (100,000 flows)

| Model | Precision | Recall | F1-Score | ROC-AUC | FPR | Latency (ms / 1k flows) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| Isolation Forest (Raw 78 feat.) | 0.6138 | 0.1900 | **0.2902** | 0.7103 | 0.1886 | 5.17 |
| Isolation Forest (Core 11 feat. + Log) | 0.6331 | 0.2419 | **0.3500** | 0.6981 | 0.2210 | 7.40 |
| Random Forest (Supervised) | 1.0000 | 0.6062 | **0.7549** | 0.8159 | 0.0000 | 1.40 |
| Logistic Regression (Linear) | 0.9990 | 0.5078 | **0.6733** | 0.7634 | 0.0008 | 0.08 |

---

## 3. Adversarial PCAP Replay Delta (`sample_pcaps/` + `tests/test_adversarial_pcap_replay.py`)

Five deterministic PCAP scenarios (14 labeled attacks: 11 in-envelope + 3 remaining stealth blind spots; 7 benign actor groups) under the default `balanced` policy:

| Metric | `v0.5.0` Baseline | `v0.6.0` / `v0.7.0` | Delta |
| :--- | :---: | :---: | :---: |
| **Precision** | `1.0000` (9 TP, 0 FP) | **`1.0000`** (11 TP, 0 FP) | `0.0000` |
| **In-Envelope Recall** | `1.0000` (9 / 9) | **`1.0000`** (11 / 11) | +2 attack classes closed |
| **Overall Recall (incl. 3 blind spots)** | `0.6429` (9 / 14) | **`0.7857`** (11 / 14) | **+14.29 pp** |
| **PCAP Suite Benign FPR** | `0.0000` (0 / 7) | **`0.0000`** (0 / 7) | `0.0000` |
| **Extended C2 Irregular-Browsing Guard (203 sessions)** | — | **`0.0000`** (`0 / 203` FP) | Verified |
| **Extended Multi-Client Server Guard (50 clients -> 80/443/22)** | — | **`0.0000`** (`0 / 50` FP) | Verified |

---

## 4. ML Red-Team: Calibration Poisoning (`v0.4.0` Legacy vs. Hardened `RobustScaler` + MAD)

Stealth port-scan probe (`pkt_count=35, unique_ports=12, syn_count=30, avg_pkt_size=60B`) against 200 clean LAN profiles (`window_sec=10`, `contamination=0.01`):

| Poison Ratio | Legacy `v0.4.0` (`StandardScaler`) | Hardened (`RobustScaler` + MAD) | Rejected Windows | Warning |
| :---: | :---: | :---: | :---: | :---: |
| **0%** | **Detected** (`-0.015`) | **Detected** (`-0.015`) | `0 / 200` | No |
| **5%** | **Evaded** (`+0.043`) | **Detected** (`-0.015`) | `10 / 210` | **Yes** |
| **10%** | **Evaded** (`+0.072`) | **Detected** (`-0.015`) | `22 / 222` | **Yes** |
| **15%** | **Evaded** (`+0.080`) | **Detected** (`-0.015`) | `35 / 235` | **Yes** |
| **20%** | **Evaded** (`+0.093`) | **Detected** (`-0.015`) | `50 / 250` | **Yes** |
| **30%** | **Evaded** (`+0.094`) | **Evaded** (`+0.040`) | `71 / 285` *(25% cap)* | **Yes (Cap)** |

- **Clean Varied Benign LAN FPR (`400` held-out multi-modal profiles):** Legacy `0.0225` (`9/400`) vs. Hardened `0.0450` (`18/400`, `2.5%` trimmed, `warn=False`).

---

## 5. Core Engine Throughput & Concurrency Stress (`benchmarks/stress_test.py`)

- **Core Multi-Detector Engine Throughput:** `50,000` events in `~0.9–1.0s` (**~48k–54k events/sec**), peak traced RAM **11.10 MB**.
- **Concurrency & Crash Resilience:** Simultaneous queue saturation + disk spillover, 6-writer vs 3-drainer IPS command race + mid-drain crash recovery, real `SIGTERM`/`SIGINT` subprocess drain, and 15,000-flow `FlowTable` churn all verified via `pytest`.

---

## 6. Reproduction Commands

```bash
# 1-second rootless Suricata eve.json hybrid test (IOC + custom rules + kill-chain)
./venv/bin/python -m netsentinel.suricata \
  --eve sample_pcaps/sample_eve.json \
  --ioc-feed sample_pcaps/sample_iocs.json \
  --rules sample_pcaps/sample_rules.json

# 30-second rootless PCAP demo
./venv/bin/python -m netsentinel.replay --demo

# Full automated test suite (64 tests, rootless)
./venv/bin/pytest -v

# Core engine throughput & memory stress test
./venv/bin/python benchmarks/stress_test.py
```
