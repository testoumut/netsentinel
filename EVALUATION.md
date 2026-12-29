# NetSentinel v1.0.0 Evaluation, Soak, Red-Team & Research Benchmark Report

All metrics below are directly measured on the `v1.0.0` codebase (`84/84` passing tests in `pytest -v`, `86.90%` active production line coverage, `0` static audit issues, Python 3.12, macOS/Darwin). For full systems design, STRIDE analysis, and ML derivations, see [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md), [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md), and [`docs/RESEARCH_NOTE.md`](docs/RESEARCH_NOTE.md).

## 0. `v1.0.0` Production Soak Test, 5-Stage Kill-Chain Lab & CI/CD Gate

### 0.1 250,000-Event Continuous Memory & Throughput Soak Test (`benchmarks/soak_test.py`)
Measured across `250,000` mixed packet & Suricata EVE events over `75.34 s` (14 five-second `tracemalloc` intervals after steady-state warmup; raw artifact: [`benchmarks/results/v100_soak_results.json`](benchmarks/results/v100_soak_results.json)):

| Metric | Measured Result (`v1.0.0`) | Production Guard |
| :--- | :---: | :---: |
| **Events Processed / Elapsed** | `250,000` events in `75.34 s` | `>= 250k` / `>= 60 s` |
| **Steady Throughput (under `tracemalloc`)** | `3,318.4 events/sec` (`3,278`–`3,353` range) | Flat (`< 2.5%` variance) |
| **Heap Memory (`initial -> peak -> final`)** | `10.9148 MB -> 12.7161 MB -> 11.6567 MB` | Bounded LRU/deques |
| **Post-GC Leak Delta** | **`+0.7419 MB`** | **`<= 1.50 MB` PASS** |
| **Process RSS Stability** | `213.453 MB` (flat across all 14 intervals) | Zero RSS drift |
| **Event Latency (`P50 / P90 / P99 / Mean`)** | `0.4078 / 0.5329 / 0.7440 / 0.3142 ms` | Sub-millisecond P99 |
| **Bounded Queue Backpressure (`12.5k` burst)** | `maxsize=10,000`, `2,500` safely shed | Zero OOM / exact drops |

### 0.2 Autonomous 5-Stage Kill-Chain Lab & `v0.9.0`–`v1.0.0` Verification (`tests/test_v100_e2e_killchain_lab.py`)
- **5-Stage End-to-End Adversary Simulation:** Verified rootlessly against live `NetSentinelDaemon`: Distributed Low-and-Slow Recon (`T1595.001`) $\to$ SSH Auth Burst (`T1110`) $\to$ DNS/ICMP Covert Tunneling (`T1071.004`/`T1095`) $\to$ Asymmetric Outbound Flow Exfiltration (`T1567`) $\to$ `CRITICAL | KILL-CHAIN` elevation $\to$ automatic dry-run IPS block lease & TTL unblock transition $\to$ full Markdown/JSON `IncidentReportGenerator` capture.
- **Incident Report Exporter (`netsentinel/reporting.py`):** Verified end-to-end on rootless `--demo` alerts (`18` alerts, `8` MITRE techniques) generating sanitized Markdown in **`28.0 ms`** and structured JSON in **`28.1 ms`** (CLI subprocess roundtrip), with strict Markdown link/HTML/table-break neutralization and malformed-JSONL/SQLite tolerance.
- **Upgraded Offline Web SOC (`netsentinel/web.py`):** All `/api/mitre-matrix`, `/api/timeline`, `/api/ml-status`, `/api/system-health`, and `/api/report?format=markdown|json` endpoints enforce `X-API-Key` authentication (`401` when missing/invalid); `/healthz` returns minimal liveness status without secrets; UI is verified 100% offline (zero external CDN tags), XSS-safe (zero `innerHTML`/`outerHTML`/`document.write`), and uses authenticated `fetch()` + Blob downloads (zero `?token=` query leaks).
- **Non-Root Docker Lab, Sidecar & Multi-Job CI (`.github/workflows/ci.yml`):** Multi-stage Python `3.12-slim` image running as non-root `USER netsentinel` with `/healthz` `HEALTHCHECK`, `cap_drop: ALL`, `no-new-privileges:true`, loopback-only host bind (`127.0.0.1:8000:8000`), and zero hardcoded secrets; 3-job GitHub Actions CI covering `ruff`, `bandit`, Python 3.10–3.12 `pytest --cov-fail-under=85`, and live Docker container `/healthz` + `SIGTERM` smoke testing.

---

## 1. Leakage-Free 10-Seed ML Robustness, FPR Calibration & Concept Drift (`benchmarks/research_eval.py`)

Evaluated across `N = 10` independent seeds with strict disjoint **Train / Validation / Held-Out Test** splits (`alpha = 0.05` target benign FPR, multi-modal 4-class benign LAN traffic; raw artifact: [`benchmarks/results/v080_research_results.json`](benchmarks/results/v080_research_results.json)):

### 1.1 Calibration Poisoning Sweep (`0%`–`35%`, Stealth Scan Recall `mean ± std`)
| Poison Ratio | Legacy `v0.4.0` (`StandardScaler`) | Hardened IF `v0.5.0` (`RobustScaler` + MAD) | `v0.8.0` Ensemble (Internal Unsup. $\tau$) | `v0.8.0` Ensemble (Clean Val $\tau$, $\alpha=0.05$) | `v0.8.0` Val-$\tau$ Benign FPR |
| :---: | :---: | :---: | :---: | :---: | :---: |
| **0%** | `1.0000 ± 0.0000` | `1.0000 ± 0.0000` | `1.0000 ± 0.0000` | `1.0000 ± 0.0000` | `0.0543 ± 0.0208` |
| **5%** | **`0.3800 ± 0.1007`** | `1.0000 ± 0.0000` | `1.0000 ± 0.0000` | `1.0000 ± 0.0000` | `0.0467 ± 0.0230` |
| **15%** | `0.1313 ± 0.0595` | `1.0000 ± 0.0000` | `1.0000 ± 0.0000` | `1.0000 ± 0.0000` | `0.0523 ± 0.0196` |
| **25%** | `0.0593 ± 0.0266` | `1.0000 ± 0.0000` | `1.0000 ± 0.0000` | `1.0000 ± 0.0000` | `0.0467 ± 0.0189` |
| **30%** | `0.0647 ± 0.0269` | `0.5427 ± 0.1392` | **`0.8627 ± 0.0744`** | `1.0000 ± 0.0000` | `0.0500 ± 0.0191` |
| **35%** | `0.0267 ± 0.0201` | `0.2367 ± 0.1196` | **`0.4800 ± 0.1639`** | `0.9640 ± 0.0556` | `0.0503 ± 0.0184` |

### 1.2 Adaptive Mimicry Evasion, Leave-One-Attack-Out & Concept Drift Recovery
- **Adaptive Mimicry (`0%`–`90%` benign blending):** All three pipelines hold `>0.995` recall through `50%` blending, drop to `0.6200`–`0.7247` at `75%`, and degrade below `0.10` at `90%` (`Legacy: 0.0807`, `Hardened IF: 0.0927`, `v0.8.0 Ensemble: 0.0893`).
- **Leave-One-Attack-Out Macro Generalization (4 unseen anomaly families):** Unsupervised `v0.8.0` (`w=0.5`, `val_benign`-only $\tau$) achieves **`0.8448 ± 0.2827`** macro recall (`FPR = 0.0530 ± 0.0117`), Validation-guided LOAO achieves **`0.8279 ± 0.2794`** (`FPR = 0.0561 ± 0.0144`), and Hardened IF `v0.5.0` achieves `0.7983 ± 0.2779`. Joint-interaction `dns_beacon_burst` remains hardest for ML alone (`0.379`–`0.393`), motivating stateful C2/DNS detectors.
- **Concept Drift (`PSI` + Bonferroni-gated two-sample `KS`):**
  - Stationary Regime A: `PSI = 0.0963 ± 0.0377`, `KS = 0.1400 ± 0.0274`, **`0.0000 ± 0.0000`** false `SEVERE_DRIFT` rate (`0/10` seeds).
  - Shifted Regime B (high-throughput video/backup): `PSI = 1.2743 ± 0.1123`, `KS = 0.6550 ± 0.0303`, **`1.0000 ± 0.0000`** detection (`10/10` seeds) in `39.0 ± 9.9` windows.
  - Recalibration recovery on held-out Test B: Benign FPR drops from **`0.6687 ± 0.0100`** to **`0.0473 ± 0.0178`** while stealth-scan recall stays `1.0000 ± 0.0000`.
- **Component Ablation (`15%` poisoning, 4-family test):** Full `v0.8.0` (`F1 = 0.9017 ± 0.0271`, `FPR = 0.0530 ± 0.0195`) outperforms `IF-Only w=1` (`0.8879`), `Stat-Only w=0` (`0.8319`, `0.0167` on `dns_beacon_burst`), and `Uncalibrated IF` (`0.8838`, `2.2x` higher FPR std `± 0.0430`). Without a clean validation set, removing MAD trimming collapses F1 to **`0.2859 ± 0.1462`** (`Recall = 0.1750`).

---

## 2. Suricata `eve.json` Hybrid Mode, Local IOC & Custom Rules (`tests/test_v070_hybrid_ioc_rules.py`)

### 2.1 Hybrid Ingestion Throughput & Benign FPR (`10,000` mixed EVE events)
Measured via `SuricataEveIngestor.ingest_file()` over `10,000` benign `flow`, `dns`, `tls`, and `http` Suricata `eve.json` records with BOTH `IOCMatcher` (`sample_pcaps/sample_iocs.json`) and `CustomRuleEngine` (`sample_pcaps/sample_rules.json`) active:

| Workload | Events Parsed | Elapsed | Throughput | Benign False Positives |
| :--- | :---: | :---: | :---: | :---: |
| Suricata `eve.json` (mixed `flow`/`dns`/`tls`/`http` + IOC + Custom Rules) | `10,000` | `0.1235s` | **`80,947 events/sec`** | **`0 / 10,000` (0.0000 FPR)** |

### 2.2 Multi-Stage `sample_eve.json` Hybrid Replay & Operational Boundaries
- **Kill-Chain Correlation:** Replaying `sample_pcaps/sample_eve.json` triggers `CRITICAL | KILL-CHAIN` on `10.50.0.15` spanning Suricata recon `alert` (`T1046`) -> NetSentinel DNS tunneling (`T1071.004`) + IOC domain -> IOC TLS SNI/JA3 (`T1071.001`) + HTTP implant rule (`NS-CUSTOM-003`) -> asymmetric outbound flow exfiltration (`T1567`) + reverse-shell port rule (`NS-CUSTOM-001`), with `0 / 3` benign hosts flagged.
- **Hybrid Boundaries:** Detection fidelity depends on upstream Suricata sensor visibility and enabled EVE loggers; offline IOC feeds require operator curation/refreshing.

---

## 3. CIC-IDS2017 ML Benchmarks (`benchmarks/run_benchmark.py`)

### 3.1 Single-Capture Evaluation (Sequential Split — PortScan)
- **Dataset:** `CIC-IDS2017 (Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv)` (`100,000` flows: 87,512 benign, 12,488 attack; 70/30 sequential capture-order split)

| Model | Precision | Recall | F1-Score | ROC-AUC | FPR | Latency (ms / 1k flows) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| Isolation Forest (Raw 78 feat.) | 0.0000 | 0.0000 | **0.0000** | 0.5286 | 0.0485 | 6.54 |
| Isolation Forest (Core 11 feat. + Log) | 0.5601 | 0.0973 | **0.1658** | 0.9275 | 0.0518 | 9.90 |
| Random Forest (Supervised) | 1.0000 | 0.9996 | **0.9998** | 1.0000 | 0.0000 | 1.91 |
| Logistic Regression (Linear) | 0.9993 | 0.4414 | **0.6123** | 0.9330 | 0.0002 | 0.10 |

### 3.2 Cross-Capture Evaluation (`--train-csv` -> `--test-csv`, Zero Same-File Leakage)
- **Train CSV:** `PortScan` (`100,000` flows) -> **Test CSV:** `DDos` (`100,000` flows)

| Model | Precision | Recall | F1-Score | ROC-AUC | FPR | Latency (ms / 1k flows) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| Isolation Forest (Raw 78 feat.) | 0.6138 | 0.1900 | **0.2902** | 0.7103 | 0.1886 | 5.17 |
| Isolation Forest (Core 11 feat. + Log) | 0.6331 | 0.2419 | **0.3500** | 0.6981 | 0.2210 | 7.40 |
| Random Forest (Supervised) | 1.0000 | 0.6062 | **0.7549** | 0.8159 | 0.0000 | 1.40 |
| Logistic Regression (Linear) | 0.9990 | 0.5078 | **0.6733** | 0.7634 | 0.0008 | 0.08 |

---

## 4. Adversarial PCAP Replay Suite (`sample_pcaps/` + `tests/test_adversarial_pcap_replay.py`)

Five deterministic PCAP scenarios (14 labeled attacks: 11 in-envelope + 3 remaining stealth blind spots; 7 benign actor groups) under the default `balanced` policy:

| Metric | `v0.5.0` Baseline | `v0.6.0`–`v0.8.0` | Delta |
| :--- | :---: | :---: | :---: |
| **Precision** | `1.0000` (9 TP, 0 FP) | **`1.0000`** (11 TP, 0 FP) | `0.0000` |
| **In-Envelope Recall** | `1.0000` (9 / 9) | **`1.0000`** (11 / 11) | +2 attack classes closed |
| **Overall Recall (incl. 3 blind spots)** | `0.6429` (9 / 14) | **`0.7857`** (11 / 14) | **+14.29 pp** |
| **PCAP Suite Benign FPR** | `0.0000` (0 / 7) | **`0.0000`** (0 / 7) | `0.0000` |
| **Extended C2 Irregular-Browsing Guard (203 sessions)** | — | **`0.0000`** (`0 / 203` FP) | Verified |
| **Extended Multi-Client Server Guard (50 clients -> 80/443/22)** | — | **`0.0000`** (`0 / 50` FP) | Verified |

---

## 5. Core Engine Throughput & Concurrency Stress (`benchmarks/stress_test.py`)

- **Core Multi-Detector Engine Throughput (`v1.0.0`):** `50,000` events in `1.05 s` (**`47,821 events/sec`**), peak traced RAM **`11.10 MB`** (`current: 11.06 MB`) — zero hot-path overhead from `v0.8.0`–`v1.0.0` ML/drift, telemetry, or Web SOC upgrades.
- **Concurrency & Crash Resilience:** Simultaneous queue saturation + disk spillover, 6-writer vs 3-drainer IPS command race + mid-drain crash recovery, real `SIGTERM`/`SIGINT` subprocess drain, and 15,000-flow `FlowTable` churn all verified via `pytest`.

---

## 6. Reproduction Commands

```bash
# 10-seed leakage-free ML robustness, mimicry, LOAO, drift, and ablation study
./venv/bin/python benchmarks/research_eval.py --seeds 10

# 1-second rootless Suricata eve.json hybrid test (IOC + custom rules + kill-chain)
./venv/bin/python -m netsentinel.suricata \
  --eve sample_pcaps/sample_eve.json \
  --ioc-feed sample_pcaps/sample_iocs.json \
  --rules sample_pcaps/sample_rules.json

# 30-second rootless PCAP demo + Markdown/JSON Incident Report export
./venv/bin/python -m netsentinel.replay --demo
./venv/bin/python -m netsentinel.reporting --alerts logs/replay/alerts.jsonl --format md --out incident_report.md

# Full automated test suite (84 tests, rootless)
./venv/bin/pytest -v

# Core engine throughput & 250k-event continuous memory soak test
./venv/bin/python benchmarks/stress_test.py
./venv/bin/python benchmarks/soak_test.py --events 250000 --duration 65
```
