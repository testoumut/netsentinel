# NetSentinel v1.2.0 Evaluation, Native C++20, UNSW-NB15, Soak & Research Report

All metrics below are directly measured on the `v1.2.0` codebase (`93/93` passing tests in `pytest -v`, `89.20%` active production line coverage, `0` static audit issues, `0` C++20 compiler warnings, `0` ASan/UBSan errors, Python 3.12, macOS/Darwin arm64). For full systems design, STRIDE analysis, ML derivations, and the submission-ready LaTeX manuscript, see [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md), [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md), [`docs/RESEARCH_NOTE.md`](docs/RESEARCH_NOTE.md), and [`docs/paper/netsentinel_paper.tex`](docs/paper/netsentinel_paper.tex).

## 0. `v1.2.0` Native C++20 Hot-Path Acceleration & Python vs. C++20 Study (`benchmarks/native_vs_python_bench.py`)

Measured on `500,000` deterministic mixed TCP/UDP events (scans, floods, LRU evictions, Welford online IAT variance, and 8 flow features per event) and `100,000` mixed DNS/ICMP payload buffers across `3` warmup-excluded runs (`Darwin arm64`, Apple Clang 16 `-std=c++20 -O3 -fPIC -Wall -Wextra -Werror`; raw artifact: [`benchmarks/results/v120_native_bench.json`](benchmarks/results/v120_native_bench.json); figure: [`docs/figures/native_vs_python_throughput.png`](docs/figures/native_vs_python_throughput.png)):

| Workload / Backend | Mean Throughput (`± std`) | Elapsed (`s`) | Speedup vs. Python | Parity & Latency Notes |
| :--- | :---: | :---: | :---: | :--- |
| **500k Events — Pure Python Reference** | `415,498.0 ± 7,059.2 events/sec` | `1.2036 ± 0.0204` | `1.00x` | Baseline (`1,999` sweep, `299` dist-scan, `17,778` evictions) |
| **500k Events — C++20 Single-Event FFI** | `378,650.4 ± 1,652.7 events/sec` | `1.3205 ± 0.0058` | **`0.91x`** | Honest per-call `ctypes` FFI marshaling overhead (`~2.6 µs/call`) |
| **500k Events — C++20 Zero-Copy Batch** | **`11,476,400.1 ± 19,181.8 events/sec`** | **`0.0436 ± 0.0001`** | **`27.62x`** | Exact alert flags, `max_diff=6.94e-18`; 10k-chunk `P50=0.77 ms`, `P99=3.03 ms` |
| **100k Payloads — Python `Counter + log2`** | `160,623.8 ± 666.9 bufs/sec` | `0.6226 ± 0.0026` | `1.00x` | Mixed 32B–48B DNS + 160B encrypted/ICMP payloads |
| **100k Payloads — C++20 Single-Call FFI** | **`1,062,216.3 ± 12,672.8 bufs/sec`** | `0.0942 ± 0.0011` | **`6.61x`** | Stack 256-bin histogram (zero heap alloc); accelerates live `stress_test.py` |
| **100k Payloads — C++20 Batch FFI** | **`1,068,522.8 ± 28,616.2 bufs/sec`** | `0.0936 ± 0.0025` | **`6.65x`** | Exact entropy parity (`< 1e-12`) |

- **ASan + UBSan Hardening (`make -C native test-asan`):** `0` compiler warnings (`-Wall -Wextra -Werror`) and `0` AddressSanitizer / UndefinedBehaviorSanitizer errors across null/NaN/Inf ABI guards, Welford variance checks, detector parity checks, and a **100,000-unique-IP flood storm** (`active_sources=512/512`, `source_evictions=99,488`, `active_targets=128/128`, `target_evictions=99,872`).
- **Python Fallback & Coverage:** `netsentinel/native_bridge.py` achieves **`98.12%`** active line coverage across both `cpp20` and `python` fallback paths; `/api/system-health` exposes `"accelerator_backend": "cpp20" | "python"` and live native counters.

---

## 1. `v1.1.0` Real-World UNSW-NB15 Validation & Encrypted TLS (JA3/JA4) Inspection

### 1.1 Real-World UNSW-NB15 Leakage-Free Evaluation (`benchmarks/real_dataset_eval.py`, `N = 5` seeds)
Evaluated strictly on the official UNSW-NB15 CSVs (`UNSW_NB15_training-set.csv`: `82,332` flows partitioned into disjoint Calibration Train `4,000` & Validation `3,000` pools; `UNSW_NB15_testing-set.csv`: `175,341` flows held **100% untouched** across Exp R1–R3; 20 numeric non-label flow features; raw artifact: [`benchmarks/results/v110_unsw_nb15_results.json`](benchmarks/results/v110_unsw_nb15_results.json)):

| Poison $\epsilon$ | Legacy `v0.4.0` Recall / ROC-AUC | Hardened IF `v0.5.0` Recall / FPR | `v0.8+` Ens. ($\alpha=0.05$) Recall / FPR / ROC-AUC / PR-AUC | `v0.8+` Ens. ($\alpha=0.10$) Recall / FPR / F1 |
| :---: | :---: | :---: | :---: | :---: |
| **0%** | `0.0663 ± 0.0370` / `0.7248` | `0.5150 ± 0.0773` / `0.1008 ± 0.0537` | `0.4510 ± 0.0042` / `0.0350 ± 0.0021` / `0.7461` / `0.8887` | `0.5676 ± 0.0100` / `0.0893` / `0.7053` |
| **5%** | `0.0200 ± 0.0024` / `0.6882` | `0.5357 ± 0.0783` / `0.0995 ± 0.0402` | `0.4421 ± 0.0152` / `0.0336 ± 0.0025` / `0.7442` / `0.8885` | `0.5688 ± 0.0120` / `0.0855` / `0.7070` |
| **10%** | `0.0186 ± 0.0014` / `0.6377` | `0.5064 ± 0.0528` / `0.0834 ± 0.0214` | `0.4384 ± 0.0232` / `0.0341 ± 0.0029` / `0.7401` / `0.8858` | `0.5578 ± 0.0040` / `0.0892` / `0.6974` |
| **15%** | `0.0201 ± 0.0007` / `0.5990` | `0.3622 ± 0.0396` / `0.0740 ± 0.0043` | `0.3804 ± 0.0239` / `0.0364 ± 0.0038` / `0.7320` / `0.8791` | `0.5136 ± 0.0419` / `0.0915` / `0.6591` |
| **20%** | `0.0192 ± 0.0011` / `0.5448` | `0.1034 ± 0.0870` / `0.0701 ± 0.0054` | **`0.3491 ± 0.0159`** / `0.0403 ± 0.0145` / `0.7312` / `0.8737` | **`0.4452 ± 0.0311`** / `0.0927` / `0.5976` |
| **25%** | `0.0206 ± 0.0018` / `0.4799` | `0.0273 ± 0.0115` / `0.0239 ± 0.0193` | **`0.2650 ± 0.0832`** / `0.0514 ± 0.0108` / `0.7404` / `0.8471` | **`0.3910 ± 0.0243`** / `0.1127` / `0.5413` |
| **30%** | `0.0203 ± 0.0009` / `0.4243` | `0.0212 ± 0.0025` / `0.0083 ± 0.0015` | `0.1753 ± 0.0641` / `0.0559 ± 0.0111` / `0.6973` / `0.8090` | `0.3441 ± 0.0339` / `0.1179` / `0.4911` |

- **Per-Category Recall (Exp R2, `0%` $\alpha=0.05 / 0.10$ | `15%` Ens $\alpha=0.05$):** `Generic` (`0.9768`/`0.9852` | `0.9449`), `Backdoor` (`0.3784`/`0.6746` | `0.1559`), `DoS` (`0.3474`/`0.6420` | `0.1415`), `Analysis` (`0.3075`/`0.5765` | `0.1028`), `Exploits` (`0.1723`/`0.3292` | `0.0792`), `Fuzzers` (`0.1429`/`0.2703` | `0.1285`), `Reconnaissance` (`0.0806`/`0.1807` | `0.0356`), `Shellcode` (`0.0122`/`0.2800` | `0.0210`), `Worms` (`0.0385`/`0.0877` | `0.0446`).
- **Real Leave-One-Category-Out (Exp R3, $\alpha=0.05$):** Validation-guided LOAO (`w* ≈ 0.72`) macro unseen recall `0.2839 ± 0.2879` (`FPR = 0.0357 ± 0.0023`) vs. Unsupervised `w=0.5` `0.2730 ± 0.2821` (`FPR = 0.0350 ± 0.0019`) vs. uncalibrated Hardened IF `0.3640 ± 0.2929` (`FPR = 0.1008 ± 0.0485`).
- **Natural Train $\to$ Test Benign Drift (Exp R4):** `Max PSI = 0.2047 ± 0.0284`, `Max KS = 0.2318 ± 0.0113`, `20.0%` severe rate (`pkt_asym_ratio`, `dload`, `dinpkt`, `dpkts`); disjoint test-regime recalibration centers benign FPR from `0.0332 ± 0.0020` onto nominal `0.0515 ± 0.0021` (`recall 0.4463 -> 0.4006`).

### 1.2 Encrypted Traffic TLS `ClientHello` (JA3 / JA4) Inspection (`netsentinel/tls_inspector.py`)
- Pure-Python RFC 5246/8446 `ClientHello` parser (`90.30%` active line coverage, zero crashes across 200 fuzzed/truncated payloads, `hashlib.md5(..., usedforsecurity=False)` for `0` Bandit warnings) gated on a 3-byte hot-path check (`0x16`, `0x03`, `0x01`) preserving `48,969 events/sec` core throughput.
- Verified deterministic TLS 1.2 & TLS 1.3 JA3/JA4 fingerprints with GREASE stripping, JA3/JA4 IOC matching in `netsentinel/ioc.py`, anomaly detection (deprecated TLS 1.0/1.1 `T1573.002`, IP-literal SNI, missing external SNI, minimal `<3`-cipher C2 implants `T1071.001`), and unified Scapy + Suricata `eve.json` TLS ingestion (`tests/test_v110_tls_and_real_eval.py`).

---

## 2. `v1.0.0` Production Soak Test, 5-Stage Kill-Chain Lab & CI/CD Gate

### 2.1 250,000-Event Continuous Memory & Throughput Soak Test (`benchmarks/soak_test.py`)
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

### 2.2 Autonomous 5-Stage Kill-Chain Lab & `v0.9.0`–`v1.0.0` Verification (`tests/test_v100_e2e_killchain_lab.py`)
- **5-Stage End-to-End Adversary Simulation:** Verified rootlessly against live `NetSentinelDaemon`: Distributed Low-and-Slow Recon (`T1595.001`) $\to$ SSH Auth Burst (`T1110`) $\to$ DNS/ICMP Covert Tunneling (`T1071.004`/`T1095`) $\to$ Asymmetric Outbound Flow Exfiltration (`T1567`) $\to$ `CRITICAL | KILL-CHAIN` elevation $\to$ automatic dry-run IPS block lease & TTL unblock transition $\to$ full Markdown/JSON `IncidentReportGenerator` capture.
- **Incident Report Exporter (`netsentinel/reporting.py`):** Verified end-to-end on rootless `--demo` alerts (`18` alerts, `8` MITRE techniques) generating sanitized Markdown in **`28.0 ms`** and structured JSON in **`28.1 ms`** (CLI subprocess roundtrip), with strict Markdown link/HTML/table-break neutralization and malformed-JSONL/SQLite tolerance.
- **Upgraded Offline Web SOC (`netsentinel/web.py`):** All `/api/mitre-matrix`, `/api/timeline`, `/api/ml-status`, `/api/system-health`, and `/api/report?format=markdown|json` endpoints enforce `X-API-Key` authentication (`401` when missing/invalid); `/healthz` returns minimal liveness status without secrets; UI is verified 100% offline (zero external CDN tags), XSS-safe (zero `innerHTML`/`outerHTML`/`document.write`), and uses authenticated `fetch()` + Blob downloads (zero `?token=` query leaks).
- **Non-Root Docker Lab, Sidecar & Multi-Job CI (`.github/workflows/ci.yml`):** Multi-stage Python `3.12-slim` image running as non-root `USER netsentinel` with `/healthz` `HEALTHCHECK`, `cap_drop: ALL`, `no-new-privileges:true`, loopback-only host bind (`127.0.0.1:8000:8000`), and zero hardcoded secrets; 3-job GitHub Actions CI covering `ruff`, `bandit`, Python 3.10–3.12 `pytest --cov-fail-under=85`, and live Docker container `/healthz` + `SIGTERM` smoke testing.

---

## 3. Leakage-Free 10-Seed ML Robustness, FPR Calibration & Concept Drift (`benchmarks/research_eval.py`)

Evaluated across `N = 10` independent seeds with strict disjoint **Train / Validation / Held-Out Test** splits (`alpha = 0.05` target benign FPR, multi-modal 4-class benign LAN traffic; raw artifact: [`benchmarks/results/v080_research_results.json`](benchmarks/results/v080_research_results.json)):

### 3.1 Calibration Poisoning Sweep (`0%`–`35%`, Stealth Scan Recall `mean ± std`)
| Poison Ratio | Legacy `v0.4.0` (`StandardScaler`) | Hardened IF `v0.5.0` (`RobustScaler` + MAD) | `v0.8.0` Ensemble (Internal Unsup. $\tau$) | `v0.8.0` Ensemble (Clean Val $\tau$, $\alpha=0.05$) | `v0.8.0` Val-$\tau$ Benign FPR |
| :---: | :---: | :---: | :---: | :---: | :---: |
| **0%** | `1.0000 ± 0.0000` | `1.0000 ± 0.0000` | `1.0000 ± 0.0000` | `1.0000 ± 0.0000` | `0.0543 ± 0.0208` |
| **5%** | **`0.3800 ± 0.1007`** | `1.0000 ± 0.0000` | `1.0000 ± 0.0000` | `1.0000 ± 0.0000` | `0.0467 ± 0.0230` |
| **15%** | `0.1313 ± 0.0595` | `1.0000 ± 0.0000` | `1.0000 ± 0.0000` | `1.0000 ± 0.0000` | `0.0523 ± 0.0196` |
| **25%** | `0.0593 ± 0.0266` | `1.0000 ± 0.0000` | `1.0000 ± 0.0000` | `1.0000 ± 0.0000` | `0.0467 ± 0.0189` |
| **30%** | `0.0647 ± 0.0269` | `0.5427 ± 0.1392` | **`0.8627 ± 0.0744`** | `1.0000 ± 0.0000` | `0.0500 ± 0.0191` |
| **35%** | `0.0267 ± 0.0201` | `0.2367 ± 0.1196` | **`0.4800 ± 0.1639`** | `0.9640 ± 0.0556` | `0.0503 ± 0.0184` |

### 3.2 Adaptive Mimicry Evasion, Leave-One-Attack-Out & Concept Drift Recovery
- **Adaptive Mimicry (`0%`–`90%` benign blending):** All three pipelines hold `>0.995` recall through `50%` blending, drop to `0.6200`–`0.7247` at `75%`, and degrade below `0.10` at `90%` (`Legacy: 0.0807`, `Hardened IF: 0.0927`, `v0.8.0 Ensemble: 0.0893`).
- **Leave-One-Attack-Out Macro Generalization (4 unseen anomaly families):** Unsupervised `v0.8.0` (`w=0.5`, `val_benign`-only $\tau$) achieves **`0.8448 ± 0.2827`** macro recall (`FPR = 0.0530 ± 0.0117`), Validation-guided LOAO achieves **`0.8279 ± 0.2794`** (`FPR = 0.0561 ± 0.0144`), and Hardened IF `v0.5.0` achieves `0.7983 ± 0.2779`. Joint-interaction `dns_beacon_burst` remains hardest for ML alone (`0.379`–`0.393`), motivating stateful C2/DNS detectors.
- **Concept Drift (`PSI` + Bonferroni-gated two-sample `KS`):**
  - Stationary Regime A: `PSI = 0.0963 ± 0.0377`, `KS = 0.1400 ± 0.0274`, **`0.0000 ± 0.0000`** false `SEVERE_DRIFT` rate (`0/10` seeds).
  - Shifted Regime B (high-throughput video/backup): `PSI = 1.2743 ± 0.1123`, `KS = 0.6550 ± 0.0303`, **`1.0000 ± 0.0000`** detection (`10/10` seeds) in `39.0 ± 9.9` windows.
  - Recalibration recovery on held-out Test B: Benign FPR drops from **`0.6687 ± 0.0100`** to **`0.0473 ± 0.0178`** while stealth-scan recall stays `1.0000 ± 0.0000`.
- **Component Ablation (`15%` poisoning, 4-family test):** Full `v0.8.0` (`F1 = 0.9017 ± 0.0271`, `FPR = 0.0530 ± 0.0195`) outperforms `IF-Only w=1` (`0.8879`), `Stat-Only w=0` (`0.8319`, `0.0167` on `dns_beacon_burst`), and `Uncalibrated IF` (`0.8838`, `2.2x` higher FPR std `± 0.0430`). Without a clean validation set, removing MAD trimming collapses F1 to **`0.2859 ± 0.1462`** (`Recall = 0.1750`).

---

## 4. Suricata `eve.json` Hybrid Mode, Local IOC & Custom Rules (`tests/test_v070_hybrid_ioc_rules.py`)

### 4.1 Hybrid Ingestion Throughput & Benign FPR (`10,000` mixed EVE events)
Measured via `SuricataEveIngestor.ingest_file()` over `10,000` benign `flow`, `dns`, `tls`, and `http` Suricata `eve.json` records with BOTH `IOCMatcher` (`sample_pcaps/sample_iocs.json`) and `CustomRuleEngine` (`sample_pcaps/sample_rules.json`) active:

| Workload | Events Parsed | Elapsed | Throughput | Benign False Positives |
| :--- | :---: | :---: | :---: | :---: |
| Suricata `eve.json` (mixed `flow`/`dns`/`tls`/`http` + IOC + Custom Rules) | `10,000` | `0.1235s` | **`80,947 events/sec`** | **`0 / 10,000` (0.0000 FPR)** |

### 4.2 Multi-Stage `sample_eve.json` Hybrid Replay & Operational Boundaries
- **Kill-Chain Correlation:** Replaying `sample_pcaps/sample_eve.json` triggers `CRITICAL | KILL-CHAIN` on `10.50.0.15` spanning Suricata recon `alert` (`T1046`) -> NetSentinel DNS tunneling (`T1071.004`) + IOC domain -> IOC TLS SNI/JA3 (`T1071.001`) + HTTP implant rule (`NS-CUSTOM-003`) -> asymmetric outbound flow exfiltration (`T1567`) + reverse-shell port rule (`NS-CUSTOM-001`), with `0 / 3` benign hosts flagged.
- **Hybrid Boundaries:** Detection fidelity depends on upstream Suricata sensor visibility and enabled EVE loggers; offline IOC feeds require operator curation/refreshing.

---

## 5. CIC-IDS2017 ML Benchmarks (`benchmarks/run_benchmark.py`)

### 5.1 Single-Capture Evaluation (Sequential Split — PortScan)
- **Dataset:** `CIC-IDS2017 (Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv)` (`100,000` flows: 87,512 benign, 12,488 attack; 70/30 sequential capture-order split)

| Model | Precision | Recall | F1-Score | ROC-AUC | FPR | Latency (ms / 1k flows) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| Isolation Forest (Raw 78 feat.) | 0.0000 | 0.0000 | **0.0000** | 0.5286 | 0.0485 | 6.54 |
| Isolation Forest (Core 11 feat. + Log) | 0.5601 | 0.0973 | **0.1658** | 0.9275 | 0.0518 | 9.90 |
| Random Forest (Supervised) | 1.0000 | 0.9996 | **0.9998** | 1.0000 | 0.0000 | 1.91 |
| Logistic Regression (Linear) | 0.9993 | 0.4414 | **0.6123** | 0.9330 | 0.0002 | 0.10 |

### 5.2 Cross-Capture Evaluation (`--train-csv` -> `--test-csv`, Zero Same-File Leakage)
- **Train CSV:** `PortScan` (`100,000` flows) -> **Test CSV:** `DDos` (`100,000` flows)

| Model | Precision | Recall | F1-Score | ROC-AUC | FPR | Latency (ms / 1k flows) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| Isolation Forest (Raw 78 feat.) | 0.6138 | 0.1900 | **0.2902** | 0.7103 | 0.1886 | 5.17 |
| Isolation Forest (Core 11 feat. + Log) | 0.6331 | 0.2419 | **0.3500** | 0.6981 | 0.2210 | 7.40 |
| Random Forest (Supervised) | 1.0000 | 0.6062 | **0.7549** | 0.8159 | 0.0000 | 1.40 |
| Logistic Regression (Linear) | 0.9990 | 0.5078 | **0.6733** | 0.7634 | 0.0008 | 0.08 |

---

## 6. Adversarial PCAP Replay Suite (`sample_pcaps/` + `tests/test_adversarial_pcap_replay.py`)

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

## 7. Core Engine Throughput & Concurrency Stress (`benchmarks/stress_test.py`)

- **Core Multi-Detector Engine Throughput (`v1.2.0`):** `50,000` events in `0.78 s` (**`64,199 events/sec`**, up `+31.1%` from `v1.1.0`'s `48,969 events/sec` via C++20 `ns_shannon_entropy` acceleration), peak traced RAM **`11.13 MB`** (`current: 11.08 MB`).
- **Concurrency & Crash Resilience:** Simultaneous queue saturation + disk spillover, 6-writer vs 3-drainer IPS command race + mid-drain crash recovery, real `SIGTERM`/`SIGINT` subprocess drain, and 15,000-flow `FlowTable` churn all verified via `pytest`.

---

## 8. Reproduction Commands

```bash
# Build & sanitize native C++20 hot-path core + run Python vs. C++20 throughput study
make -C native clean && make -C native && make -C native test-asan
./venv/bin/python benchmarks/native_vs_python_bench.py --events 500000 --runs 3

# Real-world UNSW-NB15 leakage-free evaluation (5 seeds, requires official CSVs in data/real/)
./venv/bin/python benchmarks/real_dataset_eval.py --seeds 5

# 10-seed controlled 5D ML robustness, mimicry, LOAO, drift, and ablation study
./venv/bin/python benchmarks/research_eval.py --seeds 10

# 1-second rootless Suricata eve.json hybrid test (IOC + custom rules + kill-chain)
./venv/bin/python -m netsentinel.suricata \
  --eve sample_pcaps/sample_eve.json \
  --ioc-feed sample_pcaps/sample_iocs.json \
  --rules sample_pcaps/sample_rules.json

# 30-second rootless PCAP demo + Markdown/JSON Incident Report export
./venv/bin/python -m netsentinel.replay --demo
./venv/bin/python -m netsentinel.reporting --alerts logs/replay/alerts.jsonl --format md --out incident_report.md

# Full automated test suite (93 tests, rootless, 89.20% active production line coverage)
./venv/bin/pytest -v

# Core engine throughput & 250k-event continuous memory soak test
./venv/bin/python benchmarks/stress_test.py
./venv/bin/python benchmarks/soak_test.py --events 250000 --duration 65
```
