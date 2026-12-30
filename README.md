# NetSentinel

**NetSentinel** (`v1.2.1`) is a locally-hosted, real-time Network Detection & Response (NDR) and Active Defense (IPS) engine built in Python with an optional zero-dependency **C++20 hot-path accelerator (`libnetsentinel_core`, `11.48M events/sec` zero-copy batch / `27.62x` speedup)** and transparent pure-Python fallback. It runs **standalone** (Scapy packet capture / rootless PCAP replay), inside a **one-command non-root Docker Lab** (pre-compiled C++20 `.so`), or in **10 Gbps+ Hybrid Sensor Mode** ingesting Suricata `eve.json` streams (`~81k events/sec`), combining stateful/behavioral detection, payload-free TLS `ClientHello` (JA3/JA4) encrypted-traffic inspection, local offline IOC threat intelligence, a safe declarative custom rule engine, a poisoning-resistant Dual-Signal Ensemble ML engine with FPR-constrained calibration & PSI/KS concept drift detection (validated on both controlled sweeps and the official 257k-flow UNSW-NB15 dataset), MITRE ATT&CK kill-chain correlation, validated policy profiles, pure-Python Prometheus `/metrics` & Grafana provisioning, operational telemetry & crash-state recovery, rotating SIEM CEF/Syslog export, Markdown/JSON Incident Report generation, thread-safe IPS blocking, and a minimal 100% offline Web SOC console.

> **Engineering & Research Documentation:** Read the system design in [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md), STRIDE analysis in [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md), empirical robustness note in [`docs/RESEARCH_NOTE.md`](docs/RESEARCH_NOTE.md), and the submission-ready 2-column LaTeX research paper in [`docs/paper/netsentinel_paper.tex`](docs/paper/netsentinel_paper.tex) (reproducible via `benchmarks/research_eval.py` and `benchmarks/real_dataset_eval.py`).

## Quick Demos (No `sudo` Required)

```bash
python3 -m venv venv
./venv/bin/pip install -e ".[dev]"
make -C native   # optional: compile C++20 hot-path accelerator (auto-falls back to Python if absent)
```

### 1. One-Command Docker Lab & Suricata Sidecar (Zero `sudo` / Non-Root)

```bash
# Pre-populated Rootless Demo Lab + Web SOC Console (http://127.0.0.1:8000)
# Check container stdout for the auto-generated X-API-Key (or pass NETSENTINEL_API_KEY)
docker compose up

# 10 Gbps+ Suricata eve.json Sidecar (read-only Suricata log volume, zero NET_RAW cap)
SURICATA_LOG_DIR=/var/log/suricata docker compose --profile sidecar up

# Optional Prometheus Monitoring Stack (scrapes authenticated /metrics on 127.0.0.1:9090)
NETSENTINEL_PROM_KEY_FILE=/path/to/api_key.txt docker compose --profile monitoring up
```

### 2. 1-Second Suricata `eve.json` Hybrid Mode (10 Gbps+ Sensor Architecture)

Decouple capture from Python by feeding Suricata `eve.json` (`alert`, `dns`, `flow`, `tls`, `http`) into NetSentinel's kill-chain correlator, local IOC matcher, declarative rules, SIEM CEF, and Web SOC:

```bash
# Instant offline EVE replay with bundled lab IOCs + custom rules
./venv/bin/python -m netsentinel.suricata \
  --eve sample_pcaps/sample_eve.json \
  --ioc-feed sample_pcaps/sample_iocs.json \
  --rules sample_pcaps/sample_rules.json

# Live tailing with log-rotation/truncation awareness + Web SOC Console (http://127.0.0.1:8000)
./venv/bin/python -m netsentinel.run \
  --eve /var/log/suricata/eve.json --follow \
  --ioc-feed sample_pcaps/sample_iocs.json \
  --rules sample_pcaps/sample_rules.json
```

### 3. 30-Second Rootless PCAP Demo (`--demo` / `--replay`) & Incident Report Export

```bash
# Instant CLI demo (generates & replays 5 adversarial PCAPs -> summary + JSONL/CEF/SQLite, dry-run IPS)
./venv/bin/python -m netsentinel.replay --demo

# Interactive Demo + Upgraded Offline Web SOC Console (open http://127.0.0.1:8000)
./venv/bin/python -m netsentinel.run --demo --replay-speed 2.0

# Export sanitized Markdown or SIEM-ready JSON Incident Report from JSONL/SQLite alerts
./venv/bin/python -m netsentinel.reporting --alerts logs/alerts.jsonl --format md --out incident_report.md
./venv/bin/python -m netsentinel.reporting --alerts logs/alerts.jsonl --format json --out incident_report.json

# Replay any custom PCAP with a chosen policy profile, IOC feed, and custom rules
./venv/bin/python -m netsentinel.daemon \
  --replay sample_pcaps/c2_beaconing_jittered.pcap \
  --profile strict \
  --ioc-feed sample_pcaps/sample_iocs.json \
  --rules sample_pcaps/sample_rules.json
```

## Key Capabilities

- **Native C++20 Hot-Path Accelerator (`native/` + `netsentinel/native_bridge.py`):** Zero-dependency standard C++20 shared library (`-std=c++20 -O3 -Wall -Wextra -Werror`, ASan/UBSan-verified) with flat backward-shift LRU hash maps, generation-stamped sets, Welford online flow features, and GIL-free zero-copy NumPy batch ingestion (`11,476,400 events/sec`, `27.62x` vs. pure Python; `6.61x` Shannon entropy speedup lifting live `stress_test.py` to `64,199 events/sec`), plus exact-parity automatic pure-Python fallback and `/api/system-health` backend telemetry.
- **Suricata `eve.json` Hybrid Ingestor (`netsentinel/suricata.py`):** High-throughput NDJSON ingestion (`80,947 events/sec` measured on 10k mixed events with IOC + custom rules active), parsing `alert`, `dns`, `flow`, `tls`, and `http` with original ISO-8601 timestamp correlation, malformed-line resilience, and live `--follow` inode-rotation/copytruncate handling.
- **Encrypted Traffic TLS `ClientHello` (JA3 / JA4) Inspector (`netsentinel/tls_inspector.py`):** Pure-Python RFC 5246/8446 parser gated on an O(1) 3-byte hot-path check (`0x16/0x03/0x01`), computing GREASE-stripped canonical JA3 and structured JA4 fingerprints across both Scapy TCP payloads and Suricata `eve.json` `tls` events—flagging JA3/JA4/SNI IOCs, deprecated TLS 1.0/1.1 (`T1573.002`), IP-literal/missing external SNI, and minimal `<3`-cipher C2 implants (`T1071.001`) without MITM decryption.
- **Local Offline IOC Threat-Intel Engine (`netsentinel/ioc.py`):** Zero-API-key matching against JSON, CSV, and TXT feeds (or directories) via `--ioc-feed`: O(1) IPv4/IPv6, JA3, & JA4 lookups, CIDR subnet matching, exact + parent-domain suffix matching (zero substring false-matches), malformed-entry tolerance, and bounded per-`(src_ip, indicator)` cooldowns.
- **Declarative Custom Rule Engine (`netsentinel/rules.py`):** Safe, non-`eval` JSON/YAML rules via `--rules` supporting 14 operators (`eq`, `neq`, `in`, `not_in`, `contains`, `icontains`, `startswith`, `endswith`, `regex`, `gt`, `gte`, `lt`, `lte`, `cidr_match`), `all`/`any` combinators, dotted nested fields (`dns.rrname`, `tls.sni`, `alert.signature`), strict load-time schema validation, MITRE metadata, and bounded per-`(rule_id, src_ip)` cooldowns.
- **Real-Time Behavioral & Stateful Detection:**
  - Port Scans & Stealth Scans (`SYN`, `FIN`, `Xmas`) — `T1046`
  - Single-Source & Distributed Low-and-Slow (`-T1`/`-T2`) Port Scans — `T1595.001`
  - Tight & Proportional-Jitter C2 Beaconing (20%–35% CV periodicity, per-`(src, dst, dport)`) — `T1071`
  - DNS Tunneling (`T1071.004`), ICMP Tunneling (`T1095`), ARP Spoofing (`T1557.002`), Rogue/Starvation DHCP (`T1557`)
  - SYN/UDP Floods & Distributed SYN Attacks (`T1498`), Auth Connection Bursts (`T1110`), Lateral Movement (`T1021`)
  - Bidirectional Flow Exfiltration (`T1567`) & TLS SNI / JA4 Tunneling/RMM Detection (`T1572`, `T1219`)
  - Multi-Stage Kill-Chain Correlation (`KILL-CHAIN`) across Scapy, Suricata, IOC, and Custom Rule alerts
- **Validated Policy Profiles (`netsentinel/config.py`):** Built-in `--profile balanced|strict|lab` plus external JSON/YAML overrides via `--config` (including `ml_fpr_budget`, `ml_ensemble_weight`, and PSI/KS drift thresholds).
- **Dual-Signal Ensemble ML, FPR Calibration & Concept Drift (`netsentinel/ml_engine.py`, `netsentinel/drift.py`):** Fuses `RobustScaler` + `IsolationForest` with Anscombe-stabilized Median/MAD statistical scores, finite-sample Neyman-Pearson FPR-constrained thresholding (`alpha = 0.05` / `0.02`), Modified Z-score XAI (`Baseline deviation: syn_ratio (+12.1σ)`), and pure-NumPy window-level PSI + Bonferroni-gated two-sample KS drift advisories (`MEDIUM | DRIFT`, never auto-blocked).
- **Minimal 100% Offline Web SOC Console (`netsentinel/web.py`):** Calm, high-clarity dark slate console (zero CDN, zero Node/npm build, strictly zero `innerHTML`/`outerHTML`/`document.write`) with clean sans/mono typography split, KPI strip with live ML/Drift status dots and active `C++20`/`Python` accelerator badge, human-formatted SVG severity timeline (`/api/timeline`), unclipped auto-fit MITRE ATT&CK matrix defaulting to active tactics with a `Show all tactics` toggle (`/api/mitre-matrix`), dedicated active-filter strip, consolidated `Export` dropdown (`Markdown .md` / `JSON .json`), and daemon-authority IPS controls.
- **Prometheus `/metrics` & Grafana Observability (`netsentinel/metrics.py`, `deploy/`):** Zero-dependency pure-Python Prometheus `0.0.4` exporter authenticated via `X-API-Key` or `Authorization: Bearer`, exposing alerts by `(severity, mitre_id)`, kill-chains, unique sources, concept drift PSI/KS/status, process RSS/heap, queue drops, and native C++20 backend/eviction counters — paired with ready-to-import [`deploy/prometheus/prometheus.yml`](deploy/prometheus/prometheus.yml) and [`deploy/grafana/netsentinel_dashboard.json`](deploy/grafana/netsentinel_dashboard.json).
- **Incident Report Exporter (`netsentinel/reporting.py`):** CLI (`netsentinel-report`) and API exporter reading JSONL/SQLite alerts into sanitized Markdown or structured JSON reports with executive summaries, ATT&CK tactic breakdowns, chronological source/kill-chain timelines, ML/drift telemetry, and technique-specific containment guidance.
- **Production Telemetry, Bounded Backpressure & Crash Recovery (`netsentinel/telemetry.py`):** `ResourceMonitor` (cross-platform RSS, `tracemalloc` heap, threads, CPU load, P50/P90/P99 latency), `BoundedPacketQueue(maxsize=10,000)` load shedding, `GracefulShutdownManager` (`SIGINT`/`SIGTERM`/`SIGHUP`), atomic `netsentinel_crash_state.json` panic/SIGTERM dumps, and verified 250k-event soak stability (`+0.74 MB` post-GC heap delta over `75.3s`).
- **Production-Safe Active Defense (IPS) & Hardened Docker Deployment:** `pfctl` (macOS `netsentinel` anchor) / `iptables` (Linux `NETSENTINEL` chain), TTL auto-unblock, Circuit Breaker, spoofable-MITRE guard, locked crash-safe disk spillover, rotating JSONL/CEF logs (`10 MiB x 5`), bounded tail reads (`tail_jsonl`), and a multi-stage non-root `Dockerfile` (`USER netsentinel`, `cap_drop: ALL`, `/healthz`).

## Local IOC Feed & Custom Rule Examples

```json
// sample_pcaps/sample_iocs.json (also supports CSV & TXT feeds)
{
  "source": "netsentinel_lab_iocs",
  "indicators": [
    {"type": "ip", "value": "198.51.100.77", "threat": "Lab C2 Server", "mitre": "T1071", "severity": "HIGH"},
    {"type": "domain", "value": "malicious-lab.test", "threat": "Lab Staging Domain", "mitre": "T1071.004", "severity": "CRITICAL"}
  ]
}
```

```json
// sample_pcaps/sample_rules.json (strictly validated; zero eval/exec)
{
  "rules": [
    {
      "id": "NS-CUSTOM-001",
      "name": "High-Risk Reverse-Shell Listener Port",
      "event_types": ["packet", "flow", "alert"],
      "severity": "HIGH",
      "mitre": "T1059",
      "cooldown_sec": 60,
      "match": {"all": [{"field": "dst_port", "op": "in", "value": [4444, 5555, 8443]}]}
    }
  ]
}
```

## Live Capture Deployment & Tests

```bash
# 1. Calibrate ML baseline (live interface requires sudo)
sudo ./venv/bin/python -m netsentinel.daemon -i en0 --calibrate 60 --window 10

# 2. Launch live stack with profile + IOC feed + custom rules
sudo ./venv/bin/python -m netsentinel.run -i en0 \
  --profile balanced \
  --ioc-feed sample_pcaps/sample_iocs.json \
  --rules sample_pcaps/sample_rules.json

# 3. Full 97-test verification suite (89.36% active coverage), C++20 ASan/UBSan, stress & soak benchmarks (rootless)
make -C native && make -C native test-asan
./venv/bin/pytest -v
./venv/bin/python -m py_compile netsentinel/*.py benchmarks/*.py tests/*.py sample_pcaps/*.py
./venv/bin/python benchmarks/native_vs_python_bench.py --events 500000 --runs 3
./venv/bin/python benchmarks/stress_test.py
./venv/bin/python benchmarks/soak_test.py --events 250000 --duration 65
./venv/bin/python benchmarks/real_dataset_eval.py --seeds 5  # requires UNSW-NB15 CSVs in data/real/

# 4. Scrape authenticated Prometheus metrics locally
curl -sS -H "Authorization: Bearer <API_TOKEN>" http://127.0.0.1:8000/metrics | head -n 30
```

## Threat Model & Limitations

- **Packet-Layer / Metadata Visibility:** Detects metadata, behavioral, flow, SNI/JA3/JA4, and Suricata telemetry patterns rather than decrypting TLS/SSH payloads (`BruteForceTracker` observes TCP SYN connection bursts).
- **Hybrid Sensor & Local IOC Scope:** Suricata `eve.json` mode depends on upstream Suricata sensor coverage; offline IOC feeds require operator curation/refreshing.
- **Calibration Poisoning, Mimicry & Drift Boundaries:** MAD-trimmed ensemble calibration resists 5%–25% poisoning cleanly (`0.8627` recall at 30% unsupervised; breaks down past 35%), while `>=90%` benign feature mimicry evades all metadata-only window models. Remaining stealth edge cases (short `<20`-char DNS labels, `<48B` ICMP chunks, `>55%` jitter C2, port-hopping C2, chaff-padded exfiltration) are honestly documented in [`EVALUATION.md`](EVALUATION.md) and [`docs/RESEARCH_NOTE.md`](docs/RESEARCH_NOTE.md).

## Further Reading

- [`docs/paper/netsentinel_paper.tex`](docs/paper/netsentinel_paper.tex) — Submission-ready 2-column academic LaTeX manuscript & verified BibTeX (`docs/paper/references.bib`) covering real-world UNSW-NB15 (257k flows), controlled sweeps, TLS JA3/JA4 inspection, and soak telemetry.
- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) — Component topology, packet/EVE pipelines, threading/IPC boundaries, ML/drift engine, and performance invariants.
- [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md) — Full STRIDE threat matrix, attack surface analysis, adversarial ML/evasion limits, and risk mitigations.
- [`docs/RESEARCH_NOTE.md`](docs/RESEARCH_NOTE.md) — Mathematical formulation and leakage-free empirical studies (controlled 10-seed 5D sweeps + 5-seed real-world UNSW-NB15 poisoning, per-category, LOCO, and natural drift validation).
- [`EVALUATION.md`](EVALUATION.md) — Measured C++20 vs. Python benchmark (`11.48M events/sec` batch, `27.62x`), UNSW-NB15 results, 250k-event soak test, 10-seed ML benchmarks, Suricata `eve.json` throughput (`80,947 events/sec`), CIC-IDS2017 evaluations, adversarial PCAP delta, and core throughput (`64,199 events/sec`, `11.13 MB` RAM).
- [`docs/LIVE_VALIDATION.md`](docs/LIVE_VALIDATION.md) — Live Kali Linux -> macOS validation results and SIEM CEF samples.
