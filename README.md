# NetSentinel

**NetSentinel** (`v0.5.0`) is a locally-hosted, real-time Network Detection & Response (NDR) and Active Defense (IPS) engine built in Python. It combines event-driven packet inspection, SQLite sliding-window memory, poisoning-resistant Machine Learning (`RobustScaler` + Median/MAD outlier-trimmed calibration + Modified Z-score XAI), MITRE ATT&CK mapping, forensic PCAP capture, rotating SIEM CEF/Syslog export, thread-safe firewall blocking, and a high-density Web SOC console.

## Key Capabilities

- **Real-Time Threat Detection (Event-Driven & Stateful):**
  - Port Scanning & Stealth Scans (`SYN`, `FIN`, `Xmas`) — `T1046`
  - Low-and-Slow (`-T1`/`-T2`) Scans via thread-safe SQLite sliding-window state — `T1595.001`
  - ARP Spoofing / MITM — `T1557.002`
  - DNS Tunneling (Shannon entropy & subdomain length) — `T1071.004`
  - ICMP Tunneling (Echo Request payload size & entropy) — `T1095`
  - C2 Beaconing (periodic interval / low-jitter tracking) — `T1071`
  - DoS SYN/UDP Floods & Distributed Multi-Source SYN Attacks — `T1498`
  - SSH / RDP / FTP / Telnet / VNC Connection Burst / Suspected Brute-Force — `T1110`
  - Ransomware / Lateral Movement (multi-host SMB/RDP/WinRM probing) — `T1021`
  - Rogue DHCP Server (IP+MAC validation & allowlist) & Cooldown-Throttled DHCP Starvation — `T1557`
  - Bidirectional Flow Exfiltration (`T1567`, reverse-first-packet safe) & TLS SNI / JA4 Tunneling/RMM Detection (`T1572`, `T1219`)
- **Production-Safe Active Defense (IPS):** Automatic firewall blocking via `pfctl` (macOS, `netsentinel` anchor) and `iptables` (Linux, `NETSENTINEL` chain) with OS-detected gateway/localhost whitelisting, **TTL auto-unblock** (verified before state removal), **atomic persistent state**, **Circuit Breaker**, **spoofable-MITRE auto-block guard**, and crash-safe locked disk spillover (`ips_commands.jsonl` + `.processing` recovery).
- **Forensic PCAP Flight Recorder & Rotating Logs:** In-memory ring buffer dumps `.pcap` evidence to `logs/evidence/` on `HIGH`/`CRITICAL` alerts; `alerts.jsonl` and `alerts.cef` rotate by size/backup count (`10 MiB x 5` default).
- **SIEM Integration:** Exports alerts in Splunk/Sentinel-compatible **CEF** (`logs/alerts.cef`) with optional UDP Syslog forwarding (`--syslog-host`).
- **Poisoning-Resistant ML + Explainable AI (XAI):** `RobustScaler` + `IsolationForest` pipeline with calibration/live window parity (`--window` shared between `--calibrate` and live scoring), square-root stabilized Median/MAD outlier-trimmed calibration (resisting **5%–20%** scan poisoning while emitting `calibration_warning` telemetry), explicit reporting on synthetic fallback, Modified Z-score baseline-deviation explanations (`Baseline deviation: syn_ratio (+12.1σ), unique_ports (+6.7σ)`), and backwards-compatible loading of legacy `v0.4.0` artifacts.
- **Authenticated Web SOC Console:** High-density engineering UI (`http://127.0.0.1:8000`) with bounded tail reads (`tail_jsonl`), live filtering, MITRE ATT&CK links, path-guarded `.pcap` downloads, and `X-API-Key` protected IPS actions routed through the daemon command queue.
- **Research Benchmark, Adversarial Replay & Stress Suite:** Cross-capture CIC-IDS2017 / UNSW-NB15 evaluation (`benchmarks/run_benchmark.py` -> [`EVALUATION.md`](EVALUATION.md)), deterministic adversarial PCAP fixtures (`sample_pcaps/`), A/B ML poisoning/evasion red-team tests, CI quality gates (`py_compile`, `ruff`, `bandit`, `pytest`), and engine stress benchmarks (`benchmarks/stress_test.py`).

## Quick Start

```bash
python3 -m venv venv
./venv/bin/pip install -e ".[dev]"
```

### 1. Calibrate ML Baseline on Your Network (Recommended)

Run during clean, normal LAN activity using the same `--window` interval you plan to run live (default `10s`):

```bash
sudo ./venv/bin/python -m netsentinel.daemon -i en0 --calibrate 60 --window 10
```

> **Note:** NetSentinel trims extreme outlier windows via Median/MAD filtering before fitting, logs `rejected_outlier_windows` and `calibration_warning` if >=4% of windows are rejected (or if the 25% rejection cap is hit), and explicitly reports synthetic baseline fallback/augmentation if fewer than 30 real profiles are captured.

### 2. Launch Full Stack (Daemon + Web SOC Console)

```bash
sudo ./venv/bin/python -m netsentinel.run -i en0
# Enable Active Defense (IPS auto-blocking with TTL + Circuit Breaker):
sudo ./venv/bin/python -m netsentinel.run -i en0 --auto-block
```

Open `http://127.0.0.1:8000` in your browser. Copy the `X-API-Key` printed in the terminal when authenticating or triggering IPS actions from the UI.

### 3. Docker (Linux Hosts)

```bash
docker compose up --build
```

### 4. Tests, Adversarial Replay & Benchmarks (Rootless)

```bash
# Run full 53-test suite (unit, hardening, adversarial PCAP replay, A/B ML red-team, concurrency, benchmark)
./venv/bin/pytest -v

# Bytecode syntax check
./venv/bin/python -m py_compile netsentinel/*.py benchmarks/*.py tests/*.py sample_pcaps/*.py

# Throughput & RAM stress test (~46k–54k events/sec, ~11.1 MB peak RAM)
./venv/bin/python benchmarks/stress_test.py

# Single-capture or cross-capture CIC-IDS2017 benchmark
./venv/bin/python benchmarks/run_benchmark.py --synthetic
./venv/bin/python benchmarks/run_benchmark.py \
  --train-csv data/Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv \
  --test-csv benchmarks/data/Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv
```

## Threat Model & Limitations

- **Packet-Level Visibility Only:** `BruteForceTracker` (`T1110`) detects TCP SYN connection bursts to authentication ports, not application-layer failed logins inside encrypted TLS/SSH sessions.
- **Calibration Poisoning Breakdown Point:** As measured in [`EVALUATION.md`](EVALUATION.md), `RobustScaler` + MAD trimming neutralizes **5%–20%** calibration poisoning (`100%` of poisoned scan windows rejected, held-out varied benign FPR `4.50%`), but hits its principled `25%` rejection floor at **30% poisoning** (evasion occurs while emitting a `"Rejection cap reached"` warning). Calibrate on trusted baseline traffic whenever possible.
- **Stealth & Distributed Evasion:** Adversaries staying strictly below per-IP/per-window thresholds (short `<20`-char DNS labels, `<48B` ICMP chunks, high-jitter C2 beacons `>1.5s` stdev, chaff-padded exfiltration `<10x` ratio, ML mimicry padding large ACKs, or low-and-slow multi-source scans) are documented blind spots in [`EVALUATION.md`](EVALUATION.md).
- **Platform Requirements:** Live packet sniffing and OS firewall enforcement require elevated privileges (`sudo`) on macOS (`en0`, `pfctl`) or Linux (`eth0`/`wlan0`, `iptables`); all automated tests run rootless using mocks, fixtures, and `dry_run=True`.

## Further Reading

- [`EVALUATION.md`](EVALUATION.md) — Measured CIC-IDS2017 single/cross-capture benchmarks, adversarial PCAP replay precision/recall/FPR, Before vs. After ML calibration poisoning table, benign FPR guard, and stress metrics.
- [`docs/LIVE_VALIDATION.md`](docs/LIVE_VALIDATION.md) — Live Kali Linux -> macOS validation results, SIEM CEF samples, and field engineering notes.
