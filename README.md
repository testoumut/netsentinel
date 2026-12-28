# NetSentinel

**NetSentinel** (`v0.6.0`) is a locally-hosted, real-time Network Detection & Response (NDR) and Active Defense (IPS) engine built in Python. It combines event-driven packet inspection, SQLite sliding-window memory, poisoning-resistant Machine Learning (`RobustScaler` + Median/MAD outlier-trimmed calibration + Modified Z-score XAI), MITRE ATT&CK mapping, validated policy profiles, rootless PCAP replay/demo mode, forensic PCAP capture, rotating SIEM CEF/Syslog export, thread-safe firewall blocking, and a high-density Web SOC console.

## 30-Second Rootless Demo (No `sudo` Required)

Try NetSentinel immediately on bundled adversarial + benign PCAPs without root privileges, live interfaces, or host firewall changes (`dry_run=True` is forced automatically):

```bash
python3 -m venv venv
./venv/bin/pip install -e ".[dev]"

# Instant CLI demo (generates & replays 5 adversarial PCAPs -> summary table + JSONL/CEF/SQLite)
./venv/bin/python -m netsentinel.replay --demo

# Interactive Demo + Web SOC Console (open http://127.0.0.1:8000)
./venv/bin/python -m netsentinel.run --demo --replay-speed 2.0

# Replay any custom PCAP with a chosen policy profile
./venv/bin/python -m netsentinel.daemon --replay sample_pcaps/c2_beaconing_jittered.pcap --profile strict
```

## Key Capabilities

- **Real-Time Threat Detection (Event-Driven & Stateful):**
  - Port Scanning & Stealth Scans (`SYN`, `FIN`, `Xmas`) — `T1046`
  - Single-Source & **Distributed Low-and-Slow (`-T1`/`-T2`) Port Scans** via SQLite sliding-window state + multi-source fan-in diversity tracking — `T1595.001`
  - ARP Spoofing / MITM — `T1557.002`
  - DNS Tunneling (Shannon entropy & subdomain length) — `T1071.004`
  - ICMP Tunneling (Echo Request payload size & entropy) — `T1095`
  - **Tight & Proportional-Jitter C2 Beaconing** (fixed-sleep + Cobalt Strike / Sliver 20%–35% CV periodicity tracking, per-`(src, dst, dport)` to avoid scan overlap) — `T1071`
  - DoS SYN/UDP Floods & Distributed Multi-Source SYN Attacks — `T1498`
  - SSH / RDP / FTP / Telnet / VNC Connection Burst / Suspected Brute-Force — `T1110`
  - Ransomware / Lateral Movement (multi-host SMB/RDP/WinRM probing) — `T1021`
  - Rogue DHCP Server (IP+MAC validation & allowlist) & Cooldown-Throttled DHCP Starvation — `T1557`
  - Bidirectional Flow Exfiltration (`T1567`, reverse-first-packet safe) & TLS SNI / JA4 Tunneling/RMM Detection (`T1572`, `T1219`)
- **Validated Policy Profiles (`netsentinel/config.py`):**
  - Built-in profiles: `--profile balanced` (default production thresholds), `--profile strict` (tighter SOC sensitivity), and `--profile lab` (rapid demo/classroom verification).
  - External JSON (or optional YAML) override files via `--config policy.json` with strict schema/range validation.
- **Rootless PCAP Replay & Demo Mode (`netsentinel/replay.py`):**
  - `netsentinel-replay`, `python -m netsentinel.daemon --replay/--demo`, and `python -m netsentinel.run --replay/--demo` support `--replay-speed instant|0|1.0|2.0`, automatic IPS `dry_run=True` safety, writable artifact fallback if `logs/` is root-owned, and rich end-of-replay summaries.
- **Production-Safe Active Defense (IPS):** Automatic firewall blocking via `pfctl` (macOS, `netsentinel` anchor) and `iptables` (Linux, `NETSENTINEL` chain) with OS-detected gateway/localhost whitelisting, **TTL auto-unblock** (verified before state removal), **atomic persistent state**, **Circuit Breaker**, **spoofable-MITRE auto-block guard**, and crash-safe locked disk spillover (`ips_commands.jsonl` + `.processing` recovery).
- **Poisoning-Resistant ML + Explainable AI (XAI):** `RobustScaler` + `IsolationForest` pipeline with calibration/live window parity (`--window`), Anscombe (`sqrt`) stabilized Median/MAD outlier trimming (resisting **5%–20%** scan poisoning with `calibration_warning` telemetry), explicit synthetic fallback reporting, Modified Z-score baseline-deviation explanations (`Baseline deviation: syn_ratio (+12.1σ)`), and backwards-compatible loading of legacy `.joblib` models.
- **Authenticated Web SOC Console & Rotating SIEM CEF:** High-density engineering UI (`http://127.0.0.1:8000`) with bounded tail reads (`tail_jsonl`), path-guarded forensic `.pcap` downloads, `X-API-Key` protected IPS actions, rotating `alerts.jsonl`/`alerts.cef` (`10 MiB x 5`), and optional UDP Syslog forwarding (`--syslog-host`).

## Live Network Deployment

### 1. Calibrate ML Baseline on Your Network (Recommended)

Run during clean, normal LAN activity using the same `--window` interval you plan to run live (default `10s`):

```bash
sudo ./venv/bin/python -m netsentinel.daemon -i en0 --calibrate 60 --window 10
```

### 2. Launch Full Stack (Daemon + Web SOC Console)

```bash
sudo ./venv/bin/python -m netsentinel.run -i en0 --profile balanced
# With custom JSON overrides and Active Defense (IPS auto-blocking with TTL + Circuit Breaker):
sudo ./venv/bin/python -m netsentinel.run -i en0 --profile strict --config policy.json --auto-block
```

Open `http://127.0.0.1:8000` in your browser. Copy the `X-API-Key` printed in the terminal when authenticating or triggering IPS actions from the UI.

### 3. Docker (Linux Hosts)

```bash
docker compose up --build
```

### 4. Tests, Adversarial Replay & Benchmarks (Rootless)

```bash
# Run full 58-test suite (unit, hardening, adversarial PCAP replay, A/B ML red-team, concurrency, v0.6.0 features, benchmark)
./venv/bin/pytest -v

# Bytecode syntax check
./venv/bin/python -m py_compile netsentinel/*.py benchmarks/*.py tests/*.py sample_pcaps/*.py

# Throughput & RAM stress test (~48k–54k events/sec, ~11.1 MB peak RAM)
./venv/bin/python benchmarks/stress_test.py

# Single-capture or cross-capture CIC-IDS2017 benchmark
./venv/bin/python benchmarks/run_benchmark.py --synthetic
./venv/bin/python benchmarks/run_benchmark.py \
  --train-csv data/Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv \
  --test-csv benchmarks/data/Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv
```

## Threat Model & Limitations

- **Packet-Level Visibility Only:** `BruteForceTracker` (`T1110`) detects TCP SYN connection bursts to authentication ports, not application-layer failed logins inside encrypted TLS/SSH sessions.
- **Calibration Poisoning Breakdown Point:** `RobustScaler` + MAD trimming neutralizes **5%–20%** calibration poisoning (`100%` of poisoned scan windows rejected, held-out varied benign FPR `4.50%`), hitting its principled `25%` rejection cap at **30% poisoning** (evasion occurs while emitting a `"Rejection cap reached"` warning).
- **Remaining Stealth Evasion:** Short `<20`-char DNS tunnel labels, `<48B` ICMP chunks, ultra-high `>55%–60%` jitter C2 (`CV > 0.35`, `spread > 3.0x`), port-hopping C2, chaff-padded exfiltration `<10x` ratio, and ACK-padded ML mimicry are documented blind spots in [`EVALUATION.md`](EVALUATION.md).
- **Platform Requirements:** Live packet sniffing and OS firewall enforcement require elevated privileges (`sudo`) on macOS (`en0`, `pfctl`) or Linux (`eth0`/`wlan0`, `iptables`); replay/demo modes and all 58 automated tests run completely rootless.

## Further Reading

- [`EVALUATION.md`](EVALUATION.md) — Measured CIC-IDS2017 single/cross-capture benchmarks, `v0.5.0` vs. `v0.6.0` adversarial PCAP replay delta, Before vs. After ML calibration poisoning table, benign FPR guards, and stress metrics.
- [`docs/LIVE_VALIDATION.md`](docs/LIVE_VALIDATION.md) — Live Kali Linux -> macOS validation results, SIEM CEF samples, and field engineering notes.
