# NetSentinel

**NetSentinel** is a locally-hosted, real-time Network Detection & Response (NDR) and Active Defense (IPS) engine built in Python. It combines event-driven packet inspection, SQLite sliding-window memory, self-calibrating Machine Learning with Explainable AI (XAI), MITRE ATT&CK mapping, forensic PCAP capture, SIEM CEF/Syslog export, production-safe firewall blocking, and a high-density Web SOC console.

## Key Capabilities

- **Real-Time Threat Detection (Event-Driven):**
  - Port Scanning & Stealth Scans (`SYN`, `FIN`, `Xmas`) — `T1046`
  - Low-and-Slow (`-T1`/`-T2`) Scans via SQLite sliding-window state — `T1595.001`
  - ARP Spoofing / MITM — `T1557.002`
  - DNS Tunneling (Shannon entropy & subdomain length) — `T1071.004`
  - ICMP Tunneling (Echo Request payload size & entropy) — `T1095`
  - C2 Beaconing (periodic interval / low-jitter tracking) — `T1071`
  - DoS SYN & UDP Floods — `T1498`
  - SSH / RDP / FTP / Telnet / VNC Brute-Force — `T1110`
  - Ransomware / Lateral Movement (multi-host SMB/RDP probing) — `T1021`
  - Rogue DHCP Server & DHCP Starvation — `T1557`
- **Production-Safe Active Defense (IPS):** Automatic firewall blocking via `pfctl` (macOS) and `iptables` (Linux) with gateway/localhost whitelisting, **TTL auto-unblock** (default 15m), **persistent state** across restarts, and a **Circuit Breaker** safety pause against false-positive storms.
- **Forensic PCAP Flight Recorder:** In-memory ring buffer automatically dumps `.pcap` evidence to `logs/evidence/` on `HIGH`/`CRITICAL` alerts.
- **SIEM Integration:** Exports every alert in Splunk/Sentinel-compatible **CEF** (`logs/alerts.cef`) with optional real-time UDP Syslog forwarding (`--syslog-host`).
- **Self-Calibrating ML + Explainable AI (XAI):** `StandardScaler` + `IsolationForest` pipeline with live traffic calibration (`--calibrate`) and Z-score feature attribution (`Why: syn_ratio (+11.3σ)`).
- **Authenticated Web SOC Console:** High-density engineering UI (`http://127.0.0.1:8000`) with live filtering, MITRE ATT&CK links, one-click `.pcap` downloads, and `X-API-Key` protected IPS actions.
- **Research Benchmark & Stress Test:** Chronological leakage-safe CIC-IDS2017 / UNSW-NB15 evaluation (`benchmarks/run_benchmark.py` -> [`EVALUATION.md`](EVALUATION.md)) and engine throughput/RAM stress test (`benchmarks/stress_test.py`).

## Quick Start

    python3 -m venv venv
    ./venv/bin/pip install -r requirements.txt

### 1. Calibrate ML Baseline on Your Network (Recommended)

    sudo ./venv/bin/python -m netsentinel.daemon -i en0 --calibrate 60

### 2. Launch Full Stack (Daemon + Web SOC Console)

    sudo ./venv/bin/python -m netsentinel.run -i en0
    # Enable Active Defense (IPS auto-blocking with TTL + Circuit Breaker):
    sudo ./venv/bin/python -m netsentinel.run -i en0 --auto-block

Open `http://127.0.0.1:8000` in your browser. Copy the `X-API-Key` printed in the terminal when triggering IPS actions from the UI.

### 3. Docker (Linux Hosts)

    docker compose up --build

### 4. Tests & Benchmarks

    ./venv/bin/pytest -v
    ./venv/bin/python benchmarks/stress_test.py
    ./venv/bin/python benchmarks/run_benchmark.py --synthetic

## Live Red-Team Validation

See [docs/LIVE_VALIDATION.md](docs/LIVE_VALIDATION.md) for live Kali Linux validation results, SIEM CEF samples, and engineering notes.
