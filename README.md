# NetSentinel

**NetSentinel** is a locally-hosted, real-time Network Detection & Response (NDR) and Active Defense (IPS) engine built in Python. It combines event-driven packet inspection, SQLite sliding-window memory, self-calibrating Machine Learning with Explainable AI (XAI), MITRE ATT&CK mapping, OS-level firewall blocking, and a local split-pane Web SOC console.

## Key Capabilities

- **Real-Time Threat Detection (Event-Driven):**
  - Port Scanning & Stealth Scans (`SYN`, `FIN`, `Xmas`) — `T1046`
  - Low-and-Slow (`-T1`/`-T2`) Scans via SQLite sliding-window state — `T1595.001`
  - ARP Spoofing / MITM — `T1557.002`
  - DNS Tunneling (Shannon entropy & subdomain length) — `T1071.004`
  - ICMP Tunneling (payload size & entropy) — `T1095`
  - C2 Beaconing (periodic interval / low-jitter tracking) — `T1071`
  - DoS SYN & UDP Floods — `T1498`
  - SSH / RDP / FTP / Telnet / VNC Brute-Force — `T1110`
  - Ransomware / Lateral Movement (multi-host SMB/RDP probing) — `T1021`
  - Rogue DHCP Server & DHCP Starvation — `T1557`
- **Self-Calibrating ML + Explainable AI (XAI):** `StandardScaler` + `IsolationForest` pipeline with live traffic calibration (`--calibrate`) and Z-score feature attribution (`Why: syn_ratio (+11.3σ)`).
- **Active Defense (IPS):** Automatic firewall blocking via `pfctl` (macOS) and `iptables` (Linux) with automatic gateway/localhost whitelisting and one-command rollback (`--unblock-all`).
- **Passive Fingerprinting:** Offline/online MAC Vendor OUI resolution and TTL-based OS estimation.
- **Local Web SOC Console:** Minimalist FastAPI split-pane console (`http://127.0.0.1:8000`) with live event inspector and one-click IPS controls.
- **Research Benchmark:** Reproducible CIC-IDS2017 / UNSW-NB15 evaluation suite (`benchmarks/run_benchmark.py` -> [`EVALUATION.md`](EVALUATION.md)).

## Quick Start

    python3 -m venv venv
    ./venv/bin/pip install -r requirements.txt

### 1. Calibrate ML Baseline on Your Network (Recommended)

    sudo ./venv/bin/python -m netsentinel.daemon -i en0 --calibrate 60

### 2. Launch Full Stack (Daemon + Web SOC Console)

    sudo ./venv/bin/python -m netsentinel.run -i en0
    # Enable Active Defense (IPS auto-blocking):
    sudo ./venv/bin/python -m netsentinel.run -i en0 --auto-block

Open `http://127.0.0.1:8000` in your browser.

### 3. Flush All Firewall Blocks

    sudo ./venv/bin/python -m netsentinel.daemon --unblock-all

### 4. Run Tests & Research Benchmark

    ./venv/bin/pytest -v
    ./venv/bin/python benchmarks/run_benchmark.py --synthetic

## Live Red-Team Validation

See [docs/LIVE_VALIDATION.md](docs/LIVE_VALIDATION.md) for live Kali Linux validation results, SIEM CEF samples, and engineering notes.
