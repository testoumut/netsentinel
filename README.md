# NetSentinel

A modular, hybrid **Network Anomaly & Intrusion Detection** tool built in Python for Kali Linux and macOS. NetSentinel combines rule-based heuristics (SYN flood and port scan detection) with unsupervised machine learning (**Isolation Forest**) to identify suspicious IPv4 network behavior from live traffic or `.pcap` captures.

## Features
- **Offline & Live Analysis:** Inspect saved `.pcap` files or sniff live network interfaces with Scapy.
- **Hybrid Detection Engine:** Combines threshold-based rules (unique destination ports, SYN counts) with `scikit-learn` Isolation Forest anomaly detection.
- **Feature Engineering:** Aggregates packet-level metadata into per-source-IP behavioral profiles using Pandas.
- **Clean Reporting:** Color-coded terminal tables (`rich`) plus exportable **JSON** and dark-mode **HTML** security reports.
- **Automated Testing:** Includes `pytest` unit tests for detection logic.

## Quick Start
    git clone https://github.com/testoumut/netsentinel.git
    cd netsentinel
    python3 -m venv venv
    source venv/bin/activate
    pip install -r requirements.txt

## Usage
Run on the demo PCAP:
    python -m netsentinel.cli --pcap sample_pcaps/demo_scan.pcap --json report.json --html report.html

Run live capture (requires root/sudo):
    sudo ./venv/bin/python -m netsentinel.cli --live --count 200 --html live_report.html

Run tests:
    python -m pytest
