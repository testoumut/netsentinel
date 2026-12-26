# NetSentinel v2.0 — Technical Evaluation & Threat Analysis

## 1. Experimental Setup
To evaluate the trade-offs between static heuristics, unsupervised anomaly detection, and supervised classification, we benchmarked three detection engines (`benchmarks/evaluate_models.py`) across four traffic profiles:
- **Normal Host Traffic:** Standard web/application flows with occasional bursty clients.
- **Fast SYN Port Scans:** High-rate TCP SYN sweeps across 20–150 destination ports.
- **Stealth FIN Scans:** Low-SYN TCP FIN reconnaissance designed to bypass basic SYN-only monitors.
- **Slow / Evasive Scans:** Low-rate probes staying below static port (`< 15`) and SYN (`< 20`) thresholds.

## 2. Model Comparison
![Model Comparison](benchmarks/model_comparison.png)

### Key Findings
- **Rule-Based Engine:** Achieves near-zero False Positive Rate (FPR) on normal traffic and reliably catches high-volume SYN/FIN scans, but fails completely against slow/evasive scans designed to stay under static thresholds.
- **Isolation Forest (Unsupervised):** Requires no labeled training data and successfully flags novel/evasive anomalies that rules miss, at the cost of a higher FPR on bursty benign hosts.
- **Random Forest (Supervised):** Delivers the strongest overall Precision/Recall balance when labeled flow data is available, but depends on representative training samples and cannot generalize to unseen zero-day attack patterns without retraining.

## 3. Known Limitations & Evasion Vectors
No intrusion detection system is immune to evasion. Current limitations in NetSentinel v2.0 include:
1. **Distributed Multi-IP Scanning:** Features are aggregated per source IP (`src_ip`). An attacker distributing a port scan across multiple compromised hosts can stay below per-IP thresholds.
2. **Low-and-Slow Timing Attacks:** Spreading probes across hours or days dilutes `packets_per_sec` and mimics normal background traffic.
3. **Encrypted Payload Blindness:** NetSentinel inspects L2/L3/L4 headers (ARP, IP, TCP/UDP) and does not perform deep packet inspection (DPI) on encrypted application payloads.

## 4. Future Work
- Sliding time-window aggregation to detect coordinated multi-IP scans targeting the same destination subnet.
- Integration with labeled public datasets (e.g., CIC-IDS2017) via the `--csv` benchmark interface.
- Graph-based anomaly scoring using node centrality metrics on the generated attack provenance graph.

---

## 5. Real-World Validation: CIC-IDS2017 (DDoS)
To move beyond synthetic traffic, we evaluated all three engines on **50,000 cleaned flows** (56.72% attack ratio) from the real-world **CIC-IDS2017** dataset (`Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv`) using `benchmarks/evaluate_cicids.py`.

| Model | Precision | Recall | F1-Score | FPR | ROC-AUC |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **Rule-Based (Port-Scan Heuristics)** | 0.0021 | 0.0004 | 0.0006 | 0.2180 | 0.3912 |
| **Isolation Forest (Unsupervised)** | 0.0000 | 0.0000 | 0.0000 | 0.0502 | 0.6515 |
| **Random Forest (Supervised)** | 1.0000 | 0.9998 | 0.9999 | 0.0000 | 1.0000 |

![CIC-IDS2017 ROC Curve](benchmarks/cicids_roc_curve.png)
![CIC-IDS2017 Confusion Matrices](benchmarks/cicids_confusion_matrix.png)

### Empirical Insights
1. **Cross-Attack Failure of Static Rules:** Heuristics tuned for TCP port scans fail completely against volumetric DDoS traffic (Recall `0.0004`) while generating a `21.8%` False Positive Rate on benign flows.
2. **Threshold Sensitivity in Unsupervised ML:** Isolation Forest trained solely on benign flows achieved an ROC-AUC of `0.6515`, indicating partial ranking separation, but missed attacks at the default decision threshold due to unscaled flow-duration/byte features.
3. **Supervised Performance & Overfitting Caveat:** Random Forest achieved `0.9999` F1 on in-distribution DDoS flows, demonstrating strong supervised separability while highlighting the need for cross-dataset generalization testing against unseen attack families.

---

## 6. Live LAN Red-Team Validation (Kali Linux -> macOS)
To validate NetSentinel under real network conditions beyond offline datasets, we conducted controlled live red-team exercises on an isolated local area network between a Kali Linux attacker VM (`192.168.1.188`, VirtualBox Bridged + Promiscuous Mode) and a macOS host running NetSentinel live capture on `en0` (`192.168.1.216`).

| Attack Scenario | Tool / Command | Severity | Detected Indicators |
| :--- | :--- | :---: | :--- |
| **TCP SYN Port Scan** | `nmap -sS -p 1-100` | `HIGH` | 100 unique ports, 100 SYN packets from `192.168.1.188` |
| **Stealth FIN & Xmas Scan** | `nmap -sF` & `nmap -sX` (`-p 1-50`) | `HIGH` | 0 SYN packets; 50 FIN packets & 22 Xmas packets detected |
| **ARP Spoofing / MITM** | Controlled Scapy ARP reply spoofing | `CRITICAL` | Gateway IP (`192.168.1.1`) MAC change detected (`aa:bb:cc:11:22:33` -> `de:ad:be:ef:00:99`) |

![Live Attack Provenance Graph](live_attack_graph.png)

### Key Operational Takeaway
Live testing confirmed that packet-count-bounded capture (`--count N`) accurately detects burst attacks, but remains vulnerable to low-and-slow reconnaissance (e.g., `nmap -T2`) where background traffic fills the capture buffer before threshold triggers. Addressing this motivates the continuous sliding-window daemon architecture planned for **v5.0**.
