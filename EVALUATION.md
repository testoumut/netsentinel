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
