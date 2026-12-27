# NetSentinel ML Evaluation & Benchmark

- **Dataset:** `CIC-IDS2017 (Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv)`
- **Total Flows:** 100,000 (Benign: 87,512, Attack: 12,488)
- **Split:** 70% Train / 30% Test (Chronological / Time-Ordered — prevents same-session leakage)

| Model | Precision | Recall | F1-Score | ROC-AUC | FPR | Latency (ms / 1k flows) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| Isolation Forest (Raw 78 feat.) | 0.0000 | 0.0000 | **0.0000** | 0.5286 | 0.0485 | 5.95 |
| Isolation Forest (Core 11 feat. + Log) | 0.5601 | 0.0973 | **0.1658** | 0.9275 | 0.0518 | 10.18 |
| Random Forest (Supervised) | 1.0000 | 0.9996 | **0.9998** | 1.0000 | 0.0000 | 1.83 |
| Logistic Regression (Linear) | 0.9993 | 0.4414 | **0.6123** | 0.9330 | 0.0002 | 0.08 |

### Ablation Takeaway (Feature Selection)
- **Curse of Dimensionality:** Unsupervised Isolation Forest degrades on raw 78-feature CIC-IDS2017 flows due to noisy/zero-heavy dimensions.
- **Core Feature Selection + Log-Scaling:** Restricting to domain-relevant flow features (duration, packet counts, SYN/PSH/ACK flags, packet sizes) with `log1p` + `RobustScaler` significantly improves unsupervised anomaly separation without using any attack labels.
- **Supervised Baselines:** Random Forest and Logistic Regression remain upper bounds when labeled attack data is available.
