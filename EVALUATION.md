# NetSentinel ML Evaluation & Benchmark

- **Dataset:** `CIC-IDS2017 (Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv)`
- **Total Flows:** 100,000 (Benign: 87,512, Attack: 12,488)
- **Split:** 70% Train / 30% Test (Stratified, scalers fit on training split only)

| Model | Precision | Recall | F1-Score | ROC-AUC | FPR | Latency (ms / 1k flows) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| Isolation Forest (Raw 78 feat.) | 0.0015 | 0.0005 | **0.0008** | 0.5366 | 0.0507 | 9.08 |
| Isolation Forest (Core 11 feat. + Log) | 0.0792 | 0.0312 | **0.0448** | 0.9083 | 0.0518 | 15.60 |
| Random Forest (Supervised) | 1.0000 | 0.9989 | **0.9995** | 1.0000 | 0.0000 | 1.84 |
| Logistic Regression (Linear) | 0.9942 | 0.9987 | **0.9964** | 0.9997 | 0.0008 | 0.08 |

### Ablation Takeaway (Feature Selection)
- **Curse of Dimensionality:** Unsupervised Isolation Forest degrades on raw 78-feature CIC-IDS2017 flows due to noisy/zero-heavy dimensions.
- **Core Feature Selection + Log-Scaling:** Restricting to domain-relevant flow features (duration, packet counts, SYN/PSH/ACK flags, packet sizes) with `log1p` + `RobustScaler` significantly improves unsupervised anomaly separation without using any attack labels.
- **Supervised Baselines:** Random Forest and Logistic Regression remain upper bounds when labeled attack data is available.
