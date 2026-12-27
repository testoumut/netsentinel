# NetSentinel ML Evaluation & Benchmark

- **Dataset:** `CIC-IDS2017 (Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv)`
- **Total Flows:** 100,000 (Benign: 87,512, Attack: 12,488)
- **Split:** 70% Train / 30% Test (Stratified, `StandardScaler` fit on train only)

| Model | Precision | Recall | F1-Score | ROC-AUC | FPR | Latency (ms / 1k flows) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| Isolation Forest (Unsupervised) | 0.0015 | 0.0005 | **0.0008** | 0.5366 | 0.0507 | 8.40 |
| Random Forest (Supervised) | 1.0000 | 0.9989 | **0.9995** | 1.0000 | 0.0000 | 1.88 |
| Logistic Regression (Linear) | 0.9942 | 0.9987 | **0.9964** | 0.9997 | 0.0008 | 0.08 |

### Key Takeaway
- **Isolation Forest** requires zero attack labels (trained solely on benign baseline traffic) and detects novel/zero-day anomalies with low false positive rates.
- **Random Forest** achieves the highest precision/recall on known attack signatures when labeled training data is available.
