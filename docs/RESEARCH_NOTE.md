# Empirical Robustness, FPR-Constrained Operating-Point Optimization, and Concept Drift Resilience in Unsupervised Network Anomaly Detection

**Technical Research Note — NetSentinel `v0.8.0`–`v1.1.0`** *(For the full 2-column submission-ready LaTeX manuscript, see [`docs/paper/netsentinel_paper.tex`](paper/netsentinel_paper.tex).)*

## Abstract

Unsupervised network anomaly detectors deployed on live host telemetry face four coupled operational failure modes: (i) **calibration poisoning**, where low-rate reconnaissance during baseline capture shifts scaling and decision boundaries; (ii) **adaptive mimicry**, where adversaries dilute malicious windows with benign-sized chaff packets; (iii) **unseen attack shift**, where novel anomaly geometries differ from prior validation attacks; and (iv) **benign concept drift**, where legitimate enterprise workload changes trigger alert fatigue. This technical note presents an empirical robustness, drift-resilience, and False-Positive-Rate (FPR)-constrained operating-point study implemented in **NetSentinel `v0.8.0`**. We combine Anscombe variance-stabilized Median/MAD pre-filtering, a commensurate dual-signal ensemble fusing Isolation Forest scores with robust statistical deviations, finite-sample Neyman-Pearson threshold calibration, and pure-NumPy Population Stability Index (PSI) + two-sample Kolmogorov-Smirnov (KS) drift monitoring with Bonferroni significance gating. Across a strict leakage-free 3-way split (**Train / Validation / Held-Out Test**, $N = 10$ independent seeds), we evaluate poisoning resistance up to $35\%$, convex mimicry blending up to $90\%$, leave-one-attack-out (LOAO) generalization across four anomaly families, concept drift recalibration recovery, and a six-variant ablation study. Our measurements document both concrete gains—resisting $5\%$–$25\%$ poisoning where `StandardScaler` fails at $5\%$, lifting $30\%$ unsupervised poisoning recall from $0.5427$ to $0.8627$, and reducing post-drift benign FPR from $0.6687$ to $0.0473$ with $0/10$ stationary false severe alarms—and candid failure modes, including MAD inlier implosion on multi-modal traffic, breakdown past $35\%$ unsupervised poisoning, and universal degradation under $90\%$ feature mimicry.

---

## 1. Research Question & Threat Model

### 1.1 Research Question
Can a lightweight, CPU-only unsupervised anomaly engine operating on low-dimensional per-host window telemetry ($d = 5$ features per $10\text{s}$ slice) maintain calibrated false-positive control ($\mathrm{FPR} \le \alpha$) under calibration poisoning and non-stationary benign traffic without sacrificing joint-feature sensitivity or degrading real-time packet throughput?

### 1.2 Feature Representation
Over each periodic observation window of length $\Delta t = 10\text{s}$, NetSentinel aggregates per-source TCP host activity into a feature vector $\mathbf{x} \in \mathbb{R}^5$:

$$\mathbf{x} = \begin{bmatrix} x_1 & x_2 & x_3 & x_4 & x_5 \end{bmatrix}^\top = \begin{bmatrix} \text{pkt\_count} & \text{unique\_ports} & \text{syn\_ratio} & \text{stealth\_ratio} & \text{avg\_pkt\_size} \end{bmatrix}^\top$$

### 1.3 Threat & Environment Model
We study four adversarial and operational stressors:

1. **Calibration Data Poisoning ($\epsilon$-contamination):** During unsupervised baseline capture, an adversary injects malicious host windows at contamination rate $\epsilon \in [0, 0.35]$, yielding a mixed calibration set $\mathcal{D}_{\text{train}} = (1 - \epsilon) P_{\text{benign}} + \epsilon P_{\text{poison}}$.
2. **Adaptive Feature Mimicry ($\rho$-blending):** At test time, an adversary pads stealth reconnaissance with benign-like traffic, producing convexly blended host profiles $\tilde{\mathbf{x}}(\rho) = (1 - \rho)\mathbf{x}_{\text{atk}} + \rho\mathbf{x}_{\text{benign}}$ for $\rho \in \{0, 0.25, 0.50, 0.75, 0.90\}$.
3. **Unseen Attack Shift (Leave-One-Attack-Out):** Operators may tune ensemble weights using historical anomaly families, yet encounter an unseen fourth anomaly geometry at deployment.
4. **Benign Concept Drift ($P_A \to P_B$):** Legitimate network workloads shift abruptly (e.g., introduction of sustained video conferencing and cloud backup hosts shifting `pkt_count` and `avg_pkt_size`), invalidating the historical baseline without any malicious activity.

---

## 2. Mathematical Formulation

### 2.1 Anscombe Stabilization & Median/MAD Outlier Trimming
Non-negative count and packet-size features ($j \in \{1, 2, 5\}$) exhibit strong right skew under multi-modal benign traffic. Prior to outlier pre-filtering and statistical anomaly scoring, we apply a square-root (Anscombe-style) variance-stabilizing transform $\phi(\mathbf{x})$ to non-negative count/size coordinates:

$$\phi_j(x) = \begin{cases} \sqrt{\max(x_j, 0)} & j \in \{1, 2, 5\} \\ x_j & j \in \{3, 4\} \end{cases}$$

Across calibration windows $\{\mathbf{z}_i = \phi(\mathbf{x}_i)\}_{i=1}^{n}$, we estimate per-feature location $\hat{m}_j = \mathrm{median}_i(z_{ij})$ and consistent robust scale:

$$\hat{\sigma}_j = \begin{cases} 1.4826 \cdot \mathrm{median}_i |z_{ij} - \hat{m}_j| & \text{if } \mathrm{MAD}_j > 0 \\ \mathrm{IQR}_j / 1.349 & \text{else if } \mathrm{IQR}_j > 0 \\ \mathrm{std}_j & \text{else if } \mathrm{std}_j > 0 \\ 1.0 & \text{otherwise (constant feature)} \end{cases}$$

A calibration window is flagged as an outlier if $\max_{j} |z_{ij} - \hat{m}_j| / \hat{\sigma}_j > \theta_{\text{MAD}}$ (default $\theta_{\text{MAD}} = 4.0$). To prevent catastrophic over-pruning on small or legitimately heavy-tailed captures, rejections are capped at $r_{\max} = \min(\lfloor 0.25 n \rfloor, \max(0, n - n_{\min}))$, ranking flagged points by descending $\max_j |z_{ij} - \hat{m}_j| / \hat{\sigma}_j$.

**Breakdown Connection:** While the univariate median and MAD possess an asymptotic $50\%$ breakdown point, `RobustScaler` relies on the interquartile range ($\mathrm{IQR} = Q_{75} - Q_{25}$), whose asymptotic breakdown point is **$25\%$**. Aligning the rejection cap at $25\%$ guarantees complete removal of extreme scan contamination for $\epsilon \le 25\%$; once $\epsilon > 25\%$, residual unrejected poison leaks into the retained set (`calibration_warning` explicitly flags `"Rejection cap reached"`).

### 2.2 Dual-Signal Robust Ensemble
Isolation Forest excels at isolating **joint-feature interactions** (e.g., high `pkt_count` combined with tiny `avg_pkt_size` where neither marginal coordinate alone is extreme), but loses sensitivity once residual training contamination exceeds its tree-subsampling tolerance. Conversely, coordinate-wise robust Z-scores inherit the $50\%$ Median/MAD breakdown point and detect sharp marginal tail excursions, but are blind to empty joint quadrants.

Given retained training windows $\mathcal{D}_{\text{fit}}$, we compute two oriented anomaly signals (higher = more anomalous):

1. **Oriented Isolation Forest score:** $s_{\text{IF}}(\mathbf{x}) = -f_{\text{IF}}(\mathrm{RobustScaler}(\mathbf{x}))$.
2. **Anscombe-stabilized RMS Modified Z-score:**

$$s_{\text{stat}}(\mathbf{x}) = \sqrt{\frac{1}{d} \sum_{j=1}^{d} \left( \frac{\phi_j(\mathbf{x}) - \hat{m}_j}{\hat{\sigma}_j} \right)^2}$$

Because $s_{\text{IF}}$ and $s_{\text{stat}}$ occupy incompatible numerical ranges, we compute robust scalar normalization parameters $(\mu_k, \gamma_k)$—median and $\mathrm{IQR}/1.349$ fallback—strictly on $\mathcal{D}_{\text{fit}}$ for $k \in \{\text{IF}, \text{stat}\}$:

$$\tilde{s}_k(\mathbf{x}) = \frac{s_k(\mathbf{x}) - \mu_k}{\gamma_k}, \qquad S_w(\mathbf{x}) = w\,\tilde{s}_{\text{IF}}(\mathbf{x}) + (1 - w)\,\tilde{s}_{\text{stat}}(\mathbf{x}), \quad w \in [0, 1]$$

### 2.3 Neyman-Pearson FPR-Constrained Operating-Point Optimization
Rather than relying on Isolation Forest's fixed `contamination` heuristic, we enforce an explicit operator false-positive budget $\alpha \in (0, 0.5)$ (default $\alpha = 0.05$ for `balanced`/`lab`, $\alpha = 0.02$ for `strict`). Given a disjoint benign validation set $\mathcal{D}_{\text{val}}^{-}$ of size $m$, for any candidate weight $w$ we pin the decision threshold $\tau(w)$ to the conservative finite-sample conformal order statistic:

$$\tau(w) = S_w^{(k)}, \qquad k = \min\!\left(\left\lceil (m + 1)(1 - \alpha) \right\rceil,\, m\right)$$

Under exchangeability between $\mathcal{D}_{\text{val}}^{-}$ and future stationary benign windows, this split-conformal quantile provides the finite-sample guarantee $\mathbb{P}(S_w(\mathbf{x}_{\text{test}}^{-}) > \tau(w)) \le \alpha$.

- **Unsupervised live calibration (`val_attacks is None`):** When no labeled attacks exist (the standard `--calibrate` path), NetSentinel holds out an internal $20\%$ slice of retained calibration windows to set $\tau(0.5)$ with fixed balanced weight $w = 0.5$.
- **Validation-guided optimization (`val_attacks` provided):** Over the deterministic grid $w \in \{0.0, 0.1, \dots, 1.0\}$, we solve the constrained empirical optimization strictly on the Validation split:

$$(w^*, \tau^*) = \arg\min_{w \in \mathcal{G}} \;\widehat{\mathrm{FNR}}_{\text{val}}\big(w, \tau(w)\big) \quad \text{subject to} \quad \widehat{\mathrm{FPR}}_{\text{val}}^{-}\big(w, \tau(w)\big) \le \alpha$$

breaking exact empirical FNR ties toward balanced $w = 0.5$ to reduce selection variance.

### 2.4 Window-Level Concept Drift Detection (Pure NumPy PSI & KS)
To detect benign distribution shifts without adding per-packet latency, `ConceptDriftMonitor` runs exclusively during periodic window ticks (`run_tick()`) on a bounded sliding buffer ($W = 150$, minimum evaluation size $n_{\min} = 50$) compared against a bounded calibration reservoir ($n_{\text{ref}} \le 500$).

For each feature $j$, we construct reference-anchored quintile bins ($B = 5$, deduplicated for low-cardinality features) and compute the smoothed Population Stability Index with symmetric prior $\varepsilon = 0.005$:

$$q_{jb}' = \frac{q_{jb} + \varepsilon}{1 + B\varepsilon}, \qquad p_{jb}' = \frac{p_{jb} + \varepsilon}{1 + B\varepsilon}, \qquad \mathrm{PSI}_j = \sum_{b=1}^{B} (p_{jb}' - q_{jb}') \ln\!\left(\frac{p_{jb}'}{q_{jb}'}\right)$$

Symmetric smoothing preserves $\mathrm{PSI}_j = 0$ when $p_j = q_j$ while eliminating finite-sample empty-bin explosions. In parallel, we compute the exact two-sample Kolmogorov-Smirnov supremum statistic $D_j = \sup_t |\hat{F}_{\text{ref}, j}(t) - \hat{F}_{\text{cur}, j}(t)|$ via sorted empirical CDFs (`np.searchsorted`) and Stephens' asymptotic Kolmogorov survival approximation $p_j$. Because PSI alone lacks sample-size calibration across $d$ simultaneous features, `SEVERE_DRIFT` (`recalibration_recommended=True`) requires **both** effect size and **Bonferroni-corrected** statistical significance ($\alpha_{\text{Bonf}} = 0.05 / d$):

$$\exists j: \big(\mathrm{PSI}_j \ge 0.25 \;\wedge\; p_j < \alpha_{\text{Bonf}}\big) \;\;\lor\;\; \big(D_j \ge 1.5\,\theta_{\text{KS}} \;\wedge\; p_j < \alpha_{\text{Bonf}} \;\wedge\; \max_k \mathrm{PSI}_k \ge 0.10\big)$$

Drift alerts are emitted as rate-limited (`cooldown_sec = 300`) `MEDIUM | DRIFT` advisories and are structurally barred from IPS auto-blocking and kill-chain escalation.

---

## 3. Experimental Protocol

All five experiments are implemented in [`benchmarks/research_eval.py`](../benchmarks/research_eval.py) and executed across **$N = 10$ independent seeds** (`0..9`) with target FPR budget $\alpha = 0.05$.

- **Zero Data Leakage:** For every seed and experiment, `np.random.SeedSequence(base + seed).spawn(k)` generates strictly disjoint RNG streams for **Train (Calibration)**, **Validation (Operating-Point Selection)**, and **Held-Out Test**. Neither threshold $\tau$ nor ensemble weight $w$ ever observes held-out test samples or held-out unseen attack families.
- **Synthetic Workload Disclosure:** All controlled sweeps use parameterized 5D synthetic host-window generators to allow exact $\epsilon$-poisoning, $\rho$-mimicry, and $P_A \to P_B$ shift control. Benign LAN traffic is a 4-mode mixture ($60\%$ browsing, $20\%$ high-byte streaming, $12\%$ multi-tab HTTPS, $8\%$ light control; $n_{\text{train}} = 300$, $n_{\text{val}} = 200$, $n_{\text{test}} = 300$). Four distinct attack families are evaluated:
  - `stealth_scan`: moderate `pkt_count` ($20$–$50$), elevated `unique_ports` ($9$–$17$), high `syn_ratio` ($0.70$–$0.98$), small packets ($54$–$78\text{B}$).
  - `syn_burst`: high `pkt_count` ($95$–$260$), normal `unique_ports` ($1$–$3$), high `syn_ratio` ($0.58$–$0.94$), small packets ($54$–$86\text{B}$).
  - `exfil_asymmetry`: very high `pkt_count` ($210$–$480$), normal `unique_ports` ($1$–$2$), low `syn_ratio`, near-MTU packets ($1390$–$1500\text{B}$).
  - `dns_beacon_burst`: joint-interaction anomaly pairing streaming-like `pkt_count` ($65$–$160$) with control-like tiny packets ($58$–$108\text{B}$) while keeping `unique_ports` ($1$–$2$) and `syn_ratio` ($0.01$–$0.08$) completely normal.
- **Metrics:** Every table below reports `mean ± std` (sample std, `ddof=1`) copied verbatim from [`benchmarks/results/v080_research_results.json`](../benchmarks/results/v080_research_results.json).

---

## 4. Empirical Results & Ablation Study

### 4.1 Experiment 1 — Calibration Poisoning Sweep ($\epsilon \in [0\%, 35\%]$)

We compare four configurations on identical poisoned `Train` sets and clean held-out `Test` sets (`150` `stealth_scan` + `300` multi-modal benign): (1) `Legacy v0.4.0` (`StandardScaler` + IF), (2) `Hardened IF v0.5.0` (`RobustScaler` + MAD Trim + IF), (3) `v0.8.0 Ensemble (Internal Unsupervised tau)` using only the internal $20\%$ trimmed-calibration split (zero clean validation set assumed), and (4) `v0.8.0 Ensemble (Clean Val tau)` calibrating $\tau(\alpha = 0.05)$ on clean disjoint `val_benign` (zero attack labels).

| Poison $\epsilon$ | Legacy `v0.4.0` Recall | Hardened IF `v0.5.0` Recall | `v0.8.0` Ens. (Int. $\tau$) Recall | `v0.8.0` Ens. (Val $\tau$) Recall | `v0.8.0` Ens. (Val $\tau$) FPR | Rejected Windows |
| :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **0%** | `1.0000 ± 0.0000` | `1.0000 ± 0.0000` | `1.0000 ± 0.0000` | `1.0000 ± 0.0000` | `0.0543 ± 0.0208` | `3.8 ± 6.9` |
| **5%** | **`0.3800 ± 0.1007`** | `1.0000 ± 0.0000` | `1.0000 ± 0.0000` | `1.0000 ± 0.0000` | `0.0467 ± 0.0230` | `24.1 ± 8.9` |
| **10%** | `0.2067 ± 0.0531` | `1.0000 ± 0.0000` | `1.0000 ± 0.0000` | `1.0000 ± 0.0000` | `0.0473 ± 0.0176` | `48.8 ± 7.9` |
| **15%** | `0.1313 ± 0.0595` | `1.0000 ± 0.0000` | `1.0000 ± 0.0000` | `1.0000 ± 0.0000` | `0.0523 ± 0.0196` | `71.2 ± 8.9` |
| **20%** | `0.0973 ± 0.0591` | `1.0000 ± 0.0000` | `1.0000 ± 0.0000` | `1.0000 ± 0.0000` | `0.0513 ± 0.0170` | `92.6 ± 0.8` |
| **25%** | `0.0593 ± 0.0266` | `1.0000 ± 0.0000` | `1.0000 ± 0.0000` | `1.0000 ± 0.0000` | `0.0467 ± 0.0189` | `100.0 ± 0.0` |
| **30%** | `0.0647 ± 0.0269` | `0.5427 ± 0.1392` | **`0.8627 ± 0.0744`** | `1.0000 ± 0.0000` | `0.0500 ± 0.0191` | `107.0 ± 0.0` *(25% cap)* |
| **35%** | `0.0267 ± 0.0201` | **`0.2367 ± 0.1196`** | **`0.4800 ± 0.1639`** | `0.9640 ± 0.0556` | `0.0503 ± 0.0184` | `113.0 ± 6.3` *(25% cap)* |

![Calibration Poisoning Breakdown Curve](figures/poisoning_breakdown.png)

**Findings:**
- **Empirical breakdown points ($<0.50$ recall):** `Legacy v0.4.0` breaks down immediately at **$\epsilon = 5\%$** (`0.3800 ± 0.1007`). `Hardened IF v0.5.0` holds `1.0000` through $25\%$, drops sharply to `0.5427 ± 0.1392` at $30\%$, and breaks down at **$35\%$** (`0.2367 ± 0.1196`).
- **Graceful post-cap degradation:** Even without a clean validation set (`Int. tau`), fusing $s_{\text{stat}}$ lifts $30\%$ poisoning recall by **$+32.0$ percentage points** over IF-only (`0.8627` vs. `0.5427`), honestly crossing below $0.50$ at **$\epsilon = 35\%$** (`0.4800 ± 0.1639`) as residual unrejected poison saturates the internal $20\%$ holdout quantile. With a clean operator-vetted validation set (`Val tau`), held-out benign FPR tracks $\alpha = 0.05$ tightly (`0.0467`–`0.0543`) while recall remains `0.9640 ± 0.0556` at $35\%$.

---

### 4.2 Experiment 2 — Adaptive Mimicry Evasion Curve ($\rho \in [0\%, 90\%]$)

| Mimicry Blending $\rho$ | Legacy `v0.4.0` Recall | Hardened IF `v0.5.0` Recall | `v0.8.0` Ensemble Recall |
| :---: | :---: | :---: | :---: |
| **0%** *(raw stealth scan)* | `1.0000 ± 0.0000` | `1.0000 ± 0.0000` | `1.0000 ± 0.0000` |
| **25%** | `1.0000 ± 0.0000` | `1.0000 ± 0.0000` | `1.0000 ± 0.0000` |
| **50%** | `0.9953 ± 0.0077` | `0.9993 ± 0.0021` | `0.9993 ± 0.0021` |
| **75%** | `0.7187 ± 0.0761` | `0.7247 ± 0.0795` | `0.6200 ± 0.2099` |
| **90%** | **`0.0807 ± 0.0278`** | **`0.0927 ± 0.0292`** | **`0.0893 ± 0.0584`** |

*(Clean held-out benign FPR across seeds: Legacy `0.0203 ± 0.0105`, Hardened IF `0.0247 ± 0.0159`, `v0.8.0` Ensemble `0.0507 ± 0.0135`.)*

![Adaptive Mimicry Evasion Curve](figures/mimicry_evasion.png)

**Findings:** All three pipelines preserve $>99.5\%$ recall up to $\rho = 50\%$ benign blending, degrade meaningfully at $\rho = 75\%$ (`0.62`–`0.72`), and collapse together below $10\%$ recall at **$\rho = 90\%$**. At $\rho = 75\%$, `v0.8.0` Ensemble exhibits lower mean recall (`0.6200`) and higher variance (`± 0.2099`) than IF-only (`0.7247`) because benign blending collapses marginal Z-scores ($s_{\text{stat}}$) faster than tree isolation depth. This confirms an intrinsic feature-space limit: once blended probes fall within the empirical support of normal traffic, metadata-only window anomaly detectors cannot separate them without longer-horizon behavioral or stateful rules.

---

### 4.3 Experiment 3 — Unseen Attack Generalization (Leave-One-Attack-Out)

For each held-out attack family, `LOAO` tunes $(w^*, \tau^*)$ strictly on `val_benign` plus the *other three* validation families ($\alpha = 0.05$), while `Unsupervised (w=0.5)` sets $\tau$ using `val_benign` alone (zero attack labels).

| Held-Out Unseen Family | LOAO Selected $w^*$ | LOAO Recall | LOAO Benign FPR | Unsupervised ($w=0.5$) Recall | Hardened IF `v0.5.0` Recall |
| :--- | :---: | :---: | :---: | :---: | :---: |
| `stealth_scan` | `0.8300 ± 0.1703` | `1.0000 ± 0.0000` | `0.0570 ± 0.0157` | `1.0000 ± 0.0000` | `1.0000 ± 0.0000` |
| `syn_burst` | `0.8300 ± 0.1703` | `1.0000 ± 0.0000` | `0.0570 ± 0.0157` | `1.0000 ± 0.0000` | `1.0000 ± 0.0000` |
| `exfil_asymmetry` | `0.8700 ± 0.1567` | `0.9325 ± 0.1062` | `0.0573 ± 0.0155` | **`1.0000 ± 0.0000`** | `0.8000 ± 0.1509` |
| `dns_beacon_burst` | `0.5000 ± 0.0000` | `0.3792 ± 0.1589` | `0.0530 ± 0.0122` | `0.3792 ± 0.1589` | `0.3933 ± 0.1981` |
| **Macro Average** | — | **`0.8279 ± 0.2794`** | `0.0561 ± 0.0144` | **`0.8448 ± 0.2827`** | `0.7983 ± 0.2779` |

*(Held-out benign FPR: Unsupervised $w=0.5$ `0.0530 ± 0.0117`; Hardened IF `0.0280 ± 0.0110`.)*

**Findings:**
- Both `v0.8.0` variants beat `Hardened IF v0.5.0` on macro unseen recall (`0.8448` / `0.8279` vs. `0.7983`), driven by strong gains on volumetric `exfil_asymmetry` (`1.0000` / `0.9325` vs. `0.8000`).
- Notably, **pure unsupervised $w = 0.5$ slightly outperforms validation-guided LOAO** on unseen `exfil_asymmetry` (`1.0000` vs. `0.9325`): when `dns_beacon_burst` is in the validation set, LOAO shifts $w^* \to 0.87$ toward Isolation Forest, which slightly under-weights $s_{\text{stat}}$ on unseen `exfil_asymmetry`. This demonstrates an honest attack-shift trade-off: fixed $w = 0.5$ serves as a stronger minimax default when future attack geometries are unknown.
- All unsupervised window detectors struggle on `dns_beacon_burst` (`0.379`–`0.393` recall), underscoring why NetSentinel pairs ML with dedicated stateful C2/DNS detectors (`C2BeaconTracker`, `detect_dns_tunneling`).

---

### 4.4 Experiment 4 — Concept Drift Simulation & Recalibration Recovery

We calibrate on baseline office traffic (Regime A), stream `120` stationary Regime A windows, then transition to `150` shifted Regime B windows ($65\%$ high-throughput video/backup hosts, $100\%$ benign), followed by drift-triggered recalibration on disjoint Regime B data.

| Evaluation Phase / Metric | Measured Value ($N = 10$ seeds) |
| :--- | :---: |
| **Stationary Regime A — Max PSI** | `0.0963 ± 0.0377` |
| **Stationary Regime A — Max KS** | `0.1400 ± 0.0274` |
| **Stationary Regime A — False `SEVERE_DRIFT` Alert Rate** | **`0.0000 ± 0.0000`** (`0 / 10` seeds) |
| **Shifted Regime B — Max PSI** | `1.2743 ± 0.1123` |
| **Shifted Regime B — Max KS** | `0.6550 ± 0.0303` |
| **Shifted Regime B — `SEVERE_DRIFT` Detection Rate** | **`1.0000 ± 0.0000`** (`10 / 10` seeds) |
| **Shifted Regime B — Detection Latency (windows)** | `39.0000 ± 9.9443` |
| **Regime B Held-Out Benign FPR — Before Recalibration** | **`0.6687 ± 0.0100`** *(alert storm)* |
| **Regime B Held-Out Benign FPR — After Recalibration** | **`0.0473 ± 0.0178`** *(restored $\le \alpha$)* |
| **Regime B Held-Out Scan Recall — Before $\to$ After Recalibration** | `1.0000 ± 0.0000` $\to$ `1.0000 ± 0.0000` |

![Concept Drift PSI/KS Trajectory and FPR Recalibration Recovery](figures/concept_drift_recovery.png)

**Findings:** Without drift awareness, benign workload migration causes a **$66.9\%$ false-positive storm**. Quintile binning ($B = 5$, $n_{\min} = 50$), symmetric smoothing, and Bonferroni KS gating eliminate stationary false severe alarms (`0/10` seeds) while detecting Regime B in $10/10$ seeds within $39.0 \pm 9.9$ windows. Recalibrating on Regime B slashes benign FPR by **$92.9\%$ relative** (`0.6687` $\to$ `0.0473`) with zero loss in stealth-scan recall (`1.0000`).

---

### 4.5 Experiment 5 — Component Ablation Study ($\epsilon = 15\%$ Poisoning + 4-Family Test)

All six variants train on identical $15\%$-poisoned multi-modal data (`300` clean + `52` scan poison) and are evaluated on identical held-out test sets (`300` multi-modal benign + `240` mixed attacks across all 4 families).

| Variant | Overall Recall | `stealth_scan` Recall | `dns_beacon` Recall | Benign FPR | F1-Score | Rejected Win. |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **Full `v0.8.0` (Ens. + MAD + Val FPR)** | `0.8763 ± 0.0482` | `1.0000 ± 0.0000` | `0.5400 ± 0.1983` | `0.0530 ± 0.0195` | **`0.9017 ± 0.0271`** | `73.6 ± 7.0` |
| **Without MAD Trim (Clean Val FPR)** | `0.9150 ± 0.0293` | `0.9700 ± 0.0414` | `0.6900 ± 0.1007` | `0.0520 ± 0.0213` | `0.9242 ± 0.0141` | `0.0 ± 0.0` |
| **Without MAD Trim (Unsup. Int. $\tau$)** | **`0.1750 ± 0.1077`** | **`0.2617 ± 0.1042`** | **`0.0000 ± 0.0000`** | `0.0000 ± 0.0000` | **`0.2859 ± 0.1462`** | `0.0 ± 0.0` |
| **IF-Only ($w = 1.0$, MAD + Val FPR)** | `0.8454 ± 0.0494` | `1.0000 ± 0.0000` | `0.5517 ± 0.2154` | `0.0460 ± 0.0133` | `0.8879 ± 0.0262` | `73.6 ± 7.0` |
| **Robust-Stat-Only ($w = 0.0$, MAD + Val FPR)** | `0.7542 ± 0.0059` | `1.0000 ± 0.0000` | **`0.0167 ± 0.0236`** | `0.0473 ± 0.0146` | `0.8319 ± 0.0068` | `73.6 ± 7.0` |
| **Uncalibrated Default Threshold (`v0.5.0`)** | `0.8475 ± 0.0713` | `1.0000 ± 0.0000` | `0.5867 ± 0.1800` | `0.0547 ± 0.0430` | `0.8838 ± 0.0256` | `73.6 ± 7.0` |

**Key Ablation Takeaways:**
1. **Why MAD trimming is mandatory in unsupervised deployments:** Without an oracle clean validation set (`Unsup. Int. tau`), disabling MAD trimming causes catastrophic collapse at $15\%$ poisoning (Recall `0.1750`, F1 `0.2859`, `dns_beacon = 0.0000`) because $15\%$ poison exceeds $\alpha = 5\%$ and pulls $\tau$ directly into the attack cluster.
2. **Discovery of MAD inlier implosion:** When a clean oracle validation set *is* present (`Without MAD Trim, Clean Val FPR`), skipping MAD trimming degrades poisoned `stealth_scan` recall (`1.0000` $\to$ `0.9700`), yet lifts `dns_beacon` recall (`0.5400` $\to$ `0.6900`). Diagnostic inspection reveals the cause: because `stealth_scan` `pkt_count` ($20$–$50$) sits near the benign median ($\approx 33$), injecting $52$ scan windows *shrinks* $\mathrm{MAD}(\sqrt{\text{pkt\_count}})$ from `2.327` to `1.723`, causing univariate MAD filtering to over-trim $\approx 21$ heavy benign streaming windows (`73.6` rejected vs. `52` actual poison) and softening IF boundary tightness near `dns_beacon_burst`.
3. **Why both ensemble signals are necessary:** `Robust-Stat-Only` ($w=0$) fails completely on joint-interaction `dns_beacon_burst` (`0.0167` recall), while `IF-Only` ($w=1$) underperforms on volumetric tails (`0.8454` vs. `0.8763` overall). Combining both in `Full v0.8.0` improves F1 over `IF-Only` (`0.9017` vs. `0.8879`), `Stat-Only` (`0.8319`), and `Uncalibrated Default` (`0.8838`), while cutting benign FPR standard deviation by **$2.2\times$** relative to uncalibrated IF (`± 0.0195` vs. `± 0.0430`).

---

### 4.6 Real-World UNSW-NB15 Validation (`v1.1.0`, $N = 5$ seeds, 175,341 Untouched Held-Out Test Flows)

To validate our controlled 5D findings on real heterogeneous network telemetry without data leakage, [`benchmarks/real_dataset_eval.py`](../benchmarks/real_dataset_eval.py) evaluates the official UNSW-NB15 benchmark (`UNSW_NB15_training-set.csv`: `82,332` flows; `UNSW_NB15_testing-set.csv`: `175,341` flows) using 20 strictly numeric non-label flow features (`id`, `label`, and `attack_cat` excluded). Official training flows are partitioned into disjoint **Calibration Train** (`4,000` benign/seed) and **Operating-Point Validation** (`3,000` benign/seed) pools, while the entire `175,341`-flow official testing CSV remains **100% untouched** across Experiments R1–R3 (raw artifact: [`benchmarks/results/v110_unsw_nb15_results.json`](../benchmarks/results/v110_unsw_nb15_results.json)).

#### Exp R1 — Real-World Poisoning Sweep ($\epsilon \in [0\%, 30\%]$)

| Poison $\epsilon$ | Legacy `v0.4.0` Recall / ROC-AUC | Hardened IF `v0.5.0` Recall / FPR | `v0.8+` Ensemble ($\alpha=0.05$) Recall / FPR / ROC-AUC / PR-AUC | `v0.8+` Ensemble ($\alpha=0.10$) Recall / FPR / F1 |
| :---: | :---: | :---: | :---: | :---: |
| **0%** | `0.0663 ± 0.0370` / `0.7248` | `0.5150 ± 0.0773` / `0.1008 ± 0.0537` | `0.4510 ± 0.0042` / `0.0350 ± 0.0021` / `0.7461` / `0.8887` | `0.5676 ± 0.0100` / `0.0893` / `0.7053` |
| **5%** | `0.0200 ± 0.0024` / `0.6882` | `0.5357 ± 0.0783` / `0.0995 ± 0.0402` | `0.4421 ± 0.0152` / `0.0336 ± 0.0025` / `0.7442` / `0.8885` | `0.5688 ± 0.0120` / `0.0855` / `0.7070` |
| **10%** | `0.0186 ± 0.0014` / `0.6377` | `0.5064 ± 0.0528` / `0.0834 ± 0.0214` | `0.4384 ± 0.0232` / `0.0341 ± 0.0029` / `0.7401` / `0.8858` | `0.5578 ± 0.0040` / `0.0892` / `0.6974` |
| **15%** | `0.0201 ± 0.0007` / `0.5990` | `0.3622 ± 0.0396` / `0.0740 ± 0.0043` | `0.3804 ± 0.0239` / `0.0364 ± 0.0038` / `0.7320` / `0.8791` | `0.5136 ± 0.0419` / `0.0915` / `0.6591` |
| **20%** | `0.0192 ± 0.0011` / `0.5448` | `0.1034 ± 0.0870` / `0.0701 ± 0.0054` | **`0.3491 ± 0.0159`** / `0.0403 ± 0.0145` / `0.7312` / `0.8737` | **`0.4452 ± 0.0311`** / `0.0927` / `0.5976` |
| **25%** | `0.0206 ± 0.0018` / `0.4799` | `0.0273 ± 0.0115` / `0.0239 ± 0.0193` | **`0.2650 ± 0.0832`** / `0.0514 ± 0.0108` / `0.7404` / `0.8471` | **`0.3910 ± 0.0243`** / `0.1127` / `0.5413` |
| **30%** | `0.0203 ± 0.0009` / `0.4243` | `0.0212 ± 0.0025` / `0.0083 ± 0.0015` | `0.1753 ± 0.0641` / `0.0559 ± 0.0111` / `0.6973` / `0.8090` | `0.3441 ± 0.0339` / `0.1179` / `0.4911` |

![UNSW-NB15 Real-World Poisoning Curve](figures/unsw_poisoning_curve.png)

#### Exp R2 — Honest Per-Category Held-Out Recall (All 9 UNSW-NB15 Classes)

| Category (`n_test`) | Clean `0%` Ens. ($\alpha=0.05$) | Clean `0%` Ens. ($\alpha=0.10$) | `15%` Legacy `v0.4.0` | `15%` Hardened IF `v0.5.0` | `15%` Ens. ($\alpha=0.05$) | `15%` Ens. ($\alpha=0.10$) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| `Generic` (`40,000`) | `0.9768 ± 0.0012` | `0.9852 ± 0.0002` | `0.0008 ± 0.0000` | `0.9264 ± 0.0578` | **`0.9449 ± 0.0257`** | `0.9780 ± 0.0060` |
| `Backdoor` (`1,746`) | `0.3784 ± 0.0049` | `0.6746 ± 0.0200` | `0.0530 ± 0.0032` | `0.1359 ± 0.0875` | **`0.1559 ± 0.0583`** | `0.5283 ± 0.1437` |
| `DoS` (`12,264`) | `0.3474 ± 0.0056` | `0.6420 ± 0.0241` | `0.0450 ± 0.0021` | `0.1259 ± 0.0803` | **`0.1415 ± 0.0542`** | `0.4982 ± 0.1328` |
| `Analysis` (`2,000`) | `0.3075 ± 0.0034` | `0.5765 ± 0.0218` | `0.0302 ± 0.0009` | `0.0997 ± 0.0780` | **`0.1028 ± 0.0505`** | `0.4341 ± 0.1331` |
| `Exploits` (`33,393`) | `0.1723 ± 0.0047` | `0.3292 ± 0.0129` | `0.0287 ± 0.0015` | `0.0668 ± 0.0335` | **`0.0792 ± 0.0213`** | `0.2530 ± 0.0621` |
| `Fuzzers` (`18,184`) | `0.1429 ± 0.0118` | `0.2703 ± 0.0086` | `0.0313 ± 0.0015` | `0.0889 ± 0.0191` | **`0.1285 ± 0.0178`** | `0.2259 ± 0.0169` |
| `Reconnaissance` (`10,491`) | `0.0806 ± 0.0013` | `0.1807 ± 0.0305` | `0.0123 ± 0.0007` | `0.0314 ± 0.0196` | **`0.0356 ± 0.0140`** | `0.1366 ± 0.0337` |
| `Shellcode` (`1,133`) | `0.0122 ± 0.0040` | `0.2800 ± 0.0409` | `0.0000 ± 0.0000` | `0.0094 ± 0.0088` | **`0.0210 ± 0.0159`** | `0.2440 ± 0.0580` |
| `Worms` (`130`) | `0.0385 ± 0.0000` | `0.0877 ± 0.0042` | `0.0000 ± 0.0000` | `0.0154 ± 0.0163` | **`0.0446 ± 0.0138`** | `0.0769 ± 0.0000` |

![UNSW-NB15 Per-Category Recall at 15% Poisoning](figures/unsw_per_category_recall.png)

#### Exp R3 (Real LOCO) & Exp R4 (Natural Cross-Split Benign Drift)
- **Real Leave-One-Category-Out (Exp R3, $\alpha = 0.05$):** Validation-selected $w^* \approx 0.72 \pm 0.13$ yields `0.2839 ± 0.2879` macro unseen recall (`FPR = 0.0357 ± 0.0023`) vs. unsupervised $w = 0.5$ (`0.2730 ± 0.2821` recall, `FPR = 0.0350 ± 0.0019`) and uncalibrated Hardened IF (`0.3640 ± 0.2929` recall at noisy, budget-violating `FPR = 0.1008 ± 0.0485`).
- **Natural Train $\to$ Test Benign Drift (Exp R4):** Comparing official training vs. testing benign flows yields `Max PSI = 0.2047 ± 0.0284`, `Max KS = 0.2318 ± 0.0113`, and `20.0%` severe trigger rate (`top shifted features: pkt_asym_ratio, dload, dinpkt, dpkts`). Because training benign flows exhibit slightly broader tails than test benign flows, pre-recalibration benign FPR sits at `0.0332 ± 0.0020`; recalibrating on a disjoint 50% subset of test-regime benign flows re-centers held-out benign FPR precisely onto the nominal budget (`0.0515 ± 0.0021`, recall `0.4463 -> 0.4006`).

---

## 5. Limitations & Future Research Directions

1. **High-Ratio Poisoning Breakdown ($\epsilon \ge 35\%$):** When unsupervised poisoning exceeds the $25\%$ MAD rejection cap and enters the $35\%$–$40\%$ range, unrejected poison corrupts both the internal holdout threshold and MAD scale estimates themselves. Future work should explore multivariate robust estimators (e.g., Minimum Covariance Determinant / Stahel-Donoho outlyingness) to mitigate univariate **MAD inlier implosion** on multi-modal benign traffic.
2. **Adaptive Mimicry Ceiling ($\rho \ge 75\%$–$90\%$):** Blending attack bursts with benign-sized packets pushes malicious host profiles inside the convex hull of normal traffic. Overcoming high-ratio mimicry requires sequential/graph-level host context and payload-adjacent telemetry (e.g., TLS JA4/SNI, Suricata `eve.json` signatures, multi-stage kill-chain correlation) rather than $10\text{s}$ aggregate histograms alone.
3. **Non-Convex Empirical FNR Surface & Attack Shift:** Grid optimization of $(w^*, \tau^*)$ over finite validation sets optimizes an empirical step-function surface that can slightly specialize toward validation attack geometries (as seen on LOAO `exfil_asymmetry`). Conformal risk control or regularized weight priors anchored at $w = 0.5$ are promising stabilization directions.
4. **Synthetic-to-Real Gap & High-Dimensional MAD Union Effect:** Experiments 1–5 evaluate parameterized synthetic 5D workloads to control $\epsilon$, $\rho$, and regime shifts cleanly, while Section 4.6 validates directly on the official 257,673-flow UNSW-NB15 benchmark. On 20D heterogeneous real flows, the univariate union $\max_{j \le 20}|z_{ij}| > 4.0$ saturates the $25\%$ MAD cap even at $\epsilon = 0\%$, and payload-driven classes (`Worms`, `Shellcode`, `Exploits`) remain weakly separable from single-flow L3/L4 features alone—confirming why NetSentinel combines ML with Suricata signatures, IOC intelligence, stateful trackers, and TLS JA3/JA4 inspection.
5. **Encrypted Payload Visibility:** NetSentinel `v1.1.0` adds payload-free RFC 5246/8446 TLS `ClientHello` (JA3/JA4) fingerprinting (`netsentinel/tls_inspector.py`) to catch known implant fingerprints, deprecated TLS 1.0/1.1, and missing/IP-literal SNI without MITM decryption; compliant TLS 1.3 clients using standard browser stacks to fresh domains remain outside network-layer visibility.

---

## 6. Reproducibility

Every metric, JSON record, and plot in this note can be regenerated from scratch without root privileges:

```bash
# Regenerate all 5 controlled 5D experiments across 10 seeds (writes JSON + 3 PNG figures)
./venv/bin/python benchmarks/research_eval.py --seeds 10 --alpha 0.05

# Regenerate real-world UNSW-NB15 experiments across 5 seeds (requires CSVs in data/real/)
./venv/bin/python benchmarks/real_dataset_eval.py --seeds 5

# Verify unit, integration, adversarial, drift, TLS, and real-eval tests (88 tests)
./venv/bin/pytest -v

# Verify zero per-packet hot-path throughput/RAM regression
./venv/bin/python benchmarks/stress_test.py
```

Saved raw results: [`benchmarks/results/v080_research_results.json`](../benchmarks/results/v080_research_results.json), [`benchmarks/results/v100_soak_results.json`](../benchmarks/results/v100_soak_results.json), and [`benchmarks/results/v110_unsw_nb15_results.json`](../benchmarks/results/v110_unsw_nb15_results.json). Submission-ready LaTeX paper: [`docs/paper/netsentinel_paper.tex`](paper/netsentinel_paper.tex).
