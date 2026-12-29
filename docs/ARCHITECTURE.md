# NetSentinel `v1.0.0` Systems Architecture

## 1. System Overview & Component Topology

NetSentinel is a locally-hosted, cross-platform (macOS / Linux) Network Detection & Response (NDR) and Active Defense (IPS) engine designed around three systems invariants:
1. **Hot-Path Determinism & Bounded Memory:** Every packet/event detector operates in $O(1)$ or bounded-window amortized time with explicit cap enforcement (`MAX_FLOWS=5000`, `MAX_CORR_KEYS=5000`, `maxlen` ring buffers).
2. **Decoupled Control & Data Planes:** Heavy I/O (PCAP evidence capture, JSONL/CEF log rotation, Syslog UDP export, firewall mutations, DNS reverse lookups, Web SOC HTTP serving, and periodic ML/Drift evaluations) is isolated off the packet-processing hot path.
3. **Dual-Mode Ingestion:** Supports both standalone Scapy/PCAP capture (`NetSentinelDaemon` + `netsentinel.replay`) and 10 Gbps+ hybrid sensor operation via Suricata `eve.json` NDJSON streaming (`SuricataEveIngestor`) with zero `NET_RAW` privileges required in sidecar mode.

```text
                       +----------------------------------------------------------+
                       |                    INGESTION LAYER                       |
                       |  [Live Scapy Sniff] | [Rootless PCAP] | [Suricata EVE]   |
                       +--------------------------+-------------------------------+
                                                  |
                                                  v
                    +------------------------------------------------------------+
                    |       BOUNDED INGRESS & PREPROCESSING (PolicyConfig)       |
                    |  BoundedPacketQueue (cap=10,000) | FlightRecorder RingBuf  |
                    +-----------------------------+------------------------------+
                                                  |
         +----------------------------------------+----------------------------------------+
         |                                        |                                        |
         v                                        v                                        v
+------------------+                  +------------------------+               +-----------------------+
|  STATELESS / L2  |                  |  STATEFUL / FLOW CORE  |               | INTEL & CUSTOM RULES  |
| - ARP Spoof      |                  | - FlowTable (5k LRU)   |               | - IOCMatcher (O(1)IP, |
| - Rogue DHCP     |                  | - FloodTracker         |               |   CIDR, suffix domain,|
| - DNS/ICMP Entr. |                  | - BruteForce / Lateral |               |   TLS SNI & JA3)      |
| - TLS SNI / JA4  |                  | - C2Beacon (CV jitter) |               | - CustomRuleEngine    |
|                  |                  | - Dist. Slow-Scan/DoS  |               |   (14 ops, zero eval) |
+--------+---------+                  +-----------+------------+               +-----------+-----------+
         |                                        |                                        |
         +--------------------+-------------------+--------------------+-------------------+
                              |                                        |
                              v                                        v
              +-------------------------------+        +-------------------------------+
              |  CORRELATION & PERIODIC TICK  |        |     LIVE ML & DRIFT ENGINE    |
              | - AgentKillChainTracker       |        | (run_tick() ONLY — 10s slice) |
              |   (3+ MITRE stages / 120s)    |        | - RobustScaler + MAD Trim     |
              | - SQLite StateStore (15m slow)|        | - IsolationForest + s_stat    |
              | - Cooldown & Dedup Cache      |        | - Neyman-Pearson tau(alpha)   |
              +---------------+---------------+        | - PSI + Bonferroni KS Drift   |
                              |                        +---------------+---------------+
                              +-------------------+--------------------+
                                                  |
                           +----------------------+----------------------+
                           |                                             |
                           v                                             v
              +--------------------------+                  +--------------------------+
              |   ASYNC ALERT PIPELINE   |                  |   SINGLE-AUTHORITY IPS   |
              |  alert_queue (cap=500)   |                  |   ips_queue (cap=200)    |
              |  -> ns-alert-worker      |                  |   + Disk Spillover Lock  |
              |     * Forensic PCAP dump |                  |  -> ns-ips-worker        |
              |     * Rotating JSONL/CEF |                  |     * Whitelist & Guard  |
              |     * Syslog UDP Export  |                  |     * Circuit Breaker    |
              |     * Bounded deque(5k)  |                  |     * pfctl / iptables   |
              +------------+-------------+                  |     * TTL Auto-Unblock   |
                           |                                +--------------------------+
                           v
              +------------------------------------------------------------------------+
              |              STORAGE, REPORTING & OFFLINE WEB SOC (FastAPI)            |
              |  alerts.jsonl (tail_jsonl) | ml_status.json | state.db | crash_state   |
              |  -> Web SOC (/api/alerts, /api/mitre-matrix, /api/timeline,            |
              |              /api/ml-status, /api/report, /api/system-health)          |
              |  -> CLI IncidentReportGenerator (Sanitized Markdown / Structured JSON) |
              +------------------------------------------------------------------------+
```

---

## 2. Packet & Event Data Flow Pipeline

### 2.1 Live Packet / PCAP Path (`NetSentinelDaemon.process_packet`)
Every Ethernet/IP frame traverses an ordered, short-circuiting pipeline:

```text
Packet Arrival (Scapy / PCAP)
  │
  ├─► 1. PacketFlightRecorder.record(pkt)          [O(1) bounded per-IP deque ring buffer]
  ├─► 2. L2 Checks: ARP Cache Poisoning (T1557.002) & DHCP Starvation / Rogue Server (T1557)
  ├─► 3. L3/L4 Payload Entropy: ICMP Tunneling (T1095, size >= 128B & Shannon H >= 3.8)
  ├─► 4. DNS Query Parsing: DNS Tunneling (T1071.004, len/entropy) + IOCMatcher + CustomRuleEngine
  ├─► 5. UDP Flood Check (T1498)
  ├─► 6. TCP Bidirectional Flow & Behavioral Trackers:
  │        ├─► FlowTable.update()                  [Canonical bidirectional key, TLS SNI/JA4, T1567 exfil]
  │        ├─► IOCMatcher + CustomRuleEngine       [IP/CIDR/SNI + 14 declarative operators]
  │        ├─► Window Counters + SQLite db_buffer  [Deferred batch write on run_tick()]
  │        └─► SYN/FIN/Xmas Instant Trackers:
  │              * DistributedAttackTracker (T1498)
  │              * DistributedSlowScanTracker (T1595.001, multi-source port diversity guard)
  │              * FloodTracker (T1498) / BruteForceTracker (T1110) / LateralMovementTracker (T1021)
  │              * C2BeaconTracker (T1071, tight jitter + CV<=0.35 proportional-jitter periodicity)
  │              * Instant Fast / FIN / Xmas Scan (T1046)
  └─► 7. Periodic Window Tick (every window_sec = 10s, NEVER per packet):
           ├─► Flush SQLite port_events batch & prune (>3600s)
           ├─► Drain Web SOC IPS disk queue (`drain_ips_commands` via `.processing` atomic rename)
           ├─► Expire IPS TTL leases (`ips.expire_blocks`)
           ├─► LiveMLEngine.observe_drift() -> ConceptDriftMonitor (PSI + Bonferroni KS)
           ├─► LiveMLEngine.score_host()    -> Dual-Signal Ensemble + Modified Z-score XAI
           ├─► StateStore.get_slow_scanners() (15-min low-and-slow T1595.001)
           └─► Persist atomic `ml_status.json` snapshot on drift updates / shutdown
```

### 2.2 Suricata `eve.json` Hybrid Path (`SuricataEveIngestor`)
For 10 Gbps+ links where Python packet capture is inappropriate, Suricata handles wire-rate packet capture in C/Rust and writes NDJSON records (`alert`, `dns`, `flow`, `tls`, `http`) to `eve.json`. `SuricataEveIngestor` parses lines at **`~80,947 events/sec`** (measured on 10k mixed events with IOC + Custom Rules active), preserves original Suricata ISO-8601 timestamps for deterministic kill-chain & C2 interval correlation, and handles live `--follow` log rotation (both inode swap and copytruncate shrink) without root privileges.

---

## 3. Threading, Concurrency & IPC Architecture

| Process / Thread | Role | Shared State & Synchronization | Backpressure / Failure Isolation |
| :--- | :--- | :--- | :--- |
| **Main Thread (`ns-daemon`)** | Packet sniffing / PCAP replay / `run_tick()` | Owns hot-path detector dicts (`win_*`, `flow_table`, trackers) — single-writer lock-free hot path | `BoundedPacketQueue(maxsize=10,000)` sheds catastrophic bursts with drop counters |
| **`ns-alert-worker` (Thread)** | Consumes `alert_queue`, dumps forensic PCAP, writes rotating JSONL/CEF, exports Syslog | `alert_queue (maxsize=500)`, per-path `RLock` in `log_utils.py`, `_emitted_lock` around `deque(maxlen=5000)` | Exceptions isolated per alert; full queue increments `dropped_alerts` without stalling packet loop |
| **`ns-ips-worker` (Thread)** | Consumes `ips_queue`, executes `pfctl`/`iptables` mutations | `ips_queue (maxsize=200)`, `ips_pending_lock`, `ActiveDefenseIPS._lock` | Full `ips_queue` spills cleanly to disk via `enqueue_ips_command` (zero lost block actions) |
| **Web SOC (`uvicorn` Process)** | Serves FastAPI REST API + offline HTML/SVG dashboard | Reads `alerts.jsonl` via bounded `tail_jsonl` (4 MiB cap) and `ml_status.json`; NEVER touches firewall directly | Enqueues manual block/flush commands into locked `ips_commands.jsonl` for daemon single-authority drain |

### 3.1 Single-Authority Crash-Safe IPC (`ips_commands.jsonl`)
The Web SOC process never invokes `pfctl` or `iptables`. Instead, `enqueue_ips_command()` acquires an exclusive `fcntl.flock` lock on `ips_commands.jsonl.lock` and appends an NDJSON command. During `run_tick()`, the daemon acquires the same lock, atomically renames `ips_commands.jsonl` $\to$ `ips_commands.jsonl.processing`, releases the lock, executes commands via `ActiveDefenseIPS`, and unlinks `.processing` ONLY after full completion. If the daemon crashes mid-drain, startup recovery replays the residual `.processing` file automatically.

### 3.2 Signal Handling & Panic State Dumping (`netsentinel/telemetry.py`)
`GracefulShutdownManager` installs idempotent handlers for `SIGINT`, `SIGTERM`, and `SIGHUP` on the main thread across both `netsentinel.daemon` and `netsentinel.run`. Shutdown executes in strict order:
1. Flush remaining `db_buffer` into SQLite `StateStore`.
2. Signal `stop_event` and join `ns-ips-worker` and `ns-alert-worker` (bounded timeout) so in-flight alerts/blocks drain cleanly.
3. Close `SIEMExporter` UDP sockets and SQLite connections (`StateStore.close()`).
4. Persist atomic `ml_status.json` snapshot.
5. On `SIGTERM` or unhandled exceptions, invoke `dump_emergency_state()` to atomically write `netsentinel_crash_state.json` (resource snapshot, active IPS blocks, exception traceback, last 100 alert signatures).

---

## 4. Machine Learning & Statistical Drift Engine

Detailed mathematical formulations and 10-seed empirical validations are published in [`docs/RESEARCH_NOTE.md`](RESEARCH_NOTE.md). Summary of production components:

- **Feature Vector ($10\text{s}$ per-host TCP slice):** `[pkt_count, unique_ports, syn_ratio, stealth_ratio, avg_pkt_size]`.
- **Calibration Hygiene:** Anscombe square-root stabilization ($\sqrt{\max(x, 0)}$) on count/size columns `(0, 1, 4)` + Median/MAD Modified Z-score pre-filtering ($\theta_{\text{MAD}} = 4.0$, rejection cap $25\%$ aligned to IQR breakdown point, `min_retained_samples = 20`) + `RobustScaler`.
- **Dual-Signal Ensemble (`mode="robust_ensemble"`):** Combines oriented Isolation Forest anomaly score ($s_{\text{IF}} = -f_{\text{IF}}$) and Anscombe-stabilized RMS Modified Z-score ($s_{\text{stat}}$), robustly normalized on retained training windows into $S_w(\mathbf{x}) = w\,\tilde{s}_{\text{IF}}(\mathbf{x}) + (1 - w)\,\tilde{s}_{\text{stat}}(\mathbf{x})$.
- **Neyman-Pearson Operating Point:** Pins threshold $\tau(w)$ strictly from disjoint benign validation data using the finite-sample conformal order statistic $\lceil (m+1)(1-\alpha) \rceil / m$ (`alpha = 0.05` balanced/lab, `0.02` strict).
- **Explainable AI (XAI):** Per-feature Modified Z-score attribution formatted consistently as `Baseline deviation: syn_ratio (+12.1σ), unique_ports (+7.4σ)`.
- **Window-Level Concept Drift (`ConceptDriftMonitor`):** Pure-NumPy quintile-anchored PSI ($B = 5$, $\varepsilon = 0.005$ symmetric smoothing) + exact two-sample KS statistic with Bonferroni-corrected significance gating ($\alpha_{\text{Bonf}} = 0.05 / d$) over a bounded `deque(maxlen=150)` against a bounded reference reservoir ($\le 500$ windows). Emits rate-limited `MEDIUM | DRIFT` advisories (never auto-blocked).

---

## 5. Performance & Memory Invariants

| Invariant | Enforcement Mechanism | Verified Measurement (`v1.0.0`) |
| :--- | :--- | :--- |
| **Core Multi-Detector Throughput** | Single-writer hot path, $O(1)$ dict/deque trackers, off-path I/O | `>= 47,000 events/sec` (`benchmarks/stress_test.py`) |
| **Suricata `eve.json` Hybrid Throughput** | Streaming NDJSON parser + O(1) IOC hash sets + compiled regex rules | `~80,947 events/sec` (`10k` mixed EVE + IOC + rules) |
| **Bounded State Memory** | `FlowTable(max_flows=5000)`, `_cap_map(5000)`, `deque(maxlen=...)`, rotating logs (`10 MiB x 5`), `tail_jsonl` (4 MiB read cap) | `11.10 MB` peak traced RAM (stress test); post-GC soak delta `<= 1.5 MB` over `250k+` events |
| **Ingress Backpressure** | `BoundedPacketQueue(maxsize=10,000)`, `alert_queue(500)`, `ips_queue(200)` + disk spillover | Deterministic load shedding with drop counters under flood bursts |
| **Offline Web SOC Latency** | Zero external CDNs, bounded tail reads, pre-aggregated `ml_status.json` | Report generation `~28 ms` (Markdown & JSON) |
