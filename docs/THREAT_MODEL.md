# NetSentinel `v1.0.0` Security Architecture & Threat Model

## 1. Scope & Trust Boundaries

NetSentinel is deployed as a locally-hosted NDR/IPS sensor monitoring untrusted L2–L4 network frames, upstream Suricata `eve.json` logs, local IOC/rule files, and a localhost-bound FastAPI Web SOC console.

### Trust Boundaries
1. **TB-1 — Untrusted Network Wire $\leftrightarrow$ Packet/EVE Parser:** Every Ethernet frame, IP header, DNS label, ICMP payload, TLS ClientHello SNI, and Suricata JSON field originates from untrusted external or compromised LAN peers.
2. **TB-2 — Local Operator Filesystem $\leftrightarrow$ Configuration / Intel Loaders:** Policy JSON/YAML files, local IOC feeds, declarative custom rules, and persisted `.joblib` ML artifacts are trusted operator inputs (though malformed lines must fail safely without code execution).
3. **TB-3 — Web SOC Process $\leftrightarrow$ Privileged IPS Authority:** The FastAPI Web SOC process runs at an untrusted UI boundary relative to host firewall rules (`pfctl` / `iptables`); all mutations cross the locked IPC boundary (`ips_commands.jsonl`) into the daemon's single-authority IPS controller.
4. **TB-4 — Browser Client $\leftrightarrow$ Web SOC REST API:** All `/api/*` endpoints require a cryptographically generated `X-API-Key` verified via constant-time comparison (`secrets.compare_digest`), protected by `TrustedHostMiddleware` (defaulting to loopback `127.0.0.1` / `localhost`).

---

## 2. STRIDE Threat Modeling Matrix

| STRIDE Category | Target Component | Concrete Threat Scenario | Existing Safeguards in NetSentinel `v1.0.0` | Residual Risk / Operational Action |
| :--- | :--- | :--- | :--- | :--- |
| **Spoofing** | Active Defense IPS (`ips.py`, `daemon.py`) | Attacker forges source IP of gateway, DNS server, or critical peer in SYN flood / ARP / scan packets to trigger self-DoS auto-block | `SPOOFABLE_MITRE` guard bars auto-blocking on `T1046`, `T1110`, `T1498`, `T1557`, `T1557.002`; dynamic whitelist auto-protects local NICs, loopback, and default gateway; IPS circuit breaker caps blocks/hour (`10/hr`) | Spoofed high-entropy UDP/DNS packets (`T1071.004`) from non-whitelisted IPs could trigger auto-block if `--auto-block` is enabled on untrusted segments; keep critical servers in whitelist or run IDS mode |
| **Tampering** | Custom Rules (`rules.py`), IOC Feeds (`ioc.py`), ML `.joblib` Artifacts | Malicious rule expressions attempting arbitrary Python code execution, or tampered `.joblib` pickle files on disk | `CustomRuleEngine` is strictly declarative (14 operators, zero `eval`/`exec`, load-time regex/CIDR/schema validation); IOC loader tolerates malformed records safely | `joblib.load()` uses Python pickle underneath — treat `models/*.joblib` as trusted local artifacts with strict filesystem permissions (`0600`/`0640`); never load untrusted `.joblib` files from third parties |
| **Tampering** | Web SOC & Markdown Reports (`web.py`, `reporting.py`) | Stored XSS via attacker-controlled DNS queries / HTTP User-Agents / TLS SNI, or Markdown link/HTML injection in exported SOC reports | Web SOC JS uses pure DOM APIs (`createElement`, `textContent`) with **zero `innerHTML`** and zero external CDNs; `sanitize_markdown()` / `sanitize_code_span()` escape `[ ] ( ) < > | # * \` \\` and flatten newlines | Analysts opening raw `alerts.jsonl` in third-party log viewers should rely on those viewers' escaping |
| **Repudiation** | Alert Logs, Forensic PCAPs, IPS Actions | Attacker or insider disputes when an alert fired or why an IP was blocked | UTC ISO-8601 timestamps across JSONL, rotating SIEM CEF (`10 MiB x 5`), optional remote UDP Syslog forwarding, forensic pre/post-alert PCAP dumps, and crash state dumps (`netsentinel_crash_state.json`) | Local log files lack cryptographic append-only signing; forward CEF via `--syslog-host` to an immutable remote SIEM for tamper-evident audit trails |
| **Information Disclosure** | Web SOC API & Container Healthchecks (`web.py`, `Dockerfile`) | Unauthorized local process scrapes alerts/PCAPs, or API key leaks in browser history / proxy logs via URL query strings | Every `/api/*` endpoint enforces `secrets.compare_digest(x_api_key, API_TOKEN)`; `/healthz` returns only `{"status":"ok","version":...}`; UI downloads reports and PCAPs via authenticated `fetch()` + `Blob` (zero `?token=` URLs); Dockerfile binds loopback via compose and embeds zero static keys | Localhost HTTP is unencrypted on loopback; if exposing Web SOC beyond `127.0.0.1`, terminate TLS behind a reverse proxy (Caddy/nginx) and set `NETSENTINEL_ALLOWED_HOSTS` explicitly |
| **Denial of Service** | Packet/EVE Hot Path, Queues, Disk Logs, SQLite | High-cardinality IP/flow flood exhausts RAM, fills disk with alerts, or blocks the packet capture thread | `BoundedPacketQueue(10,000)`, `alert_queue(500)`, `ips_queue(200)` + disk spillover, `FlowTable(5000)` LRU eviction, `_cap_map(5000)` across trackers, `emitted_alerts` `deque(5000)`, rotating logs (`10 MiB x 5`), bounded `tail_jsonl` (4 MiB), per-key alert cooldowns, verified 250k-event soak test (`<= 1.5 MB` leak delta) | Extreme wire-rate floods (>50k PPS) exceed Python/Scapy live sniff capacity — deploy Suricata `eve.json` hybrid sidecar mode for 10 Gbps+ links |
| **Elevation of Privilege** | Live Capture, Firewall Mutations, Docker Container | Exploiting packet parser or Web SOC to execute arbitrary OS commands or escape container as root | Multi-stage `Dockerfile` runs as non-root `USER netsentinel` with `cap_drop: [ALL]` and `no-new-privileges:true`; Suricata sidecar requires zero `NET_RAW`; IPS commands use strict IP validation (`ipaddress.ip_address`) and argv lists (`shell=False`); Web SOC never invokes firewall binaries | Live Scapy capture + live `pfctl`/`iptables` IPS still require `root`/`CAP_NET_RAW`/`CAP_NET_ADMIN` on bare metal; prefer Suricata sidecar separation in high-security production deployments |

---

## 3. Attack Surface Analysis

| Surface | Entry Point | Input Parsing / Validation Controls | Privilege Level |
| :--- | :--- | :--- | :--- |
| **Raw L2–L4 Network Frames** | `scapy.sniff` / `rdpcap` (`daemon.py`, `replay.py`) | Defensive layer checks (`haslayer`), bounded payload slices, strict numeric clamping, exception isolation in parser helpers | `root`/`CAP_NET_RAW` (live) or **unprivileged** (PCAP replay) |
| **Suricata `eve.json` Stream** | `SuricataEveIngestor` (`suricata.py`) | Line-by-line `json.loads` with malformed-line counter, safe timestamp fallback, strict `dict` checks | **Unprivileged** (read-only log volume) |
| **Local Web SOC REST API** | FastAPI `uvicorn` (`web.py`) | `TrustedHostMiddleware`, constant-time `X-API-Key`, Pydantic/FastAPI `Query` bounds, `os.path.commonpath` path-traversal guard on `/api/evidence/{filename}` | **Unprivileged** (`netsentinel` user in Docker) |
| **Operator Policy / Rules / IOCs** | `config.py`, `rules.py`, `ioc.py` | Dataclass numeric range validation, declarative operator whitelist, `ipaddress` / `re.compile` load-time validation, zero `eval`/`exec` | Local operator |
| **Host Firewall Control** | `ActiveDefenseIPS` (`ips.py`) | `ipaddress.ip_address` validation, RFC/gateway whitelist, `SPOOFABLE_MITRE` guard, hourly circuit breaker, `subprocess.run(..., shell=False)` | `root`/`CAP_NET_ADMIN` (live IPS only; `dry_run=True` for replay/demo) |

---

## 4. Adversarial ML & Behavioral Evasion Boundaries

All evasion limits below are empirically measured in [`docs/RESEARCH_NOTE.md`](RESEARCH_NOTE.md) and [`EVALUATION.md`](../EVALUATION.md):

1. **Calibration Data Poisoning ($\epsilon$-contamination):**
   - Anscombe-stabilized Median/MAD pre-filtering with a $25\%$ rejection cap neutralizes $\epsilon \in [5\%, 25\%]$ scan poisoning (`1.0000` held-out recall vs. `0.3800` at $5\%$ for legacy `StandardScaler`).
   - **Documented Breakdown:** Past $\epsilon = 25\%$, unrejected poison enters training; unsupervised internal-holdout recall degrades gracefully at $30\%$ (`0.8627`) and crosses below $0.50$ at **$35\%$** (`0.4800 ± 0.1639`). Additionally, scan clusters near the benign median of `pkt_count` cause univariate **MAD inlier implosion** (trimming $\sim 7\%$ of legitimate streaming windows during heavy multi-modal poisoning).
2. **Adaptive Feature Mimicry ($\rho$-blending):**
   - Blending malicious windows convexly with benign-sized packets reduces recall to `0.62–0.72` at $\rho = 75\%$ and causes universal collapse below **`0.10` recall at $\rho = 90\%$** across all metadata-only window models.
3. **Joint-Interaction Low-Volume Bursts (`dns_beacon_burst`):**
   - Pure marginal statistics (`w = 0`) get `0.0167` recall on high-count + small-packet bursts; even the dual-signal ensemble reaches `0.38–0.54` ML recall, necessitating stateful detectors (`C2BeaconTracker`, `detect_dns_tunneling`).
4. **Behavioral & Protocol Blind Spots (Explicitly Documented):**
   - **Encrypted Payload Blindness:** NetSentinel performs zero TLS MITM inspection; malicious payloads carried over normal-rate HTTPS to benign-reputation domains remain invisible to L3/L4 heuristics.
   - **DNS / ICMP Fragmentation Limits:** Short DNS labels (`< 20` chars) and tiny low-entropy ICMP chunks (`< 48B`) stay below entropy/size thresholds to prevent benign DNS/ping false positives.
   - **Ultra-High-Jitter & Port-Hopping C2:** Beaconing with `CV > 0.55` or rotating destination ports/IPs per callback evades per-`(src, dst, dport)` periodicity tracking.
   - **Chaff-Padded Exfiltration:** Padding inbound traffic to maintain upload/download ratio `< 10x` (or `< 5x` in `lab` profile) evades asymmetric flow ratio alerts.

---

## 5. Risk Mitigation & Hardening Summary

| Risk Vector | Mitigation Status | Verification Evidence |
| :--- | :--- | :--- |
| Stored XSS / Token Leakage in Web SOC | **Mitigated** | Zero `innerHTML`, zero `?token=`, verified in `tests/test_v090_soc_reporting_docker.py` |
| Markdown Injection in SOC Reports | **Mitigated** | Strict `sanitize_markdown` / `sanitize_code_span`, verified in `tests/test_v090_soc_reporting_docker.py` |
| Arbitrary Code Execution via Custom Rules | **Mitigated** | Declarative 14-operator evaluator, zero `eval`/`exec` AST-verified across 48 Python files |
| Self-DoS via Spoofed IPS Triggers | **Mitigated** | `SPOOFABLE_MITRE` guard + gateway whitelist + persistent circuit breaker + TTL auto-unblock |
| Memory Leak / Queue Exhaustion DoS | **Mitigated** | Bounded LRU/deques + `BoundedPacketQueue(10k)` + 250k-event soak test (`benchmarks/soak_test.py`) |
| Container Privilege Escalation | **Mitigated** | Non-root `USER netsentinel`, `cap_drop: ALL`, `no-new-privileges:true`, read-only Suricata mount |
| Calibration Poisoning (`> 35%`) / Mimicry (`>= 90%`) | **Accepted / Monitored** | Explicit `"Rejection cap reached"` calibration warnings + Concept Drift PSI/KS advisories + layered Suricata/IOC/Rule defense-in-depth |
| Encrypted Payload Inspection | **Out of Scope** | By design (privacy & zero-MITM architecture); pair with endpoint EDR / TLS-terminating proxy where required |
