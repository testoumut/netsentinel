# Live Red-Team Validation (Kali Linux -> macOS Target)

NetSentinel was validated on a live local network with a dedicated Kali Linux attacker host (`192.168.1.188`) targeting a macOS host (`192.168.1.216`) running `netsentinel.run -i en0`.

## Verified Attack Scenarios

| Scenario | MITRE ATT&CK | Attacker Command (Kali) | Detection Result | Forensic Evidence |
| :--- | :---: | :--- | :--- | :--- |
| **ICMP Tunneling** | `T1095` | `ping -c 3 -s 300 <target>` | `CRITICAL` — Payload 300B > 128B threshold | `.pcap` dumped + CEF logged |
| **SSH Brute-Force** | `T1110` | `for i in $(seq 1 15); do nc -zv -w 1 <target> 22; done` | `HIGH` — 12+ SYN attempts on port 22 in 30s | `.pcap` dumped + CEF logged |
| **DoS SYN Flood** | `T1498` | `sudo hping3 -S -p 80 -c 100 -i u10000 <target>` | `CRITICAL` — 80+ SYN pkts on port 80 in 5s | `.pcap` dumped + CEF logged |
| **Port / Stealth Scan** | `T1046` | `nmap -sS / -sF / -sX <target>` | `HIGH` — Instant SYN/FIN/Xmas detection | `.pcap` dumped + CEF logged |
| **ARP Spoofing / MITM** | `T1557.002` | `arpspoof` / Gratuitous ARP | `CRITICAL` — MAC table mutation detected | `.pcap` dumped + CEF logged |

## Sample SIEM CEF Output (Anonymized)

    CEF:0|NetSentinel|NDR-IPS|14.0|T1498|DoS SYN Flood detected on port 80 (80 pkts in 5s)|10|src=192.168.1.188 smac=XX:XX:XX:91:77:27 shost=kali.lan act=ALERT ONLY cs1Label=MITRE cs1=T1498 msg=DoS SYN Flood detected on port 80 (80 pkts in 5s) filePath=logs/evidence/20261227_174113_192_168_1_188_T1498.pcap

## Engineering Notes from Live Testing
- **Self-Alert Suppression (v14.2):** Initial live runs flagged outbound `ICMP Echo Reply` and `RST/ACK` (`SYN=0`) packets from the defender host as alerts. Filtering ICMP inspection strictly to `type == 8` (Echo Request) and requiring `SYN >= 5` for instant port-scan alerts resolved these false positives.
- **Automated Regression Suite:** All 12 unit tests (`pytest -v`) cover DNS/ICMP tunneling, C2 beaconing, SYN/UDP flood, brute-force, lateral movement, DHCP monitoring, SQLite slow-scan memory, and ML+XAI scoring.
