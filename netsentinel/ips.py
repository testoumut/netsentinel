import logging
import ipaddress
import json
import os
import platform
import socket
import subprocess
import time


logger = logging.getLogger("netsentinel.ips")



def detect_default_gateway() -> str | None:
    """Detect the real OS default gateway via route/ip command (no .1 assumption)."""
    sys_name = platform.system()
    try:
        if sys_name == "Darwin":
            res = subprocess.run(["route", "-n", "get", "default"], capture_output=True, text=True, timeout=2)
            for line in res.stdout.splitlines():
                if "gateway:" in line:
                    return line.split("gateway:")[1].strip()
        elif sys_name == "Linux":
            res = subprocess.run(["ip", "route", "show", "default"], capture_output=True, text=True, timeout=2)
            parts = res.stdout.split()
            if "via" in parts:
                return parts[parts.index("via") + 1]
    except Exception:
        pass
    return None


class ActiveDefenseIPS:
    """OS-level IPS (pfctl/iptables) with TTL auto-unblock, persistent state, and circuit breaker."""

    def __init__(
        self,
        enabled: bool = False,
        block_ttl_sec: int = 900,
        max_blocks_per_hour: int = 10,
        state_path: str = "logs/blocked_ips.json",
        dry_run: bool = False,
    ):
        self.enabled = enabled
        self.block_ttl_sec = block_ttl_sec
        self.max_blocks_per_hour = max_blocks_per_hour
        self.state_path = state_path
        self.dry_run = dry_run
        self.system = platform.system()
        self.whitelist = self._build_whitelist()
        self.blocked_ips: dict[str, float] = {}  # ip -> expires_at_ts
        self.block_history: list[float] = []     # timestamps of recent blocks
        self.circuit_open = False
        self._load_state()
        if self.enabled and not self.dry_run:
            self._init_firewall()

    def _init_firewall(self) -> None:
        try:
            if self.system == "Linux":
                subprocess.run(["iptables", "-N", "NETSENTINEL"], check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                chk = subprocess.run(["iptables", "-C", "INPUT", "-j", "NETSENTINEL"], check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                if chk.returncode != 0:
                    subprocess.run(["iptables", "-I", "INPUT", "1", "-j", "NETSENTINEL"], check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            elif self.system == "Darwin":
                pf_rule = "table <netsentinel_block> persist\nblock drop in quick from <netsentinel_block>\n"
                subprocess.run(["pfctl", "-e"], check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                subprocess.run(["pfctl", "-a", "netsentinel", "-f", "-"], input=pf_rule.encode(), check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        except Exception as exc:
            logger.warning("Firewall initialization failed (%s): %s", self.system, exc)

    def _build_whitelist(self) -> set[str]:
        wl = {"127.0.0.1", "::1", "0.0.0.0"}
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.connect(("8.8.8.8", 80))
            local_ip = s.getsockname()[0]
            s.close()
            wl.add(local_ip)
        except Exception:
            pass
        gw = detect_default_gateway()
        if gw:
            wl.add(gw)
        return wl
    def _load_state(self) -> None:
        if not self.state_path or not os.path.exists(self.state_path):
            return
        try:
            with open(self.state_path, "r", encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, dict) and "blocked_ips" in data:
                self.blocked_ips = {k: float(v) for k, v in data.get("blocked_ips", {}).items()}
                self.block_history = [float(t) for t in data.get("block_timestamps", [])]
            elif isinstance(data, dict):
                self.blocked_ips = {k: float(v) for k, v in data.items()}
        except Exception as exc:
            logger.warning("Failed to load IPS state from %s: %s", self.state_path, exc)

    def _save_state(self) -> None:
        if not self.state_path:
            return
        try:
            os.makedirs(os.path.dirname(self.state_path) or ".", exist_ok=True)
            payload = {
                "blocked_ips": self.blocked_ips,
                "block_timestamps": list(self.block_history),
            }
            tmp_path = f"{self.state_path}.tmp"
            with open(tmp_path, "w", encoding="utf-8") as f:
                json.dump(payload, f, indent=2)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp_path, self.state_path)
        except Exception as exc:
            logger.warning("Failed to save IPS state to %s: %s", self.state_path, exc)

    def _is_valid_ip(self, ip: str) -> bool:
        try:
            ipaddress.ip_address(ip)
            return True
        except ValueError:
            return False

    def _check_circuit_breaker(self, now: float) -> bool:
        cutoff = now - 3600.0
        self.block_history = [t for t in self.block_history if t >= cutoff]
        if len(self.block_history) >= self.max_blocks_per_hour:
            self.circuit_open = True
            return True
        self.circuit_open = False
        return False

    def block_ip(self, ip: str, now: float | None = None) -> tuple[bool, str]:
        now = now if now is not None else time.time()
        if not self.enabled:
            return False, "IPS disabled"
        if not self._is_valid_ip(ip):
            return False, "Invalid IP"
        if ip in self.whitelist:
            return False, "Whitelisted (Protected)"
        if ip in self.blocked_ips and self.blocked_ips[ip] > now:
            return False, "Already Blocked"
        if self._check_circuit_breaker(now):
            return False, "CIRCUIT BREAKER OPEN (Safety Pause)"

        if not self.dry_run:
            ok, err = self._os_block(ip)
            if not ok:
                return False, err

        self.blocked_ips[ip] = now + self.block_ttl_sec
        self.block_history.append(now)
        self._save_state()
        return True, f"BLOCKED (TTL {self.block_ttl_sec // 60}m)"

    def unblock_ip(self, ip: str) -> tuple[bool, str]:
        if ip not in self.blocked_ips:
            return False, "Not in active blocklist"
        if not self.dry_run:
            ok_unblock, err = self._os_unblock(ip)
            if not ok_unblock:
                return False, f"Firewall unblock failed: {err}"
        del self.blocked_ips[ip]
        self._save_state()
        return True, f"Unblocked {ip}"

    def expire_blocks(self, now: float | None = None) -> list[str]:
        now = time.time() if now is None else now
        expired = [ip for ip, exp in list(self.blocked_ips.items()) if now >= exp]
        unblocked: list[str] = []
        for ip in expired:
            if not self.dry_run:
                ok_unblock, _ = self._os_unblock(ip)
                if not ok_unblock:
                    continue
            self.blocked_ips.pop(ip, None)
            unblocked.append(ip)
        if unblocked:
            self._save_state()
        return unblocked
    def _os_block(self, ip: str) -> tuple[bool, str]:
        try:
            if self.system == "Darwin":
                subprocess.run(
                    ["pfctl", "-a", "netsentinel", "-t", "netsentinel_block", "-T", "add", ip],
                    check=True,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
            elif self.system == "Linux":
                subprocess.run(
                    ["iptables", "-I", "NETSENTINEL", "-s", ip, "-j", "DROP"],
                    check=True,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
            else:
                return False, f"Unsupported OS: {self.system}"
            return True, "OK"
        except Exception as e:
            return False, f"Firewall error: {e}"

    def _os_unblock(self, ip: str) -> tuple[bool, str]:
        try:
            if self.system == "Darwin":
                res = subprocess.run(
                    ["pfctl", "-a", "netsentinel", "-t", "netsentinel_block", "-T", "delete", ip],
                    check=False,
                    capture_output=True,
                    text=True,
                )
            elif self.system == "Linux":
                res = subprocess.run(
                    ["iptables", "-D", "NETSENTINEL", "-s", ip, "-j", "DROP"],
                    check=False,
                    capture_output=True,
                    text=True,
                )
            else:
                return False, f"Unsupported OS: {self.system}"
            if res.returncode != 0:
                err = (res.stderr or "").strip() or f"exit code {res.returncode}"
                logger.warning("Firewall unblock failed for %s: %s", ip, err)
                return False, err
            return True, "OK"
        except Exception as exc:
            logger.warning("Firewall unblock exception for %s: %s", ip, exc)
            return False, str(exc)

    @staticmethod
    def flush_all_blocks(state_path: str = "logs/blocked_ips.json") -> str:
        system = platform.system()
        try:
            if system == "Darwin":
                subprocess.run(
                    ["pfctl", "-a", "netsentinel", "-t", "netsentinel_block", "-T", "flush"],
                    check=False,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
            elif system == "Linux":
                subprocess.run(["iptables", "-F", "NETSENTINEL"], check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            if state_path and os.path.exists(state_path):
                os.remove(state_path)
            return "All NetSentinel firewall blocks flushed."
        except Exception as e:
            return f"Flush error: {e}"


def enqueue_ips_command(action: str, ip: str | None = None, cmd_path: str = "logs/ips_commands.jsonl") -> None:
    """Append an IPS command from Web UI for the Daemon (sole IPS authority) to execute."""
    os.makedirs(os.path.dirname(cmd_path) or ".", exist_ok=True)
    with open(cmd_path, "a", encoding="utf-8") as f:
        f.write(json.dumps({"action": action, "ip": ip, "ts": time.time()}) + "\n")


def _execute_command_file(ips: ActiveDefenseIPS, path: str) -> list[tuple[str, str]]:
    results: list[tuple[str, str]] = []
    with open(path, "r", encoding="utf-8") as f:
        lines = f.readlines()
    for line in lines:
        line = line.strip()
        if not line:
            continue
        try:
            cmd = json.loads(line)
        except json.JSONDecodeError:
            continue
        act = cmd.get("action")
        ip = cmd.get("ip")
        if act == "block" and ip:
            _, msg = ips.block_ip(ip)
            results.append((ip, msg))
        elif act == "flush":
            msg = ips.flush_all_blocks(state_path=ips.state_path)
            ips.blocked_ips.clear()
            results.append(("ALL", msg))
    try:
        os.remove(path)
    except OSError:
        pass
    return results


def drain_ips_commands(ips: ActiveDefenseIPS, cmd_path: str = "logs/ips_commands.jsonl") -> list[tuple[str, str]]:
    """Atomically claim and execute queued IPS commands with crash recovery (idempotent ops)."""
    results: list[tuple[str, str]] = []
    proc_path = f"{cmd_path}.processing"
    if os.path.exists(proc_path):
        results.extend(_execute_command_file(ips, proc_path))
    if not os.path.exists(cmd_path):
        return results
    try:
        os.replace(cmd_path, proc_path)
    except FileNotFoundError:
        return results
    results.extend(_execute_command_file(ips, proc_path))
    return results
