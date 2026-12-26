import platform
import socket
import subprocess


class ActiveDefenseIPS:
    """Cross-platform IPS engine (macOS pfctl anchor / Linux iptables) with safety whitelist."""

    ANCHOR_NAME = "com.apple/netsentinel"

    def __init__(self, enabled: bool = False, extra_whitelist: list[str] | None = None):
        self.enabled = enabled
        self.system = platform.system()
        self.blocked_ips: set[str] = set()
        self.whitelist: set[str] = {"127.0.0.1", "0.0.0.0", "255.255.255.255"}

        # Protect local host IP and default gateway automatically
        local_ip = self._get_local_ip()
        if local_ip:
            self.whitelist.add(local_ip)
            parts = local_ip.split(".")
            if len(parts) == 4:
                self.whitelist.add(f"{parts[0]}.{parts[1]}.{parts[2]}.1")

        if extra_whitelist:
            self.whitelist.update(extra_whitelist)

        if self.enabled and self.system == "Darwin":
            # Ensure macOS Packet Filter (pf) is enabled
            subprocess.run(["pfctl", "-e"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)

    def _get_local_ip(self) -> str | None:
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.connect(("8.8.8.8", 80))
            ip = s.getsockname()[0]
            s.close()
            return ip
        except Exception:
            return None

    def block_ip(self, ip: str) -> tuple[bool, str]:
        """Block an attacker IP at the OS firewall level."""
        if not self.enabled:
            return False, "IPS disabled"
        if ip in self.whitelist:
            return False, f"Skipped (whitelisted: {ip})"
        if ip in self.blocked_ips:
            return False, f"Already blocked: {ip}"

        self.blocked_ips.add(ip)

        if self.system == "Darwin":
            rules = "\n".join(
                f"block drop quick from {b_ip} to any\nblock drop quick from any to {b_ip}"
                for b_ip in sorted(self.blocked_ips)
            ) + "\n"
            res = subprocess.run(
                ["pfctl", "-a", self.ANCHOR_NAME, "-f", "-"],
                input=rules.encode("utf-8"),
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
                check=False,
            )
            if res.returncode == 0:
                return True, f"BLOCKED via macOS pfctl ({ip})"
            return False, f"pfctl error: {res.stderr.decode().strip()}"

        if self.system == "Linux":
            res = subprocess.run(
                ["iptables", "-I", "INPUT", "-s", ip, "-j", "DROP"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
                check=False,
            )
            if res.returncode == 0:
                return True, f"BLOCKED via Linux iptables ({ip})"
            return False, f"iptables error: {res.stderr.decode().strip()}"

        return False, f"Unsupported OS: {self.system}"

    @classmethod
    def flush_all_blocks(cls) -> str:
        """Remove all firewall rules added by NetSentinel."""
        system = platform.system()
        if system == "Darwin":
            subprocess.run(["pfctl", "-a", cls.ANCHOR_NAME, "-F", "all"], check=False)
            return f"Flushed all macOS pfctl rules in anchor '{cls.ANCHOR_NAME}'."
        if system == "Linux":
            subprocess.run(["iptables", "-F", "INPUT"], check=False)
            return "Flushed Linux iptables INPUT chain."
        return "Unsupported OS."
