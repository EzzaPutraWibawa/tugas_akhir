import os
import platform
import re
import subprocess
import threading
import time


class FirewallDriver:
    """Systematized OS Firewall & Sandbox Self-Healing Driver with automatic TTL expiration."""

    def __init__(self, mode: str = "sandbox", block_ttl_sec: int = 45):
        self.mode = mode
        self.block_ttl_sec = max(10, int(block_ttl_sec))
        self.whitelist: set[str] = {"127.0.0.1", "::1", "0.0.0.0"}
        self.active_bans: dict[str, dict] = {}
        self.lock = threading.Lock()

    def update_policy(self, mode: str = None, block_ttl_sec: int = None, whitelist_ips: list = None):
        with self.lock:
            if mode and mode in ("sandbox", "auto", "iptables", "ufw", "netsh"):
                self.mode = mode
            if block_ttl_sec is not None:
                self.block_ttl_sec = max(10, int(block_ttl_sec))
            if whitelist_ips is not None:
                self.whitelist = {"127.0.0.1", "::1", "0.0.0.0"} | {str(ip).strip() for ip in whitelist_ips if str(ip).strip()}

    def is_whitelisted(self, ip: str) -> bool:
        return ip in self.whitelist

    def _effective_driver(self) -> str:
        if self.mode == "sandbox":
            return "sandbox"
        sys_name = platform.system()
        is_admin = (os.geteuid() == 0) if hasattr(os, "geteuid") else False
        if self.mode == "auto":
            if sys_name == "Linux" and is_admin:
                return "iptables"
            return "sandbox"
        return self.mode if is_admin or sys_name == "Windows" else "sandbox"

    def block_ip(self, ip: str, reason: str = "DDoS Anomaly") -> str:
        if not ip or self.is_whitelisted(ip):
            return "WHITELISTED_SKIP"
        if not re.match(r"^\d{1,3}(\.\d{1,3}){3}$", ip):
            return "INVALID_IP_SKIP"

        driver = self._effective_driver()
        now = time.time()
        with self.lock:
            if ip in self.active_bans:
                self.active_bans[ip]["expires_at"] = now + self.block_ttl_sec
                return self.active_bans[ip]["action"]

            action_label = "BLOCKED_SANDBOX_GUARD"
            try:
                if driver == "iptables":
                    subprocess.run(["iptables", "-I", "INPUT", "-s", ip, "-j", "DROP"], check=False, timeout=3)
                    action_label = "BLOCKED_IPTABLES_DROP"
                elif driver == "ufw":
                    subprocess.run(["ufw", "deny", "from", ip], check=False, timeout=3)
                    action_label = "BLOCKED_UFW_DENY"
                elif driver == "netsh" and platform.system() == "Windows":
                    rule_name = f"ServerPulse_Block_{ip}"
                    subprocess.run(
                        ["netsh", "advfirewall", "firewall", "add", "rule", f"name={rule_name}", "dir=in", "action=block", f"remoteip={ip}"],
                        check=False, timeout=4, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
                    )
                    action_label = "BLOCKED_WINDOWS_NETSH"
            except Exception:
                action_label = "BLOCKED_SANDBOX_FALLBACK"

            self.active_bans[ip] = {
                "driver": driver,
                "action": action_label,
                "reason": reason,
                "blocked_at": now,
                "expires_at": now + self.block_ttl_sec
            }
            return action_label

    def unblock_ip(self, ip: str):
        with self.lock:
            info = self.active_bans.pop(ip, None)
        if not info:
            return
        driver = info.get("driver", "sandbox")
        try:
            if driver == "iptables":
                subprocess.run(["iptables", "-D", "INPUT", "-s", ip, "-j", "DROP"], check=False, timeout=3)
            elif driver == "ufw":
                subprocess.run(["ufw", "delete", "deny", "from", ip], check=False, timeout=3)
            elif driver == "netsh" and platform.system() == "Windows":
                rule_name = f"ServerPulse_Block_{ip}"
                subprocess.run(
                    ["netsh", "advfirewall", "firewall", "delete", "rule", f"name={rule_name}"],
                    check=False, timeout=4, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
                )
        except Exception:
            pass

    def flush_all(self) -> int:
        with self.lock:
            ips = list(self.active_bans.keys())
        for ip in ips:
            self.unblock_ip(ip)
        return len(ips)

    def reconcile_ttl(self) -> list[str]:
        now = time.time()
        with self.lock:
            expired = [ip for ip, meta in self.active_bans.items() if meta["expires_at"] <= now]
        for ip in expired:
            self.unblock_ip(ip)
        return expired
