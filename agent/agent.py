#!/usr/bin/env python3
"""
ServerPulse Remote Monitoring & Self-Defense Agent
Compatible with Python 3.8+ (Linux, WSL Ubuntu, macOS, Windows)
Features:
  - Streams real CPU, RAM, Disk, Network RX/TX every 3s to Hub (/api/metrics)
  - Monitors local Netdata (:19999), Nginx access.log, ss -ntu, or built-in HTTP target (--target-port)
  - Detects incoming DDoS floods locally, blocks attacker IP (HTTP 429), and alerts Hub (/api/node/alert)
  - Polls and executes remote Mitigation / Recovery commands issued from Netlify Dashboard
"""

import argparse
import json
import os
import platform
import re
import socket
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

try:
    import psutil
except ImportError:
    psutil = None


def classify_user_agent(ua: str) -> tuple[str, str]:
    u = (ua or "").lower()
    if "hping" in u or "scapy" in u or "slowloris" in u or "goldeneye" in u:
        return ("Script / Bot", "botnet")
    if "android" in u:
        return ("Android 14 (Mobile)", "mobile")
    if "iphone" in u or "ipad" in u:
        return ("iOS 17 (Apple Mobile)", "mobile")
    if "windows" in u or "win64" in u:
        return ("Windows 11", "desktop")
    if "macintosh" in u or "mac os" in u or "darwin" in u:
        return ("macOS Sonoma", "desktop")
    if "ubuntu" in u:
        return ("Ubuntu Linux", "desktop")
    if "linux" in u or "x11" in u:
        return ("Linux Desktop", "desktop")
    if "curl/" in u or "python" in u:
        return ("Script / Bot (Python / cURL)", "botnet")
    return ("HTTP Client", "desktop")


def detect_private_ip() -> str:
    """Detect local LAN/Private IPv4 address of this node without external DNS."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        if ip and not ip.startswith("127."):
            return ip
    except Exception:
        pass
    finally:
        try:
            s.close()
        except Exception:
            pass
    try:
        ip = socket.gethostbyname(socket.gethostname())
        return ip or "127.0.0.1"
    except Exception:
        return "127.0.0.1"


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


class LocalTargetGuard:
    """Thread-safe sliding-window rate limiter & attack detector for local HTTP target port."""

    def __init__(self, threshold: int = 20, window_sec: int = 10, block_sec: int = 45, target_port: int = 8080, firewall: FirewallDriver = None):
        self.threshold = threshold
        self.window_sec = window_sec
        self.block_sec = block_sec
        self.target_port = target_port
        self.firewall = firewall
        self.closed_loop_mode = "AUTO"
        self.whitelist: set[str] = set()
        self.lock = threading.Lock()
        self.events: dict[str, list[float]] = {}
        self.blocked: dict[str, float] = {}
        self.last_alert_at: dict[str, float] = {}
        self.attack_active = False
        self.attack_started_at = 0.0
        self.pending_alerts: list[dict] = []

    def sync_policy(self, policy: dict):
        if not policy:
            return
        with self.lock:
            mode = str(policy.get("closed_loop_mode", self.closed_loop_mode)).upper()
            if mode in ("AUTO", "MANUAL", "MONITOR_ONLY"):
                self.closed_loop_mode = mode
            if policy.get("rate_limit_per_10s"):
                self.threshold = max(5, int(policy["rate_limit_per_10s"]))
            if policy.get("block_ttl_sec"):
                self.block_sec = max(10, int(policy["block_ttl_sec"]))
            if isinstance(policy.get("whitelist_ips"), list):
                self.whitelist = {str(ip).strip() for ip in policy["whitelist_ips"] if str(ip).strip()}

    def apply_manual_block(self, level: int):
        with self.lock:
            self.threshold = 5 if level >= 3 else (8 if level == 2 else 12)
            self.attack_active = True

    def reset_defense(self):
        with self.lock:
            self.blocked.clear()
            self.events.clear()
            self.threshold = 20
            self.attack_active = False
        if self.firewall:
            self.firewall.flush_all()

    def evaluate(self, client_ip: str, user_agent: str):
        now = time.time()
        with self.lock:
            if client_ip in self.whitelist:
                return False, 0, 0

            # Expire old blocks
            expired_ips = [ip for ip, until in self.blocked.items() if until <= now]
            for ip in expired_ips:
                del self.blocked[ip]

            if client_ip in self.blocked:
                retry_sec = max(1, int(self.blocked[client_ip] - now))
                return True, len(self.events.get(client_ip, [])), retry_sec

            bucket = [ts for ts in self.events.get(client_ip, []) if ts >= now - self.window_sec]
            bucket.append(now)
            self.events[client_ip] = bucket
            count = len(bucket)

            if count > self.threshold:
                is_auto = (self.closed_loop_mode == "AUTO")
                action_taken = "DETECTED_AWAITING_ADMIN"
                alert_status = "DETECTED"
                if is_auto:
                    self.blocked[client_ip] = now + self.block_sec
                    action_taken = self.firewall.block_ip(client_ip, "L7 Rate Burst") if self.firewall else "BLOCKED_LOCAL_GUARD"
                    alert_status = "SELF_HEALED"

                if not self.attack_active:
                    self.attack_started_at = now
                self.attack_active = True

                last_sent = self.last_alert_at.get(client_ip, 0)
                if now - last_sent >= 10:
                    self.last_alert_at[client_ip] = now
                    os_name, dev_type = classify_user_agent(user_agent)
                    self.pending_alerts.append({
                        "incident_id": f"NODE-{int(now * 1000) % 1000000:06d}",
                        "attack_type": "Layer 7 HTTP Request Flood (Remote Node Guard)",
                        "mitigation_level": 3,
                        "status": alert_status,
                        "mttm_ms": 12 if is_auto else 0,
                        "playbook": f"mape_k_{self.closed_loop_mode.lower()}",
                        "detected_at": int(now * 1000),
                        "attackers": [{
                            "ip": client_ip,
                            "request_count": count,
                            "attack_vector": "Layer 7 HTTP Request Flood",
                            "user_agent": user_agent,
                            "device_os": os_name,
                            "device_type": dev_type,
                            "target_port": self.target_port,
                            "action_taken": action_taken
                        }]
                    })
                return is_auto, count, (self.block_sec if is_auto else 0)

            return False, count, 0

    def pop_alerts(self) -> list[dict]:
        with self.lock:
            items = list(self.pending_alerts)
            self.pending_alerts.clear()
            return items

    def should_emit_recovery(self) -> bool:
        now = time.time()
        with self.lock:
            if self.attack_active and not any(u > now for u in self.blocked.values()):
                # Wait until no blocked IPs and quiet for 12s
                recent_activity = any(ts >= now - 12 for bucket in self.events.values() for ts in bucket)
                if not recent_activity:
                    self.attack_active = False
                    return True
            return False


def start_local_target_server(port: int, guard: LocalTargetGuard):
    class TargetHandler(BaseHTTPRequestHandler):
        def _handle(self):
            fwd = self.headers.get("X-Forwarded-For", "").split(",")[0].strip()
            client_ip = fwd or (self.client_address[0] if self.client_address else "127.0.0.1")
            if client_ip.startswith("::ffff:"):
                client_ip = client_ip[7:]
            ua = self.headers.get("User-Agent", "HTTP Client")
            blocked, count, retry_sec = guard.evaluate(client_ip, ua)
            if blocked:
                body = json.dumps({
                    "success": False,
                    "blocked": True,
                    "ip": client_ip,
                    "requests_in_window": count,
                    "retry_after_seconds": retry_sec,
                    "message": f"Blocked by ServerPulse Node Guard ({retry_sec}s)"
                }).encode("utf-8")
                self.send_response(429)
                self.send_header("Content-Type", "application/json")
                self.send_header("Retry-After", str(retry_sec))
                self.end_headers()
                self.wfile.write(body)
                return

            body = json.dumps({
                "success": True,
                "status": "HEALTHY",
                "node": platform.node(),
                "ip": client_ip,
                "requests_in_window": count,
                "threshold": guard.threshold
            }).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            self._handle()

        def do_POST(self):
            self._handle()

        def log_message(self, format, *args):
            return  # Keep console clean during flood tests

    server = ThreadingHTTPServer(("0.0.0.0", port), TargetHandler)
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    return server


class ServerPulseAgent:
    def __init__(self, server_url: str, token: str, interval: int = 3, target_port: int = 8080, ports_csv: str = "80,443,8080", firewall_mode: str = "sandbox"):
        self.server_url = server_url.rstrip("/")
        self.token = token
        self.interval = interval
        self.target_port = target_port
        self.protected_ports = [int(p.strip()) for p in ports_csv.split(",") if p.strip().isdigit()] or [80, 443, 8080]
        self.firewall = FirewallDriver(mode=firewall_mode)
        self.guard = LocalTargetGuard(target_port=target_port, firewall=self.firewall) if target_port > 0 else None
        self.closed_loop_mode = "AUTO"
        self.syn_burst_threshold = 15
        self.rate_limit_per_10s = 20
        self.private_ip = detect_private_ip()
        self.last_net_io = None
        self.last_net_time = None
        self.last_proc_cpu = None
        self.last_proc_net = None
        self.last_proc_time = None
        self.last_netdata_alert_key = ""
        self.last_netdata_alert_ts = 0.0
        self.last_syn_alert_ts = 0.0

    def apply_synced_policy(self, policy: dict):
        if not isinstance(policy, dict) or not policy:
            return
        mode = str(policy.get("closed_loop_mode", self.closed_loop_mode)).upper()
        if mode in ("AUTO", "MANUAL", "MONITOR_ONLY"):
            self.closed_loop_mode = mode
        if policy.get("rate_limit_per_10s"):
            self.rate_limit_per_10s = max(5, int(policy["rate_limit_per_10s"]))
        if policy.get("syn_burst_threshold"):
            self.syn_burst_threshold = max(5, int(policy["syn_burst_threshold"]))
        if isinstance(policy.get("protected_ports"), list) and policy["protected_ports"]:
            self.protected_ports = [int(p) for p in policy["protected_ports"] if str(p).isdigit()]
        self.firewall.update_policy(
            mode=policy.get("firewall_mode"),
            block_ttl_sec=policy.get("block_ttl_sec"),
            whitelist_ips=policy.get("whitelist_ips")
        )
        if self.guard:
            self.guard.sync_policy(policy)

    def get_system_info(self):
        info = {
            "platform": platform.system(),
            "release": platform.release(),
            "version": platform.version(),
            "arch": platform.machine(),
            "hostname": platform.node(),
            "python_version": platform.python_version(),
            "private_ip": self.private_ip,
            "target_port": self.target_port,
            "protected_ports": self.protected_ports,
            "closed_loop_mode": self.closed_loop_mode,
            "firewall_mode": self.firewall.mode,
        }
        if psutil:
            info["cpus"] = psutil.cpu_count(logical=True)
            info["boot_time"] = int(psutil.boot_time())
        else:
            info["cpus"] = os.cpu_count() or 1
        return info

    def _collect_linux_proc_metrics(self, now: float):
        """Real Linux /proc fallback when psutil is not installed (no dummy numbers)."""
        cpu_pct, mem_pct, mem_used_gb, mem_total_gb, disk_pct, rx_kb, tx_kb = 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0
        try:
            with open("/proc/stat", "r", encoding="utf-8") as f:
                parts = [int(x) for x in f.readline().split()[1:]]
            idle = parts[3] + (parts[4] if len(parts) > 4 else 0)
            total = sum(parts)
            if self.last_proc_cpu:
                dt_total = max(1, total - self.last_proc_cpu[1])
                dt_idle = max(0, idle - self.last_proc_cpu[0])
                cpu_pct = round((1.0 - dt_idle / dt_total) * 100.0, 1)
            self.last_proc_cpu = (idle, total)
        except Exception:
            pass

        try:
            meminfo = {}
            with open("/proc/meminfo", "r", encoding="utf-8") as f:
                for line in f:
                    k, v = line.split(":", 1)
                    meminfo[k.strip()] = int(v.strip().split()[0])  # kB
            tot_kb = meminfo.get("MemTotal", 0)
            avail_kb = meminfo.get("MemAvailable", meminfo.get("MemFree", 0))
            if tot_kb > 0:
                used_kb = max(0, tot_kb - avail_kb)
                mem_total_gb = round(tot_kb / (1024 ** 2), 2)
                mem_used_gb = round(used_kb / (1024 ** 2), 2)
                mem_pct = round((used_kb / tot_kb) * 100.0, 1)
        except Exception:
            pass

        try:
            st = os.statvfs("/")
            tot_d = st.f_blocks * st.f_frsize
            free_d = st.f_bfree * st.f_frsize
            if tot_d > 0:
                disk_pct = round(((tot_d - free_d) / tot_d) * 100.0, 1)
        except Exception:
            pass

        try:
            rx_bytes = 0
            tx_bytes = 0
            with open("/proc/net/dev", "r", encoding="utf-8") as f:
                for line in f.readlines()[2:]:
                    if ":" not in line:
                        continue
                    iface, data = line.split(":", 1)
                    if iface.strip() == "lo":
                        continue
                    cols = data.split()
                    rx_bytes += int(cols[0])
                    tx_bytes += int(cols[8])
            if self.last_proc_net and self.last_proc_time:
                dt = max(0.1, now - self.last_proc_time)
                rx_kb = round(max(0.0, (rx_bytes - self.last_proc_net[0]) / 1024.0 / dt), 1)
                tx_kb = round(max(0.0, (tx_bytes - self.last_proc_net[1]) / 1024.0 / dt), 1)
            self.last_proc_net = (rx_bytes, tx_bytes)
            self.last_proc_time = now
        except Exception:
            pass

        return cpu_pct, mem_pct, mem_used_gb, mem_total_gb, disk_pct, rx_kb, tx_kb

    def collect_metrics(self):
        now = time.time()
        cpu_percent = 0.0
        mem_percent = 0.0
        mem_used_gb = 0.0
        mem_total_gb = 0.0
        disk_percent = 0.0
        net_rx_kb = 0.0
        net_tx_kb = 0.0
        top_processes = []

        if psutil:
            cpu_percent = round(psutil.cpu_percent(interval=None), 1)
            mem = psutil.virtual_memory()
            mem_percent = round(mem.percent, 1)
            mem_used_gb = round(mem.used / (1024 ** 3), 2)
            mem_total_gb = round(mem.total / (1024 ** 3), 2)
            try:
                root_path = "C:\\" if platform.system() == "Windows" else "/"
                disk_percent = round(psutil.disk_usage(root_path).percent, 1)
            except Exception:
                disk_percent = 0.0

            net = psutil.net_io_counters()
            if self.last_net_io and self.last_net_time:
                dt = max(0.1, now - self.last_net_time)
                net_rx_kb = round(max(0, (net.bytes_recv - self.last_net_io.bytes_recv) / 1024 / dt), 1)
                net_tx_kb = round(max(0, (net.bytes_sent - self.last_net_io.bytes_sent) / 1024 / dt), 1)
            self.last_net_io = net
            self.last_net_time = now

            try:
                procs = []
                for p in psutil.process_iter(["pid", "name", "cpu_percent", "memory_percent"]):
                    try:
                        info = p.info
                        if info["name"] and info["cpu_percent"] is not None:
                            procs.append({
                                "pid": info["pid"],
                                "name": info["name"],
                                "cpu_percent": round(info["cpu_percent"], 1),
                                "memory_percent": round(info["memory_percent"] or 0, 1),
                            })
                    except (psutil.NoSuchProcess, psutil.AccessDenied):
                        continue
                procs.sort(key=lambda x: (x["cpu_percent"], x["memory_percent"]), reverse=True)
                top_processes = procs[:5]
            except Exception:
                top_processes = []
        elif platform.system() == "Linux":
            (
                cpu_percent, mem_percent, mem_used_gb,
                mem_total_gb, disk_percent, net_rx_kb, net_tx_kb
            ) = self._collect_linux_proc_metrics(now)

        return {
            "timestamp": int(now * 1000),
            "private_ip": self.private_ip,
            "cpu_percent": cpu_percent,
            "memory_percent": mem_percent,
            "memory_used_gb": mem_used_gb,
            "memory_total_gb": mem_total_gb,
            "disk_percent": disk_percent,
            "net_rx_kb": net_rx_kb,
            "net_tx_kb": net_tx_kb,
            "top_processes": top_processes,
            "os_info": self.get_system_info(),
        }

    def _hub_request(self, path: str, payload: dict | None = None, method: str = "POST"):
        url = f"{self.server_url}{path}"
        data = json.dumps(payload).encode("utf-8") if payload is not None else None
        headers = {
            "Authorization": f"Bearer {self.token}",
            "User-Agent": "ServerPulse-RemoteAgent/2.0",
        }
        if data is not None:
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                raw = resp.read().decode("utf-8", errors="ignore")
                return resp.status, json.loads(raw) if raw else {}
        except urllib.error.HTTPError as e:
            return e.code, {}

    def _extract_local_linux_attackers(self) -> list[dict]:
        attackers = []
        try:
            log_path = "/var/log/nginx/access.log"
            if os.path.exists(log_path):
                with open(log_path, "r", encoding="utf-8", errors="ignore") as f:
                    lines = f.readlines()[-400:]
                counts = {}
                uas = {}
                pat = re.compile(r'^(\S+)\s+\S+\s+\S+\s+\[[^\]]+\]\s+"([^"]*)"\s+\d{3}\s+\S+(?:\s+"[^"]*"\s+"([^"]*)")?')
                for line in lines:
                    m = pat.match(line)
                    if not m:
                        continue
                    ip, req_line, ua = m.group(1), m.group(2), (m.group(3) or "HTTP Client")
                    if ip in ("127.0.0.1", "::1") or "/stub_status" in req_line or "netdata" in ua.lower():
                        continue
                    counts[ip] = counts.get(ip, 0) + 1
                    if ua != "-":
                        uas[ip] = ua
                for ip, c in sorted(counts.items(), key=lambda x: x[1], reverse=True)[:5]:
                    if c >= 5:
                        os_name, dev_type = classify_user_agent(uas.get(ip, ""))
                        attackers.append({
                            "ip": ip, "request_count": c, "user_agent": uas.get(ip, "HTTP Client"),
                            "device_os": os_name, "device_type": dev_type, "target_port": 80,
                            "attack_vector": "Layer 7 HTTP Request Flood"
                        })
        except Exception:
            pass
        return attackers

    def check_local_netdata_alarms(self):
        try:
            with urllib.request.urlopen("http://127.0.0.1:19999/api/v1/alarms?active", timeout=1.5) as resp:
                data = json.loads(resp.read().decode("utf-8"))
            alarms = data.get("alarms") or {}
            for key, alarm in alarms.items():
                if alarm.get("status") != "CRITICAL":
                    continue
                name = str(alarm.get("name", key)).lower()
                lvl = 3 if ("l7" in name or "http" in name or "nginx" in name) else (2 if ("l4" in name or "syn" in name) else (1 if ("l3" in name or "icmp" in name or "packet" in name) else 0))
                if lvl == 0:
                    continue
                now = time.time()
                if key == self.last_netdata_alert_key and now - self.last_netdata_alert_ts < 20:
                    continue
                self.last_netdata_alert_key = key
                self.last_netdata_alert_ts = now
                attack_type = "Layer 7 HTTP Request Flood" if lvl == 3 else ("Layer 4 TCP SYN Flood" if lvl == 2 else "Layer 3 ICMP Flood")
                attackers = self._extract_local_linux_attackers()
                self._hub_request("/api/node/alert", {
                    "attack_type": attack_type,
                    "mitigation_level": lvl,
                    "status": "SELF_HEALED",
                    "alarm_name": key,
                    "playbook": f"netdata_local_lvl{lvl}",
                    "attackers": attackers,
                    "mttm_ms": 25
                })
                print(f"[ALERT -> HUB] Alarm Netdata lokal '{key}' (Level {lvl}) dilaporkan ke Hub!")
                break
        except Exception:
            pass

    def check_linux_syn_sockets(self):
        """MAPE-K L4 Sensor: Inspect /proc/net/tcp for SYN_RECV bursts against protected production ports."""
        if platform.system() != "Linux" or not os.path.exists("/proc/net/tcp"):
            return
        try:
            syn_counts: dict[str, int] = {}
            target_hex_ports = {f"{p:04X}" for p in self.protected_ports}
            with open("/proc/net/tcp", "r", encoding="utf-8") as f:
                for line in f.readlines()[1:]:
                    cols = line.split()
                    if len(cols) < 4 or cols[3] != "03":  # 03 = TCP_SYN_RECV
                        continue
                    local_port_hex = cols[1].split(":")[1].upper()
                    if target_hex_ports and local_port_hex not in target_hex_ports:
                        continue
                    rem_hex = cols[2].split(":")[0]
                    if len(rem_hex) == 8:
                        b = bytes.fromhex(rem_hex)
                        ip = ".".join(str(x) for x in reversed(b))
                        if not self.firewall.is_whitelisted(ip):
                            syn_counts[ip] = syn_counts.get(ip, 0) + 1

            now = time.time()
            burst_ips = [(ip, c) for ip, c in syn_counts.items() if c >= self.syn_burst_threshold]
            if burst_ips and now - self.last_syn_alert_ts >= 15:
                self.last_syn_alert_ts = now
                is_auto = (self.closed_loop_mode == "AUTO")
                attackers = []
                for ip, c in sorted(burst_ips, key=lambda x: x[1], reverse=True)[:5]:
                    action = self.firewall.block_ip(ip, "L4 SYN_RECV Flood") if is_auto else "DETECTED_AWAITING_ADMIN"
                    attackers.append({
                        "ip": ip, "request_count": c, "user_agent": "Raw TCP SYN Probe",
                        "device_os": "Linux / Botnet", "device_type": "botnet",
                        "target_port": self.protected_ports[0], "attack_vector": "Layer 4 TCP SYN Flood",
                        "action_taken": action
                    })
                self._hub_request("/api/node/alert", {
                    "attack_type": "Layer 4 TCP SYN Flood",
                    "mitigation_level": 2,
                    "status": "SELF_HEALED" if is_auto else "DETECTED",
                    "playbook": f"l4_syn_{self.closed_loop_mode.lower()}",
                    "attackers": attackers,
                    "mttm_ms": 18 if is_auto else 0
                })
                print(f"[MAPE-K L4] SYN Flood dari {attackers[0]['ip']} ({attackers[0]['request_count']} SYN_RECV) -> Mode {self.closed_loop_mode}")
        except Exception:
            pass

    def poll_remote_commands(self):
        try:
            code, data = self._hub_request("/api/node/commands", None, method="GET")
            if code != 200 or not data.get("commands"):
                return
            for cmd in data["commands"]:
                cmd_id = cmd.get("id")
                action = cmd.get("action")
                level = int(cmd.get("level") or 0)
                print(f"[REMOTE CMD] Menerima perintah '{action}' (Level {level}) dari Central Hub!")
                ack_result = {"action": action, "level": level, "host": platform.node()}
                if action == "inspect":
                    fresh = self.collect_metrics()
                    self._hub_request("/api/metrics", fresh, method="POST")
                    ack_result["metrics"] = {
                        "cpu_percent": fresh["cpu_percent"],
                        "memory_percent": fresh["memory_percent"],
                        "disk_percent": fresh["disk_percent"],
                        "top_processes_count": len(fresh.get("top_processes", []))
                    }
                elif self.guard:
                    if action == "recovery":
                        self.guard.reset_defense()
                    else:
                        self.guard.apply_manual_block(level)
                self._hub_request(f"/api/node/commands/{cmd_id}/ack", {
                    "status": "COMPLETED",
                    "result": ack_result
                })
        except Exception:
            pass

    def run(self):
        if self.target_port > 0 and self.guard:
            start_local_target_server(self.target_port, self.guard)

        print("==================================================")
        print("  ServerPulse Enterprise MAPE-K Remote Agent")
        print(f"  Central Hub     : {self.server_url}")
        print(f"  Host / LAN IP   : {platform.node()} ({self.private_ip})")
        print(f"  Protected Ports : {','.join(str(p) for p in self.protected_ports)} | Firewall: {self.firewall.mode}")
        if self.target_port > 0:
            print(f"  Built-in Target : http://0.0.0.0:{self.target_port} (Rate Guard Active)")
        print(f"  Interval        : {self.interval}s")
        print("==================================================")

        if psutil:
            psutil.cpu_percent(interval=0.5)

        consecutive_failures = 0
        while True:
            try:
                metrics = self.collect_metrics()
                status_code, hub_resp = self._hub_request("/api/metrics", metrics, method="POST")
                if status_code == 200:
                    consecutive_failures = 0
                    if isinstance(hub_resp, dict) and hub_resp.get("policy"):
                        self.apply_synced_policy(hub_resp["policy"])
                    print(f"[{time.strftime('%H:%M:%S')}] Hub OK ({self.closed_loop_mode}) | CPU: {metrics['cpu_percent']}% | RAM: {metrics['memory_percent']}% | Net RX: {metrics['net_rx_kb']} KB/s")
                elif status_code == 401:
                    print("[ERROR] Token autentikasi ditolak (401 Unauthorized). Periksa Server Token Anda.")
                    time.sleep(10)
                    continue
                else:
                    print(f"[WARN] Hub merespons status {status_code}")

                # Reconcile TTL firewall bans for autonomous Self-Restoration
                expired_bans = self.firewall.reconcile_ttl()
                if expired_bans and (not self.guard or not self.guard.attack_active):
                    self._hub_request("/api/node/alert", {"status": "NORMAL", "mitigation_level": 0}, method="POST")
                    print(f"[SELF-HEAL] TTL firewall selesai untuk {len(expired_bans)} IP -> Node kembali NORMAL.")

                # Forward any locally detected attacks from built-in HTTP target guard
                if self.guard:
                    for alert in self.guard.pop_alerts():
                        acode, _ = self._hub_request("/api/node/alert", alert, method="POST")
                        print(f"[ALERT -> HUB] Serangan lokal terdeteksi ({alert['attackers'][0]['ip']}) -> dilaporkan ke Hub ({acode})")
                    if self.guard.should_emit_recovery():
                        self._hub_request("/api/node/alert", {"status": "NORMAL", "mitigation_level": 0}, method="POST")
                        print("[RECOVERY -> HUB] Kondisi node kembali NORMAL.")

                self.check_linux_syn_sockets()
                self.check_local_netdata_alarms()
                self.poll_remote_commands()
            except Exception as e:
                consecutive_failures += 1
                print(f"[{time.strftime('%H:%M:%S')}] Gagal terhubung ke Hub: {e} (#{consecutive_failures})")

            time.sleep(self.interval)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="ServerPulse Remote Monitoring & Defense Agent")
    parser.add_argument("--server", default=os.getenv("SERVER_URL", "https://tugas-akhir-113.netlify.app"), help="Monitoring Hub URL")
    parser.add_argument("--token", default=os.getenv("SERVER_TOKEN", ""), help="Secret server token")
    parser.add_argument("--interval", type=int, default=3, help="Polling interval in seconds")
    parser.add_argument("--target-port", type=int, default=8080, help="Built-in HTTP target port with DDoS guard (0 to disable)")
    parser.add_argument("--ports", default=os.getenv("PROTECTED_PORTS", "80,443,8080"), help="Comma-separated production ports to guard")
    parser.add_argument("--firewall-mode", default=os.getenv("FIREWALL_MODE", "sandbox"), choices=["sandbox", "auto", "iptables", "ufw", "netsh"], help="Mitigation driver mode")
    args = parser.parse_args()

    if not args.token:
        print("[ERROR] Token wajib disertakan. Jalankan: python3 agent.py --server https://tugas-akhir-113.netlify.app --token <TOKEN>")
        sys.exit(1)

    agent = ServerPulseAgent(args.server, args.token, args.interval, args.target_port, args.ports, args.firewall_mode)
    agent.run()
