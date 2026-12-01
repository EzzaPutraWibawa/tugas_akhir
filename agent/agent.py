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


class LocalTargetGuard:
    """Thread-safe sliding-window rate limiter & attack detector for local HTTP target port."""

    def __init__(self, threshold: int = 12, window_sec: int = 10, block_sec: int = 60, target_port: int = 8080):
        self.threshold = threshold
        self.window_sec = window_sec
        self.block_sec = block_sec
        self.target_port = target_port
        self.lock = threading.Lock()
        self.events: dict[str, list[float]] = {}
        self.blocked: dict[str, float] = {}
        self.last_alert_at: dict[str, float] = {}
        self.attack_active = False
        self.pending_alerts: list[dict] = []

    def apply_manual_block(self, level: int):
        with self.lock:
            self.threshold = 5 if level >= 3 else (8 if level == 2 else 12)
            self.attack_active = True

    def reset_defense(self):
        with self.lock:
            self.blocked.clear()
            self.events.clear()
            self.threshold = 12
            self.attack_active = False

    def evaluate(self, client_ip: str, user_agent: str):
        now = time.time()
        with self.lock:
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
                self.blocked[client_ip] = now + self.block_sec
                self.attack_active = True
                last_sent = self.last_alert_at.get(client_ip, 0)
                if now - last_sent >= 10:
                    self.last_alert_at[client_ip] = now
                    os_name, dev_type = classify_user_agent(user_agent)
                    self.pending_alerts.append({
                        "incident_id": f"NODE-{int(now * 1000) % 1000000:06d}",
                        "attack_type": "Layer 7 HTTP Request Flood (Remote Node Guard)",
                        "mitigation_level": 3,
                        "status": "SELF_HEALED",
                        "mttm_ms": 12,
                        "playbook": "local_agent_guard",
                        "detected_at": int(now * 1000),
                        "attackers": [{
                            "ip": client_ip,
                            "request_count": count,
                            "attack_vector": "Layer 7 HTTP Request Flood",
                            "user_agent": user_agent,
                            "device_os": os_name,
                            "device_type": dev_type,
                            "target_port": self.target_port,
                            "action_taken": "BLOCKED_LOCAL_GUARD"
                        }]
                    })
                return True, count, self.block_sec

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
    def __init__(self, server_url: str, token: str, interval: int = 3, target_port: int = 8080):
        self.server_url = server_url.rstrip("/")
        self.token = token
        self.interval = interval
        self.target_port = target_port
        self.guard = LocalTargetGuard(target_port=target_port) if target_port > 0 else None
        self.last_net_io = None
        self.last_net_time = None
        self.last_proc_cpu = None
        self.last_proc_net = None
        self.last_proc_time = None
        self.last_netdata_alert_key = ""
        self.last_netdata_alert_ts = 0.0

    def get_system_info(self):
        info = {
            "platform": platform.system(),
            "release": platform.release(),
            "version": platform.version(),
            "arch": platform.machine(),
            "hostname": platform.node(),
            "python_version": platform.python_version(),
            "target_port": self.target_port,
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
        print("  ServerPulse Remote Agent + Local Guard Active")
        print(f"  Central Hub : {self.server_url}")
        print(f"  Host Node   : {platform.node()} ({platform.system()})")
        if self.target_port > 0:
            print(f"  Target Port : http://0.0.0.0:{self.target_port} (Rate Guard Active)")
        print(f"  Interval    : {self.interval}s")
        print("==================================================")

        if psutil:
            psutil.cpu_percent(interval=0.5)

        consecutive_failures = 0
        while True:
            try:
                metrics = self.collect_metrics()
                status_code, _ = self._hub_request("/api/metrics", metrics, method="POST")
                if status_code == 200:
                    consecutive_failures = 0
                    print(f"[{time.strftime('%H:%M:%S')}] Telemetri -> Hub OK | CPU: {metrics['cpu_percent']}% | RAM: {metrics['memory_percent']}% | Net RX: {metrics['net_rx_kb']} KB/s")
                elif status_code == 401:
                    print("[ERROR] Token autentikasi ditolak (401 Unauthorized). Periksa Server Token Anda.")
                    time.sleep(10)
                    continue
                else:
                    print(f"[WARN] Hub merespons status {status_code}")

                # Forward any locally detected attacks from built-in HTTP target guard
                if self.guard:
                    for alert in self.guard.pop_alerts():
                        acode, _ = self._hub_request("/api/node/alert", alert, method="POST")
                        print(f"[ALERT -> HUB] Serangan lokal terdeteksi ({alert['attackers'][0]['ip']}) -> dilaporkan ke Hub ({acode})")
                    if self.guard.should_emit_recovery():
                        self._hub_request("/api/node/alert", {"status": "NORMAL", "mitigation_level": 0}, method="POST")
                        print("[RECOVERY -> HUB] Kondisi node kembali NORMAL.")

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
    args = parser.parse_args()

    if not args.token:
        print("[ERROR] Token wajib disertakan. Jalankan: python3 agent.py --server https://tugas-akhir-113.netlify.app --token <TOKEN>")
        sys.exit(1)

    agent = ServerPulseAgent(args.server, args.token, args.interval, args.target_port)
    agent.run()
