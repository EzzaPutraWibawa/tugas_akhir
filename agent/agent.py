#!/usr/bin/env python3
"""
ServerPulse Remote Monitoring & Self-Defense Agent Orchestrator.
Compatible with Python 3.8+ (Linux, WSL Ubuntu, macOS, Windows).
"""

import argparse
import json
import os
import platform
import re
import sys
import time
import urllib.error
import urllib.request

from core.firewall_driver import FirewallDriver
from core.local_guard import LocalTargetGuard, start_local_target_server
from core.service_watchdog import ServiceWatchdog
from core.system_metrics import classify_user_agent, collect_node_metrics, detect_private_ip, psutil


class ServerPulseAgent:
    def __init__(self, server_url: str, token: str, interval: int = 3, target_port: int = 8080, ports_csv: str = "80,443,8080", firewall_mode: str = "sandbox"):
        self.server_url = server_url.rstrip("/")
        self.token = token
        self.interval = interval
        self.target_port = target_port
        self.protected_ports = [int(p.strip()) for p in ports_csv.split(",") if p.strip().isdigit()] or [80, 443, 8080]
        self.firewall = FirewallDriver(mode=firewall_mode)
        self.guard = LocalTargetGuard(target_port=target_port, firewall=self.firewall) if target_port > 0 else None
        self.watchdog = ServiceWatchdog()
        self.closed_loop_mode = "AUTO"
        self.syn_burst_threshold = 15
        self.rate_limit_per_10s = 20
        self.private_ip = detect_private_ip()
        self.metric_state = {}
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
        self.watchdog.sync(policy.get("watched_services"), self.closed_loop_mode)

    def get_system_info(self, cpus: int, boot_time):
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
            "watched_services": self.watchdog.watched_services,
            "service_statuses": self.watchdog.statuses,
            "cpus": cpus
        }
        if boot_time is not None:
            info["boot_time"] = boot_time
        return info

    def collect_metrics(self):
        now = time.time()
        snap = collect_node_metrics(now, self.metric_state)
        return {
            "timestamp": int(now * 1000),
            "private_ip": self.private_ip,
            "cpu_percent": snap["cpu_percent"],
            "memory_percent": snap["memory_percent"],
            "memory_used_gb": snap["memory_used_gb"],
            "memory_total_gb": snap["memory_total_gb"],
            "disk_percent": snap["disk_percent"],
            "net_rx_kb": snap["net_rx_kb"],
            "net_tx_kb": snap["net_tx_kb"],
            "top_processes": snap["top_processes"],
            "os_info": self.get_system_info(snap["cpus"], snap["boot_time"]),
        }

    def _hub_request(self, path: str, payload: dict | None = None, method: str = "POST"):
        url = f"{self.server_url}{path}"
        data = json.dumps(payload).encode("utf-8") if payload is not None else None
        headers = {"Authorization": f"Bearer {self.token}", "User-Agent": "ServerPulse-RemoteAgent/2.0"}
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
                counts, uas = {}, {}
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
            for key, alarm in (data.get("alarms") or {}).items():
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
                self._hub_request("/api/node/alert", {
                    "attack_type": attack_type, "mitigation_level": lvl, "status": "SELF_HEALED",
                    "alarm_name": key, "playbook": f"netdata_local_lvl{lvl}",
                    "attackers": self._extract_local_linux_attackers(), "mttm_ms": 25
                })
                print(f"[ALERT -> HUB] Alarm Netdata lokal '{key}' (Level {lvl}) dilaporkan ke Hub.")
                break
        except Exception:
            pass

    def check_linux_syn_sockets(self):
        if platform.system() != "Linux" or not os.path.exists("/proc/net/tcp"):
            return
        try:
            syn_counts: dict[str, int] = {}
            target_hex_ports = {f"{p:04X}" for p in self.protected_ports}
            with open("/proc/net/tcp", "r", encoding="utf-8") as f:
                for line in f.readlines()[1:]:
                    cols = line.split()
                    if len(cols) < 4 or cols[3] != "03":
                        continue
                    local_port_hex = cols[1].split(":")[1].upper()
                    if target_hex_ports and local_port_hex not in target_hex_ports:
                        continue
                    rem_hex = cols[2].split(":")[0]
                    if len(rem_hex) == 8:
                        ip = ".".join(str(x) for x in reversed(bytes.fromhex(rem_hex)))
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
                    "attack_type": "Layer 4 TCP SYN Flood", "mitigation_level": 2,
                    "status": "SELF_HEALED" if is_auto else "DETECTED",
                    "playbook": f"l4_syn_{self.closed_loop_mode.lower()}",
                    "attackers": attackers, "mttm_ms": 18 if is_auto else 0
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
                cmd_id, action, level = cmd.get("id"), cmd.get("action"), int(cmd.get("level") or 0)
                print(f"[REMOTE CMD] Menerima perintah '{action}' (Level {level}) dari Central Hub.")
                ack_result = {"action": action, "level": level, "host": platform.node()}
                if action == "inspect":
                    fresh = self.collect_metrics()
                    self._hub_request("/api/metrics", fresh, method="POST")
                    ack_result["metrics"] = {
                        "cpu_percent": fresh["cpu_percent"], "memory_percent": fresh["memory_percent"],
                        "disk_percent": fresh["disk_percent"], "top_processes_count": len(fresh.get("top_processes", []))
                    }
                elif self.guard:
                    if action == "recovery":
                        self.guard.reset_defense()
                    else:
                        self.guard.apply_manual_block(level)
                self._hub_request(f"/api/node/commands/{cmd_id}/ack", {"status": "COMPLETED", "result": ack_result})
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

                expired_bans = self.firewall.reconcile_ttl()
                if expired_bans and (not self.guard or not self.guard.attack_active):
                    self._hub_request("/api/node/alert", {"status": "NORMAL", "mitigation_level": 0}, method="POST")
                    print(f"[SELF-HEAL] TTL firewall selesai untuk {len(expired_bans)} IP -> Node kembali NORMAL.")

                if self.guard:
                    for alert in self.guard.pop_alerts():
                        acode, _ = self._hub_request("/api/node/alert", alert, method="POST")
                        print(f"[ALERT -> HUB] Serangan lokal terdeteksi ({alert['attackers'][0]['ip']}) -> Hub ({acode})")
                    if self.guard.should_emit_recovery():
                        self._hub_request("/api/node/alert", {"status": "NORMAL", "mitigation_level": 0}, method="POST")
                        print("[RECOVERY -> HUB] Kondisi node kembali NORMAL.")

                self.check_linux_syn_sockets()
                self.check_local_netdata_alarms()
                self.poll_remote_commands()
                if self.watchdog.watched_services:
                    _, wd_events = self.watchdog.check_and_heal()
                    for ev in wd_events:
                        wcode, _ = self._hub_request("/api/node/alert", ev, method="POST")
                        print(f"[WATCHDOG -> HUB] {ev['service']} ({ev['event']}) -> Hub ({wcode})")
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

    ServerPulseAgent(args.server, args.token, args.interval, args.target_port, args.ports, args.firewall_mode).run()
