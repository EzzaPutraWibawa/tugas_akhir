import json
import platform
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from core.firewall_driver import FirewallDriver
from core.system_metrics import classify_user_agent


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
            return

    server = ThreadingHTTPServer(("0.0.0.0", port), TargetHandler)
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    return server
