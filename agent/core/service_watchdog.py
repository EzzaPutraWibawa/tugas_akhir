import os
import platform
import re
import subprocess
import time

SAFE_SERVICE_RE = re.compile(r"^[a-zA-Z0-9._@-]{1,48}$")


class ServiceWatchdog:
    """Cross-platform service availability monitor with cooldown-guarded auto-restart self-healing."""

    def __init__(self, restart_cooldown_sec: int = 20, max_failures: int = 3, pause_sec: int = 120):
        self.watched_services: list[str] = []
        self.closed_loop_mode: str = "AUTO"
        self.restart_cooldown_sec = restart_cooldown_sec
        self.max_failures = max_failures
        self.pause_sec = pause_sec
        self.statuses: dict[str, str] = {}
        self.last_restart_ts: dict[str, float] = {}
        self.fail_timestamps: dict[str, list[float]] = {}
        self.paused_until: dict[str, float] = {}
        self.reported_down: set[str] = set()

    def sync(self, services: list[str] | None = None, closed_loop_mode: str | None = None):
        if isinstance(services, list):
            clean = []
            for raw in services:
                name = str(raw or "").strip()
                if name and SAFE_SERVICE_RE.match(name) and name not in clean:
                    clean.append(name)
            self.watched_services = clean[:10]
            self.statuses = {s: self.statuses.get(s, "unknown") for s in self.watched_services}
        if closed_loop_mode and str(closed_loop_mode).upper() in ("AUTO", "MANUAL", "MONITOR_ONLY"):
            self.closed_loop_mode = str(closed_loop_mode).upper()

    def _is_active(self, service_name: str) -> bool:
        sys_name = platform.system()
        try:
            if sys_name == "Windows":
                res = subprocess.run(["sc", "query", service_name], capture_output=True, text=True, timeout=4, check=False)
                return res.returncode == 0 and "RUNNING" in (res.stdout or "").upper()
            res = subprocess.run(["systemctl", "is-active", "--quiet", service_name], timeout=4, check=False)
            return res.returncode == 0
        except Exception:
            return False

    def _restart_service(self, service_name: str) -> tuple[bool, int]:
        t0 = time.time()
        sys_name = platform.system()
        try:
            if sys_name == "Windows":
                subprocess.run(["sc", "start", service_name], capture_output=True, text=True, timeout=8, check=False)
            else:
                is_root = hasattr(os, "geteuid") and os.geteuid() == 0
                cmd = ["systemctl", "restart", service_name] if is_root else ["sudo", "-n", "systemctl", "restart", service_name]
                subprocess.run(cmd, capture_output=True, text=True, timeout=12, check=False)
            time.sleep(0.5)
            ok = self._is_active(service_name)
            return ok, max(1, int((time.time() - t0) * 1000))
        except Exception:
            return False, max(1, int((time.time() - t0) * 1000))

    def check_and_heal(self) -> tuple[dict[str, str], list[dict]]:
        events: list[dict] = []
        now = time.time()
        for svc in self.watched_services:
            if self._is_active(svc):
                self.statuses[svc] = "active"
                if svc in self.reported_down:
                    self.reported_down.discard(svc)
                    events.append({
                        "category": "service_watchdog", "service": svc, "event": "SERVICE_RECOVERED",
                        "status": "NORMAL", "recovery_ms": 0, "details": f"Layanan '{svc}' kembali aktif normal."
                    })
                continue

            self.statuses[svc] = "inactive"
            if self.closed_loop_mode != "AUTO":
                if svc not in self.reported_down:
                    self.reported_down.add(svc)
                    events.append({
                        "category": "service_watchdog", "service": svc, "event": "SERVICE_DOWN",
                        "status": "DETECTED", "recovery_ms": 0,
                        "details": f"Layanan '{svc}' mati/inactive (Mode {self.closed_loop_mode})."
                    })
                continue

            if now < self.paused_until.get(svc, 0) or (now - self.last_restart_ts.get(svc, 0)) < self.restart_cooldown_sec:
                continue

            self.last_restart_ts[svc] = now
            restarted, rec_ms = self._restart_service(svc)
            if restarted:
                self.statuses[svc] = "active"
                self.reported_down.discard(svc)
                self.fail_timestamps.pop(svc, None)
                events.append({
                    "category": "service_watchdog", "service": svc, "event": "SERVICE_AUTO_RESTARTED",
                    "status": "SELF_HEALED", "recovery_ms": rec_ms,
                    "details": f"Layanan '{svc}' crash terdeteksi dan otomatis di-restart dalam {rec_ms} ms."
                })
                continue

            fails = [ts for ts in self.fail_timestamps.get(svc, []) if ts >= now - 300]
            fails.append(now)
            self.fail_timestamps[svc] = fails
            if len(fails) >= self.max_failures:
                self.paused_until[svc] = now + self.pause_sec
            if svc not in self.reported_down:
                self.reported_down.add(svc)
                events.append({
                    "category": "service_watchdog", "service": svc, "event": "SERVICE_RECOVERY_FAILED",
                    "status": "DETECTED", "recovery_ms": rec_ms,
                    "details": f"Auto-restart '{svc}' gagal (percobaan {len(fails)}/{self.max_failures}). Perlu cek manual."
                })
        return dict(self.statuses), events
