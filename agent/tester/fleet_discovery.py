import ipaddress
import json
import socket
import time
import urllib.error
import urllib.parse
import urllib.request

ANDROID_UA = (
    "Mozilla/5.0 (Linux; Android 14; Termux Mobile) "
    "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Mobile Safari/537.36"
)

BLOCKED_PUBLIC_DOMAINS = (
    "google.com",
    "cloudflare.com",
    "one.one.one.one",
    "github.com",
    "microsoft.com",
    "amazon.com",
    "facebook.com",
)


def is_private_or_mesh_ip(ip_str: str) -> bool:
    try:
        ip_obj = ipaddress.ip_address(ip_str)
        if ip_obj.is_loopback or ip_obj.is_private or ip_obj.is_link_local:
            return True
        if ip_obj.version == 4 and ip_obj in ipaddress.ip_network("100.64.0.0/10"):
            return True
        return False
    except ValueError:
        return False


def is_authorized_target(url: str, allowed_hub_hosts: set[str] | None = None) -> tuple[bool, str]:
    """Ensure only self-owned local/LAN/Tailscale/registered ServerPulse lab URLs can be tested."""
    if not url or not isinstance(url, str):
        return False, "URL kosong"
    parsed = urllib.parse.urlparse(url.strip())
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return False, f"Skema/host tidak valid: {url}"

    host = parsed.hostname.lower().strip()
    if any(host == d or host.endswith("." + d) for d in BLOCKED_PUBLIC_DOMAINS):
        return False, f"Ditolak demi keamanan (domain publik pihak ketiga): {host}"

    if host in ("localhost", "localhost.localdomain") or host.endswith(".local"):
        return True, "localhost/mDNS"

    if allowed_hub_hosts and host in allowed_hub_hosts:
        if parsed.path.startswith("/api/target") or parsed.path.startswith("/node-guard/") or is_private_or_mesh_ip(host):
            return True, "Hub self-test / node-guard endpoint"

    if is_private_or_mesh_ip(host):
        return True, "Private LAN / Tailscale Mesh IP"

    try:
        resolved_ip = socket.gethostbyname(host)
        if is_private_or_mesh_ip(resolved_ip):
            return True, f"Private DNS ({resolved_ip})"
    except Exception:
        pass

    return False, f"Ditolak (bukan IP privat LAN/Tailscale): {host}"


def send_single_request(url: str, timeout: float = 4.0) -> tuple[int, float]:
    t0 = time.time()
    req = urllib.request.Request(url, headers={"User-Agent": ANDROID_UA})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            resp.read(128)
            return resp.status, (time.time() - t0) * 1000.0
    except urllib.error.HTTPError as e:
        return e.code, (time.time() - t0) * 1000.0
    except Exception:
        return 0, (time.time() - t0) * 1000.0


def discover_hub_targets(hub_url: str, hub_host: str) -> tuple[list[dict], list[dict]]:
    """Query Hub /api/servers and keep ONLY self-owned agent/hub targets, skipping external probes."""
    hub_base = hub_url.rstrip("/")
    parsed_hub = urllib.parse.urlparse(hub_base)
    host_only = parsed_hub.hostname or hub_host
    allowed_hosts = {host_only.lower()} if host_only else set()

    targets: list[dict] = []
    skipped: list[dict] = []

    try:
        req = urllib.request.Request(f"{hub_base}/api/servers", headers={"User-Agent": "ServerPulse-TermuxTester/1.0"})
        with urllib.request.urlopen(req, timeout=5) as resp:
            servers = json.loads(resp.read().decode("utf-8"))
    except Exception as exc:
        print(f"[WARN] Tidak bisa membaca /api/servers dari {hub_base}: {exc}")
        servers = []

    hub_is_public = bool(host_only) and (not is_private_or_mesh_ip(host_only)) and host_only.lower() not in ("localhost", "localhost.localdomain")

    for srv in servers:
        sid = srv.get("id", "")
        sname = srv.get("name", sid)
        stype = srv.get("type", "")
        comp = srv.get("company_name", "Internal Infrastructure")

        if stype == "probe":
            skipped.append({"id": sid, "name": sname, "reason": f"Probe eksternal ({srv.get('target', '-')}) - bukan server milik sendiri"})
            continue

        if sid == "local-host":
            candidate = f"{hub_base}/api/target"
            ok, _ = is_authorized_target(candidate, allowed_hosts)
            if ok:
                targets.append({"id": sid, "name": f"{sname} [Hub Cloud Guard :3000]", "company": comp, "url": candidate})
            if host_only and is_private_or_mesh_ip(host_only):
                bridge_url = f"http://{host_only}:80/"
                probe_code, _ = send_single_request(bridge_url, timeout=1.0)
                if probe_code in (200, 301, 302, 429):
                    targets.append({"id": "node-nginx-bridge", "name": f"{sname} [Nginx / Bridge :80]", "company": comp, "url": bridge_url})
            continue

        if stype == "agent":
            os_info = srv.get("os_info") or {}
            guard_port = int(os_info.get("target_port") or 8080) if isinstance(os_info, dict) else 8080
            if guard_port <= 0:
                skipped.append({"id": sid, "name": sname, "reason": "Target guard port dinonaktifkan"})
                continue

            if hub_is_public:
                candidate = f"{hub_base}/node-guard/{sid}"
            else:
                node_ip = srv.get("private_ip") or ""
                if not node_ip or not is_private_or_mesh_ip(node_ip):
                    pub = srv.get("public_ip") or ""
                    node_ip = host_only if (pub in ("", "127.0.0.1") and host_only) else pub

                raw_target = (srv.get("target") or "").strip()
                if raw_target.startswith("http"):
                    candidate = raw_target
                elif node_ip:
                    candidate = f"http://{node_ip}:{guard_port}/"
                else:
                    skipped.append({"id": sid, "name": sname, "reason": "IP node belum terdaftar"})
                    continue

            ok, why = is_authorized_target(candidate, allowed_hosts)
            if ok:
                targets.append({"id": sid, "name": sname, "company": comp, "url": candidate})
            else:
                skipped.append({"id": sid, "name": sname, "reason": why})

    seen_urls, unique_targets = set(), []
    for t in targets:
        if t["url"] not in seen_urls:
            seen_urls.add(t["url"])
            unique_targets.append(t)

    return unique_targets, skipped
