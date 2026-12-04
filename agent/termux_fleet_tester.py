#!/usr/bin/env python3
"""
ServerPulse Authorized Multi-Server Fleet Tester (Termux Android & CLI)
Zero external dependencies (Python 3.8+ standard library only).

Purpose:
  Runs authorized burst HTTP self-tests from a phone (Termux) or lab machine
  against YOUR OWN ServerPulse servers (e.g., Hub :3000/api/target,
  LAN/Tailscale bridge :80, and Remote Agent nodes :8080) so you can verify
  per-node attack detection, HTTP 429 mitigation, and self-healing recovery.

Safety Policy:
  Strictly refuses public third-party hosts/IPs (e.g., 1.1.1.1, google.com)
  so external uptime probes in the dashboard are NEVER targeted.
"""

import argparse
import concurrent.futures
import ipaddress
import json
import socket
import sys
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
        # Tailscale / CGNAT range 100.64.0.0/10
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
        # Allow explicit Hub self-test and managed node-guard proxy endpoints on the Hub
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
            skipped.append({
                "id": sid,
                "name": sname,
                "reason": f"Probe eksternal ({srv.get('target', '-')}) - bukan server milik sendiri"
            })
            continue

        if sid == "local-host":
            candidate = f"{hub_base}/api/target"
            ok, why = is_authorized_target(candidate, allowed_hosts)
            if ok:
                targets.append({
                    "id": sid,
                    "name": f"{sname} [Hub Cloud Guard :3000]",
                    "company": comp,
                    "url": candidate
                })
            # Include Nginx / LAN Bridge port 80 only when called from LAN/Tailscale and HTTP responds cleanly
            if host_only and is_private_or_mesh_ip(host_only):
                bridge_url = f"http://{host_only}:80/"
                probe_code, _ = send_single_request(bridge_url, timeout=1.0)
                if probe_code in (200, 301, 302, 429):
                    targets.append({
                        "id": "node-nginx-bridge",
                        "name": f"{sname} [Nginx / Bridge :80]",
                        "company": comp,
                        "url": bridge_url
                    })
            continue

        # Remote agent node: route through Hub /node-guard/<id> when Hub is accessed via public HTTPS tunnel/cloud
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
                targets.append({
                    "id": sid,
                    "name": sname,
                    "company": comp,
                    "url": candidate
                })
            else:
                skipped.append({"id": sid, "name": sname, "reason": why})

    # Deduplicate by URL while preserving order
    seen_urls = set()
    unique_targets = []
    for t in targets:
        if t["url"] not in seen_urls:
            seen_urls.add(t["url"])
            unique_targets.append(t)

    return unique_targets, skipped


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


def test_target(target: dict, count: int, concurrency: int, delay_sec: float) -> dict:
    url = target["url"]
    ok_auth, why = is_authorized_target(url, {urllib.parse.urlparse(url).hostname or ""})
    if not ok_auth:
        return {
            **target,
            "sent": 0, "ok_200": 0, "blocked_429": 0, "errors": 0,
            "avg_ms": 0.0, "status_label": f"BLOCKED_BY_SAFETY: {why}"
        }

    ok_200 = 0
    blocked_429 = 0
    errors = 0
    latencies = []

    def _worker():
        if delay_sec > 0:
            time.sleep(delay_sec)
        return send_single_request(url)

    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, concurrency)) as pool:
        futures = [pool.submit(_worker) for _ in range(count)]
        for idx, fut in enumerate(concurrent.futures.as_completed(futures), 1):
            code, lat = fut.result()
            if code in (200, 201, 204):
                ok_200 += 1
            elif code in (429, 503):
                blocked_429 += 1
            else:
                errors += 1
            if lat > 0:
                latencies.append(lat)
            if idx % 5 == 0 or idx == count:
                sys.stdout.write(
                    f"\r  [{idx}/{count}] 200 OK: {ok_200} | 429/503 Mitigasi: {blocked_429} | Err: {errors}"
                )
                sys.stdout.flush()

    print("")
    avg_ms = round(sum(latencies) / len(latencies), 1) if latencies else 0.0
    if blocked_429 > 0:
        verdict = "TERMITIGASI (HTTP 429/503)"
    elif errors == count:
        verdict = "UNREACHABLE (Port tertutup / offline)"
    elif ok_200 == count:
        verdict = "200 OK (Belum melewati threshold)"
    else:
        verdict = "SELESAI"

    return {
        **target,
        "sent": count,
        "ok_200": ok_200,
        "blocked_429": blocked_429,
        "errors": errors,
        "avg_ms": avg_ms,
        "status_label": verdict
    }


def main():
    parser = argparse.ArgumentParser(description="ServerPulse Authorized Multi-Server Termux Tester")
    parser.add_argument("--hub", default="", help="Hub URL, e.g. http://192.168.1.102:3000")
    parser.add_argument("--targets", default="", help="Comma-separated authorized URLs")
    parser.add_argument("--count", type=int, default=30, help="Requests per target (default: 30)")
    parser.add_argument("--concurrency", type=int, default=6, help="Concurrent workers (default: 6)")
    parser.add_argument("--delay", type=float, default=0.05, help="Per-request delay sec (default: 0.05)")
    parser.add_argument("--recovery-wait", type=int, default=0, help="Optional wait seconds after test to check recovery")
    args = parser.parse_args()

    print("================================================================")
    print("  📱 ServerPulse Termux Authorized Multi-Server Stress Tester")
    print("================================================================")

    resolved_targets: list[dict] = []
    skipped_targets: list[dict] = []
    allowed_hosts: set[str] = set()

    if args.hub:
        parsed = urllib.parse.urlparse(args.hub)
        if parsed.hostname:
            allowed_hosts.add(parsed.hostname.lower())
        found, skipped = discover_hub_targets(args.hub, parsed.hostname or "")
        resolved_targets.extend(found)
        skipped_targets.extend(skipped)

    if args.targets:
        for i, raw in enumerate(args.targets.split(","), 1):
            u = raw.strip()
            if not u:
                continue
            ok, why = is_authorized_target(u, allowed_hosts)
            if ok:
                resolved_targets.append({"id": f"custom-{i}", "name": f"Custom Target #{i}", "company": "Authorized Lab", "url": u})
            else:
                skipped_targets.append({"id": f"custom-{i}", "name": u, "reason": why})

    if skipped_targets:
        print("\n⚠️  Target dilewati (Hanya menguji server milik proyek Anda):")
        for sk in skipped_targets:
            print(f"   - {sk['name']}: {sk['reason']}")

    if not resolved_targets:
        print("\n[ERROR] Tidak ada target sah yang ditemukan. Pastikan --hub atau --targets diarahkan ke server lab Anda.")
        sys.exit(1)

    print(f"\n🎯 Ditemukan {len(resolved_targets)} Target Sah untuk Pengujian:")
    for idx, t in enumerate(resolved_targets, 1):
        print(f"   {idx}. [{t['company']}] {t['name']} -> {t['url']}")

    results = []
    for idx, t in enumerate(resolved_targets, 1):
        print(f"\n--- [{idx}/{len(resolved_targets)}] Menguji {t['name']} ({t['url']}) ---")
        res = test_target(t, max(5, args.count), max(1, args.concurrency), max(0.0, args.delay))
        results.append(res)

    if args.recovery_wait > 0:
        print(f"\n⏳ Menunggu {args.recovery_wait} detik untuk memverifikasi fase Self-Healing Recovery...")
        time.sleep(args.recovery_wait)
        for res in results:
            if res["blocked_429"] > 0:
                code, _ = send_single_request(res["url"])
                print(f"   🔄 Recovery Probe {res['name']}: HTTP {code}")

    print("\n================================================================")
    print("  📊 RINGKASAN HASIL PENGUJIAN MULTI-SERVER (TERMUX)")
    print("================================================================")
    for r in results:
        print(
            f" • {r['name']}\n"
            f"   URL: {r['url']}\n"
            f"   200 OK: {r['ok_200']} | Blocked (429/503): {r['blocked_429']} | Avg: {r['avg_ms']} ms -> {r['status_label']}"
        )
    print("\n✅ Selesai! Buka Dashboard Cyber-SOC (#tab-fleet & Intel Penyerang) untuk melihat hasil real-time.")


if __name__ == "__main__":
    main()
