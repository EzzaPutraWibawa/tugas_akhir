#!/usr/bin/env python3
"""
ServerPulse Authorized Multi-Server Fleet Tester (Termux Android & CLI).
Zero external dependencies (Python 3.8+ standard library only).
"""

import argparse
import concurrent.futures
import sys
import time
import urllib.parse

from tester.fleet_discovery import discover_hub_targets, is_authorized_target, send_single_request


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
                sys.stdout.write(f"\r  [{idx}/{count}] 200 OK: {ok_200} | 429/503 Mitigasi: {blocked_429} | Err: {errors}")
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
    print("  [TERMUX] ServerPulse Authorized Multi-Server Stress Tester")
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
        print("\n[WARN] Target dilewati (Hanya menguji server milik proyek Anda):")
        for sk in skipped_targets:
            print(f"   - {sk['name']}: {sk['reason']}")

    if not resolved_targets:
        print("\n[ERROR] Tidak ada target sah yang ditemukan. Pastikan --hub atau --targets diarahkan ke server lab Anda.")
        sys.exit(1)

    print(f"\n[TARGETS] Ditemukan {len(resolved_targets)} Target Sah untuk Pengujian:")
    for idx, t in enumerate(resolved_targets, 1):
        print(f"   {idx}. [{t['company']}] {t['name']} -> {t['url']}")

    results = []
    for idx, t in enumerate(resolved_targets, 1):
        print(f"\n--- [{idx}/{len(resolved_targets)}] Menguji {t['name']} ({t['url']}) ---")
        res = test_target(t, max(5, args.count), max(1, args.concurrency), max(0.0, args.delay))
        results.append(res)

    if args.recovery_wait > 0:
        print(f"\n[WAIT] Menunggu {args.recovery_wait} detik untuk memverifikasi fase Self-Healing Recovery...")
        time.sleep(args.recovery_wait)
        for res in results:
            if res["blocked_429"] > 0:
                code, _ = send_single_request(res["url"])
                print(f"   [RECOVERY] Probe {res['name']}: HTTP {code}")

    print("\n================================================================")
    print("  RINGKASAN HASIL PENGUJIAN MULTI-SERVER (TERMUX)")
    print("================================================================")
    for r in results:
        print(
            f" * {r['name']}\n"
            f"   URL: {r['url']}\n"
            f"   200 OK: {r['ok_200']} | Blocked (429/503): {r['blocked_429']} | Avg: {r['avg_ms']} ms -> {r['status_label']}"
        )
    print("\n[DONE] Pengujian selesai. Buka Dashboard Cyber-SOC untuk melihat hasil real-time.")


if __name__ == "__main__":
    main()
