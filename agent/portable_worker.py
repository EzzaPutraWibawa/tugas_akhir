#!/usr/bin/env python3
"""
Portable AI Worker Agent Orchestrator - Distributed DDoS Evaluation Node.
"""

import argparse
import os
import platform
import sys
import threading
import time

from tester.attack_workers import WorkerState
from tester.platform_utils import PLATFORM_CONFIG, ROLE_NAMES, detect_platform_os, resolve_http_target
from tester.telemetry_api import run_micro_api_server, start_attack_execution, stop_attack_execution


def get_default_target_ip():
    base_dir = os.path.dirname(os.path.abspath(__file__))
    ts_file = os.path.join(base_dir, "tailscale_target.txt")
    if os.path.exists(ts_file):
        try:
            with open(ts_file, "r", encoding="utf-8") as f:
                ip = f.read().strip()
                if ip:
                    return ip
        except Exception:
            pass
    return "100.79.15.102"


def monitor_live_stats(state, duration):
    t0 = time.time()
    print("\n   [PROGRESS] Menyerang Target Server... Tekan Ctrl+C untuk berhenti.")
    try:
        while time.time() - t0 < duration and state.is_attacking:
            d = state.to_dict()
            sys.stdout.write(
                f"\r   [TIME] {int(d['elapsed_sec'])}s | Total: {d['total_requests']} | "
                f"OK: {d['successful_requests']} | Blocked: {d['blocked_requests']} | "
                f"RPS: {d['current_rps']} | Lat: {d['last_latency_ms']}ms   "
            )
            sys.stdout.flush()
            time.sleep(0.5)
        print("\n   [DONE] Siklus pengujian selesai!\n")
    except KeyboardInterrupt:
        stop_attack_execution(state)
        print("\n   [STOP] Serangan dibatalkan oleh pengguna.\n")


def interactive_cli():
    print("\n" + "=" * 65)
    print("   [SHIELD] SERVERPULSE - DISTRIBUTED AI ATTACKER SUITE")
    print(f"   Node Host : {platform.node()} ({detect_platform_os()})")
    print("   Mode      : Jaringan Seluler (Tailscale Mesh) & Hotspot Lokal")
    print("=" * 65)

    default_ip = "https://tugas-akhir-113.netlify.app"
    target_input = input(f"[*] Masukkan URL / IP Server Target [{default_ip}]: ").strip() or default_ip
    is_url = target_input.startswith("http://") or target_input.startswith("https://")
    target_url = target_input if is_url else ""

    print("\n[+] Pilih Peran (Role) untuk Perangkat Ini:")
    for num, (r_key, r_desc) in ROLE_NAMES.items():
        print(f"    [{num}] {r_key.ljust(22)} -> {r_desc}")

    choice = input("\n[*] Masukkan nomor peran [1-5, default 3]: ").strip()
    node_id = int(choice) if choice in ("1", "2", "3", "4", "5") else 3
    role_key, role_desc = ROLE_NAMES[node_id]

    state = WorkerState(
        node_id=node_id,
        role=role_key,
        target_ip=target_input,
        target_port=443 if target_url.startswith("https://") else 80,
        api_port=5000 + node_id,
        target_url=target_url
    )

    threading.Thread(target=run_micro_api_server, args=(state.api_port, state), daemon=True).start()
    attack_url, _, _ = resolve_http_target(state.target_ip, state.target_port, state.target_url)
    print(f"\n[OK] Node {node_id} Siap! Target: {attack_url} | Role: {role_key} ({role_desc})")

    while True:
        print("\nMenu Aksi: [1] 30s  [2] Kustom  [3] Stop  [4] Statistik  [0] Keluar")
        act = input("Pilih menu [0-4]: ").strip()
        if act == "1":
            _, msg = start_attack_execution(state, state.role, state.target_ip, state.target_port, duration=30, threads=10)
            print(f"\n[*] {msg}")
            monitor_live_stats(state, 30)
        elif act == "2":
            dur = int(input("Durasi (detik): ") or "30")
            th = int(input("Thread (1-20): ") or "8")
            _, msg = start_attack_execution(state, state.role, state.target_ip, state.target_port, duration=dur, threads=th)
            print(f"\n[*] {msg}")
            monitor_live_stats(state, dur)
        elif act == "3":
            stop_attack_execution(state)
            print("[*] Serangan berhasil dihentikan.")
        elif act == "4":
            d = state.to_dict()
            print(f"Total: {d['total_requests']} | OK: {d['successful_requests']} | Blocked: {d['blocked_requests']} | RPS: {d['current_rps']}")
        elif act == "0":
            stop_attack_execution(state)
            break


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Portable AI Worker Node")
    parser.add_argument("--node-id", type=int, default=0)
    parser.add_argument("--role", type=str, default="")
    parser.add_argument("--target-ip", type=str, default="")
    parser.add_argument("--target-url", type=str, default="")
    parser.add_argument("--telemetry-url", type=str, default="")
    parser.add_argument("--target-port", type=int, default=80)
    parser.add_argument("--port", type=int, default=0)
    parser.add_argument("--auto-start", action="store_true")
    parser.add_argument("--duration", type=int, default=30)
    parser.add_argument("--threads", type=int, default=8)
    parser.add_argument("--android", action="store_true")
    parser.add_argument("--ios", action="store_true")
    parser.add_argument("--device", type=str, default="")
    args = parser.parse_args()

    if args.android:
        PLATFORM_CONFIG["force_android"] = True
    if args.ios:
        PLATFORM_CONFIG["force_os"] = "iOS"
    if args.device:
        PLATFORM_CONFIG["force_os"] = args.device.strip()

    if len(sys.argv) == 1:
        interactive_cli()
    else:
        nid = args.node_id if args.node_id > 0 else 1
        role = args.role if args.role else ROLE_NAMES.get(nid, ("L7_REQUEST_FLOOD", ""))[0]
        t_url = args.target_url.strip()
        t_ip = args.target_ip.strip() if args.target_ip else (t_url if t_url else get_default_target_ip())
        if t_ip.startswith("http://") or t_ip.startswith("https://"):
            t_url = t_ip
        t_port = 443 if t_url.startswith("https://") else args.target_port
        api_port = args.port if args.port > 0 else (5000 + nid)

        worker_state = WorkerState(nid, role, t_ip, t_port, api_port, t_url, args.telemetry_url.strip())
        threading.Thread(target=run_micro_api_server, args=(api_port, worker_state), daemon=True).start()
        resolved_url, _, _ = resolve_http_target(t_ip, t_port, t_url)
        print(f"[Worker] Node {nid} ({role}) aktif di port {api_port} -> Target: {resolved_url}")

        if args.auto_start:
            start_attack_execution(worker_state, role, t_ip, t_port, args.duration, args.threads)
            monitor_live_stats(worker_state, args.duration)
        else:
            try:
                while True:
                    time.sleep(1)
            except KeyboardInterrupt:
                pass
