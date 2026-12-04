import os
import platform
import random
import urllib.parse

USER_AGENTS = {
    "Windows": [
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
        "Mozilla/5.0 (Windows NT 11.0; Win64; x64; rv:125.0) Gecko/20100101 Firefox/125.0",
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Edge/124.0.0.0"
    ],
    "Darwin": [
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Safari/605.1.15",
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_4_1) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0"
    ],
    "Linux": [
        "Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:125.0) Gecko/20100101 Firefox/125.0",
        "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"
    ],
    "Android": [
        "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Mobile Safari/537.36",
        "Mozilla/5.0 (Linux; Android 13; SM-S918B) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/123.0.0.0 Mobile Safari/537.36"
    ],
    "iOS": [
        "Mozilla/5.0 (iPhone; CPU iPhone OS 17_4 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Mobile/15E148 Safari/604.1",
        "Mozilla/5.0 (iPad; CPU OS 17_4 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Mobile/15E148 Safari/604.1"
    ]
}

ROLE_NAMES = {
    1: ("L3_PACKET_STRESS", "Layer 3: ICMP / Packet Flood Rate-Limiting"),
    2: ("L4_CONNECTION_STRESS", "Layer 4: TCP SYN & Rapid Connect Flood"),
    3: ("L7_REQUEST_FLOOD", "Layer 7: HTTP Request Flood (High-Concurrency GET)"),
    4: ("L7_SLOW_HOLD", "Layer 7: Slowloris Connection Pool Exhaustion"),
    5: ("PROBE_MONITOR", "Legitimate Client Probe (SLA & Latency Evaluator)")
}

PLATFORM_CONFIG = {"force_android": False, "force_os": ""}


def detect_platform_os():
    if PLATFORM_CONFIG["force_os"]:
        return PLATFORM_CONFIG["force_os"]
    if (
        PLATFORM_CONFIG["force_android"]
        or "ANDROID_ROOT" in os.environ
        or "com.termux" in os.environ.get("PREFIX", "")
        or os.path.exists("/data/data/com.termux")
        or os.path.exists("/system/build.prop")
    ):
        return "Android"
    return platform.system()


def get_random_user_agent():
    os_type = detect_platform_os()
    agents = USER_AGENTS.get(os_type, USER_AGENTS["Windows"])
    return random.choice(agents)


def resolve_http_target(target_ip_or_url, target_port=80, override_url=""):
    raw = (override_url or target_ip_or_url or "").strip()
    if raw.startswith("http://") or raw.startswith("https://"):
        parsed = urllib.parse.urlparse(raw)
        path = parsed.path or ""
        if path in ("", "/") and "netlify.app" in (parsed.hostname or ""):
            path = "/api/target"
        elif path == "":
            path = "/"
        attack_url = urllib.parse.urlunparse((parsed.scheme, parsed.netloc, path, "", parsed.query, ""))
        base_origin = f"{parsed.scheme}://{parsed.netloc}"
        return attack_url, True, base_origin
    return f"http://{raw}:{target_port}/", False, f"http://{raw}:3000"
