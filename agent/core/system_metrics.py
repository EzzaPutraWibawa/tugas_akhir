import os
import platform
import socket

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
        return socket.gethostbyname(socket.gethostname()) or "127.0.0.1"
    except Exception:
        return "127.0.0.1"


def collect_linux_proc_metrics(now: float, prev_state: dict):
    """Real Linux /proc fallback when psutil is not installed."""
    cpu_pct, mem_pct, mem_used_gb, mem_total_gb, disk_pct, rx_kb, tx_kb = 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0
    try:
        with open("/proc/stat", "r", encoding="utf-8") as f:
            parts = [int(x) for x in f.readline().split()[1:]]
        idle = parts[3] + (parts[4] if len(parts) > 4 else 0)
        total = sum(parts)
        if prev_state.get("proc_cpu"):
            dt_total = max(1, total - prev_state["proc_cpu"][1])
            dt_idle = max(0, idle - prev_state["proc_cpu"][0])
            cpu_pct = round((1.0 - dt_idle / dt_total) * 100.0, 1)
        prev_state["proc_cpu"] = (idle, total)
    except Exception:
        pass

    try:
        meminfo = {}
        with open("/proc/meminfo", "r", encoding="utf-8") as f:
            for line in f:
                k, v = line.split(":", 1)
                meminfo[k.strip()] = int(v.strip().split()[0])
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
        rx_bytes, tx_bytes = 0, 0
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
        if prev_state.get("proc_net") and prev_state.get("proc_time"):
            dt = max(0.1, now - prev_state["proc_time"])
            rx_kb = round(max(0.0, (rx_bytes - prev_state["proc_net"][0]) / 1024.0 / dt), 1)
            tx_kb = round(max(0.0, (tx_bytes - prev_state["proc_net"][1]) / 1024.0 / dt), 1)
        prev_state["proc_net"] = (rx_bytes, tx_bytes)
        prev_state["proc_time"] = now
    except Exception:
        pass

    return cpu_pct, mem_pct, mem_used_gb, mem_total_gb, disk_pct, rx_kb, tx_kb


def collect_node_metrics(now: float, prev_state: dict):
    cpu_percent, mem_percent, mem_used_gb, mem_total_gb, disk_percent, net_rx_kb, net_tx_kb = 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0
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
        if prev_state.get("net_io") and prev_state.get("net_time"):
            dt = max(0.1, now - prev_state["net_time"])
            net_rx_kb = round(max(0, (net.bytes_recv - prev_state["net_io"].bytes_recv) / 1024 / dt), 1)
            net_tx_kb = round(max(0, (net.bytes_sent - prev_state["net_io"].bytes_sent) / 1024 / dt), 1)
        prev_state["net_io"] = net
        prev_state["net_time"] = now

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
        ) = collect_linux_proc_metrics(now, prev_state)

    return {
        "cpu_percent": cpu_percent,
        "memory_percent": mem_percent,
        "memory_used_gb": mem_used_gb,
        "memory_total_gb": mem_total_gb,
        "disk_percent": disk_percent,
        "net_rx_kb": net_rx_kb,
        "net_tx_kb": net_tx_kb,
        "top_processes": top_processes,
        "cpus": psutil.cpu_count(logical=True) if psutil else (os.cpu_count() or 1),
        "boot_time": int(psutil.boot_time()) if psutil else None,
    }
