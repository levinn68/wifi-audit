"""System dependency check and zero-dependency network/lag diagnostics."""

from __future__ import annotations

import json
import platform
import re
import socket
import statistics
import time
from pathlib import Path
from typing import Optional

from modules.core import (
    AIRPORT,
    C,
    NO_S,
    OK_S,
    OS_HUMAN,
    VERSION,
    c,
    has,
    head,
    info,
    ok,
    os_family,
    run,
    warn,
)


def detect_gateway() -> Optional[str]:
    fam = os_family()
    if fam == "windows":
        r = run(["ipconfig"])
        if r and r.stdout:
            for line in r.stdout.splitlines():
                if "Default Gateway" in line or "Gateway Default" in line:
                    m = re.search(r"(\d+\.\d+\.\d+\.\d+)", line)
                    if m:
                        return m.group(1)
    elif fam == "darwin":
        r = run(["route", "-n", "get", "default"])
        if r and r.stdout:
            m = re.search(r"gateway:\s*(\d+\.\d+\.\d+\.\d+)", r.stdout)
            if m:
                return m.group(1)
    else:
        if has("ip"):
            r = run(["ip", "route", "show", "default"])
            if r and r.stdout:
                m = re.search(r"default via (\d+\.\d+\.\d+\.\d+)", r.stdout)
                if m:
                    return m.group(1)
    return None


def ping_host(host: str, count: int = 5) -> dict:
    """Cross-platform ping returning avg/min/max/jitter/loss."""
    fam = os_family()
    if fam == "windows":
        cmd = ["ping", "-n", str(count), "-w", "1500", host]
    else:
        cmd = ["ping", "-c", str(count), "-W", "2", host]

    r = run(cmd, timeout=count * 3 + 5)
    if not r or not r.stdout:
        return {"host": host, "reachable": False, "loss_pct": 100.0, "samples": []}

    samples = [float(m) for m in re.findall(r"(?:time|waktu)[=<]\s*([\d.]+)\s*ms", r.stdout, re.I)]
    loss_m = re.search(r"(\d+(?:\.\d+)?)%\s*(?:packet\s+)?loss", r.stdout, re.I)
    if loss_m:
        loss_pct = float(loss_m.group(1))
    else:
        loss_pct = round(max(0.0, (count - len(samples)) / count * 100.0), 1)

    if not samples:
        return {"host": host, "reachable": False, "loss_pct": loss_pct, "samples": []}

    jitter = round(statistics.stdev(samples), 2) if len(samples) >= 2 else 0.0
    return {
        "host": host,
        "reachable": True,
        "min_ms": round(min(samples), 2),
        "avg_ms": round(statistics.mean(samples), 2),
        "max_ms": round(max(samples), 2),
        "jitter_ms": jitter,
        "loss_pct": loss_pct,
        "samples": samples,
    }


def benchmark_dns(domain: str = "google.com") -> list[dict]:
    """Measure system DNS + TCP connect time to major public DNS resolvers."""
    results: list[dict] = []

    # 1. System resolver
    t0 = time.perf_counter()
    try:
        ip = socket.gethostbyname(domain)
        ms = round((time.perf_counter() - t0) * 1000, 2)
        results.append({"name": "System DNS", "target": domain, "ms": ms, "ok": True, "detail": ip})
    except Exception as e:
        results.append({"name": "System DNS", "target": domain, "ms": None, "ok": False, "detail": str(e)})

    # 2. TCP-53 reachability latency to public DNS servers (pure stdlib)
    for name, host in [
        ("Cloudflare", "1.1.1.1"),
        ("Google DNS", "8.8.8.8"),
        ("Quad9", "9.9.9.9"),
    ]:
        t0 = time.perf_counter()
        try:
            with socket.create_connection((host, 53), timeout=2.0):
                ms = round((time.perf_counter() - t0) * 1000, 2)
                results.append({"name": name, "target": host, "ms": ms, "ok": True, "detail": "TCP/53 OK"})
        except Exception:
            results.append({"name": name, "target": host, "ms": None, "ok": False, "detail": "timeout"})
    return results


def run_diagnostics(count: int = 5) -> dict:
    gw = detect_gateway()
    gw_ping = ping_host(gw, count=count) if gw else None
    wan_ping = ping_host("1.1.1.1", count=count)
    dns_res = benchmark_dns()

    verdict = "Koneksi sehat & stabil."
    issues: list[str] = []
    if gw_ping and not gw_ping["reachable"]:
        issues.append("Router/gateway tidak merespons ping (cek koneksi Wi-Fi lokal).")
    elif gw_ping and gw_ping.get("avg_ms", 0) > 15:
        issues.append(f"Latency lokal ke router tinggi ({gw_ping['avg_ms']} ms) — indikasi sinyal lemah atau kanal padat.")
    elif gw_ping and gw_ping.get("jitter_ms", 0) > 10:
        issues.append(f"Jitter lokal tinggi ({gw_ping['jitter_ms']} ms) — indikasi interferensi Wi-Fi.")

    if not wan_ping["reachable"]:
        issues.append("Internet (1.1.1.1) tidak terjangkau.")
    else:
        if wan_ping.get("loss_pct", 0) > 0:
            issues.append(f"Terdeteksi packet loss internet {wan_ping['loss_pct']}%.")
        if wan_ping.get("avg_ms", 0) > 80:
            issues.append(f"Latency internet tinggi ({wan_ping['avg_ms']} ms) — kemungkinan bottleneck ISP.")

    sys_dns = dns_res[0] if dns_res else None
    if sys_dns and sys_dns["ok"] and sys_dns["ms"] and sys_dns["ms"] > 100:
        issues.append(f"System DNS lambat ({sys_dns['ms']} ms) — pertimbangkan ganti ke 1.1.1.1 atau 8.8.8.8.")

    if issues:
        verdict = " | ".join(issues)

    return {
        "gateway": gw,
        "gateway_ping": gw_ping,
        "wan_ping": wan_ping,
        "dns": dns_res,
        "issues": issues,
        "verdict": verdict,
    }


def cmd_diag(args) -> None:
    count = getattr(args, "count", 5)
    info(f"Menjalankan diagnostik jaringan ({count} paket ping)...")
    res = run_diagnostics(count=count)

    head("\n1. Latency & Jitter")
    for label, p in [("Gateway (" + (res["gateway"] or "N/A") + ")", res["gateway_ping"]), ("Internet (1.1.1.1)", res["wan_ping"])]:
        if not p:
            warn(f"  {label:<24}: tidak terdeteksi")
        elif not p["reachable"]:
            warn(f"  {label:<24}: UNREACHABLE (loss {p['loss_pct']}%)")
        else:
            col = C.G if p["avg_ms"] < 40 and p["loss_pct"] == 0 else (C.Y if p["avg_ms"] < 100 else C.R)
            print(
                f"  {label:<24}: {c(col)}avg {p['avg_ms']}ms{c(C.D)} | "
                f"min {p['min_ms']}ms | max {p['max_ms']}ms | "
                f"jitter {p['jitter_ms']}ms | loss {p['loss_pct']}%"
            )

    head("\n2. Benchmark DNS")
    for d in res["dns"]:
        if d["ok"]:
            print(f"  {OK_S} {d['name']:<14} ({d['target']:<10}) -> {c(C.G)}{d['ms']} ms{c(C.D)}")
        else:
            print(f"  {NO_S} {d['name']:<14} ({d['target']:<10}) -> {c(C.R)}{d['detail']}{c(C.D)}")

    head("\n3. Diagnosa")
    if res["issues"]:
        for iss in res["issues"]:
            warn(iss)
    else:
        ok(res["verdict"])

    if getattr(args, "json", None):
        Path(args.json).write_text(json.dumps(res, indent=2), encoding="utf-8")
        ok(f"Export JSON: {args.json}")


def cmd_check(_args) -> None:
    fam = os_family()
    head(f"Sistem: {OS_HUMAN[fam]}  |  Python {platform.python_version()}  |  wifi-audit v{VERSION}")

    if fam == "windows":
        tools = ["netsh", "ping", "arp"]
        extra = {"aircrack-ng": "opsional (WSL untuk monitor mode)", "hashcat": "opsional (GPU crack)"}
    elif fam == "darwin":
        tools = ["networksetup", "security", "system_profiler", "ping", "arp"]
        extra = {
            "airport": AIRPORT,
            "aircrack-ng": "opsional (brew install aircrack-ng)",
            "hashcat": "opsional (brew install hashcat)",
        }
    elif fam == "termux":
        tools = ["termux-wifi-scaninfo", "termux-wifi-connectioninfo", "ping", "ip"]
        extra = {"aircrack-ng": "opsional (pkg install root-repo && pkg install aircrack-ng)"}
    else:
        tools = ["nmcli", "iw", "ip", "ping", "airodump-ng", "aireplay-ng", "aircrack-ng", "reaver", "wash"]
        extra = {
            "bully": "opsional (alternatif reaver)",
            "hcxdumptool": "opsional (PMKID clientless capture)",
            "hcxpcapngtool": "opsional (konversi .pcapng/.cap -> .hc22000)",
            "hashcat": "opsional (GPU cracking mode 22000)",
            "macchanger": "opsional (randomisasi MAC)",
        }

    info("Dependensi:")
    for t in tools:
        print(f"    {OK_S if has(t) else NO_S} {t}")
    for t, note in extra.items():
        found = Path(AIRPORT).exists() if t == "airport" else has(t)
        print(f"    {OK_S if found else NO_S} {t}  {c(C.Y)}({note}){c(C.D)}")

    gw = detect_gateway()
    print()
    info(f"Default Gateway: {gw or '(tidak terdeteksi)'}")

    info("Interface Wi-Fi:")
    if fam == "windows":
        r = run(["netsh", "wlan", "show", "interfaces"])
        print(r.stdout.strip() if r and r.stdout.strip() else "    (tidak terbaca)")
    elif fam == "darwin":
        r = run(["networksetup", "-listallhardwareports"])
        print(r.stdout.strip() if r and r.stdout.strip() else "    (tidak terbaca)")
    else:
        r = run(["iw", "dev"]) if has("iw") else None
        if r and r.stdout.strip():
            print(r.stdout.strip())
        else:
            warn("iw tidak tersedia / tidak ada interface wireless.")

    if fam in ("linux", "wsl") and has("iw"):
        print()
        info("Dukungan monitor mode:")
        r = run(["iw", "list"])
        if r and r.stdout:
            if "monitor" in r.stdout.lower():
                ok("Kartu mendukung monitor mode")
            else:
                warn("'monitor' tidak terdeteksi — kemungkinan adapter tidak support")
        else:
            warn("Gagal membaca 'iw list'")
    elif fam == "windows":
        print()
        info("Catatan: mode 'saved', 'scan', 'analyze', 'diag', 'devices', dan 'audit' jalan native di Windows.")
