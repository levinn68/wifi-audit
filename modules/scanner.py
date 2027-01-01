"""Scanning, saved passwords, channel spectrum analyzer, and LAN device discovery."""

from __future__ import annotations

import csv
import json
import re
from collections import defaultdict
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Optional

from modules.core import (
    AIRPORT,
    C,
    OS_HUMAN,
    c,
    channel_to_band,
    classify_security,
    err,
    has,
    head,
    info,
    lookup_vendor,
    ok,
    os_family,
    percent_to_rssi,
    rssi_to_percent,
    run,
    signal_bars,
    split_nmcli_line,
    warn,
)


@dataclass
class Network:
    ssid: str
    bssid: str
    channel: int
    band: str
    signal: int  # 0..100
    rssi: int    # dBm
    security: str
    risk: str
    vendor: str
    active: bool = False


# ─────────────────────────────────────────────────────────────
# 1. SAVED PASSWORDS
# ─────────────────────────────────────────────────────────────
def _saved_windows(binary: str = "netsh") -> list[tuple[str, str]]:
    r = run([binary, "wlan", "show", "profiles"])
    if not r or not r.stdout.strip():
        err("Gagal membaca profil Wi-Fi.")
        return []
    profiles: list[str] = []
    for line in r.stdout.splitlines():
        low = line.lower()
        if ("profile" in low or "profil" in low) and ":" in line:
            name = line.split(":", 1)[1].strip()
            if name and name not in profiles:
                profiles.append(name)
    results: list[tuple[str, str]] = []
    for ssid in profiles:
        p = run([binary, "wlan", "show", "profile", f"name={ssid}", "key=clear"])
        pw = "(tidak terbaca)"
        if p and p.stdout:
            for line in p.stdout.splitlines():
                low = line.lower()
                if "key content" in low or "kunci konten" in low:
                    val = line.split(":", 1)[-1].strip()
                    pw = val if val else "(open/kosong)"
                    break
        results.append((ssid, pw))
    return results


def _mac_wifi_device() -> str:
    r = run(["networksetup", "-listallhardwareports"])
    if not r or not r.stdout:
        return "en0"
    lines = r.stdout.splitlines()
    for i, line in enumerate(lines):
        if "Wi-Fi" in line or "AirPort" in line:
            for j in range(i, min(i + 3, len(lines))):
                if lines[j].strip().startswith("Device:"):
                    return lines[j].split(":", 1)[1].strip()
    return "en0"


def _saved_macos() -> list[tuple[str, str]]:
    dev = _mac_wifi_device()
    info(f"Interface Wi-Fi: {dev}")
    r = run(["networksetup", "-listpreferredwirelessnetworks", dev])
    if not r or not r.stdout.strip():
        warn("Tidak bisa membaca daftar jaringan tersimpan.")
        return []
    names = [l.strip() for l in r.stdout.splitlines()[1:] if l.strip()]
    results: list[tuple[str, str]] = []
    for name in names:
        p = run(["security", "find-generic-password", "-D", "AirPort", "-w", name])
        pw = (
            p.stdout.strip()
            if p and p.stdout and p.stdout.strip()
            else "(tidak ditemukan / izin)"
        )
        results.append((name, pw))
    return results


def _saved_linux() -> list[tuple[str, str]]:
    results: list[tuple[str, str]] = []
    if has("nmcli"):
        r = run(["nmcli", "-t", "-f", "NAME,TYPE", "connection", "show"])
        if r and r.stdout.strip():
            names: list[str] = []
            for line in r.stdout.strip().splitlines():
                parts = split_nmcli_line(line)
                if len(parts) >= 2 and "wireless" in parts[1]:
                    names.append(parts[0])
            for n in names:
                p = run(["nmcli", "-s", "-g", "wifi-sec.psk", "connection", "show", n])
                pw = p.stdout.strip() if p and p.stdout else ""
                results.append((n, pw or "(tidak terbaca — coba sudo)"))
            if results:
                return results

    d = Path("/etc/NetworkManager/system-connections")
    if not d.exists():
        return []
    for f in sorted(d.glob("*")):
        try:
            text = f.read_text(errors="replace")
        except PermissionError:
            warn("Butuh root untuk membaca /etc/NetworkManager/system-connections")
            return []
        except Exception:
            continue
        if "802-11-wireless" not in text and "wifi" not in text:
            continue
        ssid = re.search(r"^ssid=(.*)$", text, re.M)
        psk = re.search(r"^psk=(.*)$", text, re.M)
        results.append(
            (
                ssid.group(1).strip() if ssid else f.stem,
                psk.group(1).strip() if psk else "(open/kosong)",
            )
        )
    return results


def cmd_saved(args) -> None:
    fam = os_family()
    info(f"OS terdeteksi: {OS_HUMAN[fam]}")

    rows: list[tuple[str, str]] = []
    if fam == "windows":
        rows = _saved_windows("netsh")
    elif fam == "darwin":
        rows = _saved_macos()
    else:
        rows = _saved_linux()
        if not rows and fam == "wsl" and has("netsh.exe"):
            info("Fallback ke netsh.exe (Windows)...")
            rows = _saved_windows("netsh.exe")

    if not rows:
        warn("Tidak ada profil Wi-Fi tersimpan yang terbaca.")
        return

    mask = getattr(args, "mask", False)
    print(f"\n{'SSID':<32} {'PASSWORD'}")
    print("-" * 64)
    for ssid, pw in rows:
        shown = (pw[:2] + "*" * max(4, len(pw) - 2)) if (mask and not pw.startswith("(")) else pw
        print(f"{ssid:<32} {shown}")

    out_path = getattr(args, "json", None)
    if out_path:
        data = [{"ssid": s, "password": p} for s, p in rows]
        Path(out_path).write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
        ok(f"Disimpan ke {out_path}")


# ─────────────────────────────────────────────────────────────
# 2. SCAN PARSERS (FIXED & UPGRADED)
# ─────────────────────────────────────────────────────────────
def parse_nmcli_scan(stdout: str) -> list[Network]:
    """Parse `nmcli -t -f ACTIVE,SSID,BSSID,CHAN,SIGNAL,SECURITY dev wifi` safely."""
    rows: list[Network] = []
    for line in stdout.strip().splitlines():
        if not line.strip():
            continue
        parts = split_nmcli_line(line)
        if len(parts) < 6:
            continue
        active = parts[0].strip().lower() == "yes"
        ssid = parts[1].strip() or "<hidden>"
        bssid = parts[2].strip().lower()
        try:
            chan = int(parts[3].strip())
        except ValueError:
            chan = 0
        try:
            sig = int(parts[4].strip())
        except ValueError:
            sig = 0
        sec_raw = parts[5].strip() or "--"
        sec_label, risk, _ = classify_security(sec_raw)
        rows.append(
            Network(
                ssid=ssid,
                bssid=bssid,
                channel=chan,
                band=channel_to_band(chan),
                signal=sig,
                rssi=percent_to_rssi(sig),
                security=sec_raw if sec_raw != "--" else sec_label,
                risk=risk,
                vendor=lookup_vendor(bssid),
                active=active,
            )
        )
    return rows


def parse_netsh_scan(stdout: str) -> list[Network]:
    """Parse Windows `netsh wlan show networks mode=bssid` (EN & ID locales)."""
    rows: list[Network] = []
    cur_ssid: Optional[str] = None
    ssid_auth = "--"
    cur_bssid: Optional[str] = None
    cur_chan = 0
    cur_sig = 0

    def flush():
        nonlocal cur_bssid, cur_chan, cur_sig
        if cur_bssid:
            sec_label, risk, _ = classify_security(ssid_auth)
            rows.append(
                Network(
                    ssid=cur_ssid or "<hidden>",
                    bssid=cur_bssid,
                    channel=cur_chan,
                    band=channel_to_band(cur_chan),
                    signal=cur_sig,
                    rssi=percent_to_rssi(cur_sig),
                    security=ssid_auth if ssid_auth != "--" else sec_label,
                    risk=risk,
                    vendor=lookup_vendor(cur_bssid),
                    active=False,
                )
            )
            cur_bssid, cur_chan, cur_sig = None, 0, 0

    for line in stdout.splitlines():
        m = re.match(r"\s*SSID\s+\d+\s*:\s*(.*)", line)
        if m:
            flush()
            cur_ssid = m.group(1).strip() or "<hidden>"
            ssid_auth = "--"
            continue
        m = re.match(r"\s*(?:Authentication|Autentikasi)\s*:\s*(.*)", line, re.I)
        if m:
            ssid_auth = m.group(1).strip() or "--"
            continue
        m = re.match(r"\s*BSSID\s+\d+\s*:\s*([0-9a-fA-F:]{17})", line)
        if m:
            flush()
            cur_bssid = m.group(1).lower()
            continue
        m = re.match(r"\s*(?:Signal|Sinyal)\s*:\s*(\d+)%", line, re.I)
        if m:
            cur_sig = int(m.group(1))
            continue
        m = re.match(r"\s*(?:Channel|Kanal)\s*:\s*(\d+)", line, re.I)
        if m:
            cur_chan = int(m.group(1))
            continue
    flush()
    return rows


def parse_airport_scan(stdout: str) -> list[Network]:
    rows: list[Network] = []
    for line in stdout.splitlines()[1:]:
        if not line.strip():
            continue
        m = re.search(r"([0-9a-fA-F:]{17})", line)
        if not m:
            continue
        bssid = m.group(1).lower()
        ssid = line[: m.start()].strip() or "<hidden>"
        rest = line[m.end() :].split()
        rssi = -70
        chan = 0
        if rest and re.fullmatch(r"-\d+", rest[0]):
            rssi = int(rest[0])
        if len(rest) > 1:
            cm = re.match(r"(\d+)", rest[1])
            if cm:
                chan = int(cm.group(1))
        sec_raw = " ".join(rest[4:]) if len(rest) > 4 else "--"
        sec_label, risk, _ = classify_security(sec_raw)
        rows.append(
            Network(
                ssid=ssid,
                bssid=bssid,
                channel=chan,
                band=channel_to_band(chan),
                signal=rssi_to_percent(rssi),
                rssi=rssi,
                security=sec_raw if sec_raw != "--" else sec_label,
                risk=risk,
                vendor=lookup_vendor(bssid),
                active=False,
            )
        )
    return rows


def _scan_macos_profiler() -> list[Network]:
    """Fallback for macOS Sonoma 14.4+ where `airport` binary was removed."""
    r = run(["system_profiler", "SPAirPortDataType"], timeout=30)
    if not r or not r.stdout:
        return []
    rows: list[Network] = []
    in_other = False
    cur_ssid: Optional[str] = None
    cur_sec = "--"
    cur_chan = 0
    cur_rssi = -70

    def flush():
        nonlocal cur_ssid, cur_sec, cur_chan, cur_rssi
        if cur_ssid:
            _, risk, _ = classify_security(cur_sec)
            rows.append(
                Network(
                    ssid=cur_ssid,
                    bssid="00:00:00:00:00:00",
                    channel=cur_chan,
                    band=channel_to_band(cur_chan),
                    signal=rssi_to_percent(cur_rssi),
                    rssi=cur_rssi,
                    security=cur_sec,
                    risk=risk,
                    vendor="Unknown",
                    active=False,
                )
            )
            cur_ssid, cur_sec, cur_chan, cur_rssi = None, "--", 0, -70

    for line in r.stdout.splitlines():
        if "Other Local Wi-Fi Networks:" in line:
            in_other = True
            continue
        if not in_other:
            continue
        m_ssid = re.match(r"^\s{12}([^:]+):\s*$", line)
        if m_ssid:
            flush()
            cur_ssid = m_ssid.group(1).strip()
            continue
        if cur_ssid:
            if "Security:" in line:
                cur_sec = line.split(":", 1)[1].strip()
            elif "Channel:" in line:
                cm = re.search(r"(\d+)", line.split(":", 1)[1])
                if cm:
                    cur_chan = int(cm.group(1))
            elif "Signal / Noise:" in line:
                rm = re.search(r"(-\d+)\s*dBm", line)
                if rm:
                    cur_rssi = int(rm.group(1))
    flush()
    return rows


def _scan_termux() -> list[Network]:
    if not has("termux-wifi-scaninfo"):
        return []
    r = run(["termux-wifi-scaninfo"], timeout=20)
    if not r or not r.stdout.strip():
        return []
    try:
        items = json.loads(r.stdout)
    except Exception:
        return []
    rows: list[Network] = []
    for it in items:
        bssid = str(it.get("bssid", "")).lower()
        ssid = str(it.get("ssid", "")).strip() or "<hidden>"
        rssi = int(it.get("rssi", -75))
        freq = int(it.get("frequency_mhz", 2412))
        if 2412 <= freq <= 2484:
            chan = 14 if freq == 2484 else (freq - 2407) // 5
        elif 5000 <= freq <= 5900:
            chan = (freq - 5000) // 5
        else:
            chan = 0
        cap = str(it.get("capabilities", "--"))
        _, risk, _ = classify_security(cap)
        rows.append(
            Network(
                ssid=ssid,
                bssid=bssid,
                channel=chan,
                band=channel_to_band(chan),
                signal=rssi_to_percent(rssi),
                rssi=rssi,
                security=cap,
                risk=risk,
                vendor=lookup_vendor(bssid),
                active=False,
            )
        )
    return rows


def scan_networks() -> list[Network]:
    fam = os_family()
    if fam == "windows":
        r = run(["netsh", "wlan", "show", "networks", "mode=bssid"])
        return parse_netsh_scan(r.stdout) if r and r.stdout else []
    if fam == "darwin":
        if Path(AIRPORT).exists():
            r = run([AIRPORT, "-s"])
            if r and r.stdout.strip():
                return parse_airport_scan(r.stdout)
        return _scan_macos_profiler()
    if fam == "termux":
        return _scan_termux()

    # Linux / WSL
    if has("nmcli"):
        r = run(
            [
                "nmcli",
                "-t",
                "-f",
                "ACTIVE,SSID,BSSID,CHAN,SIGNAL,SECURITY",
                "dev",
                "wifi",
                "list",
                "--rescan",
                "yes",
            ]
        )
        if r and r.stdout.strip():
            return parse_nmcli_scan(r.stdout)
    if fam == "wsl" and has("netsh.exe"):
        info("nmcli tidak tersedia — fallback ke netsh.exe...")
        r = run(["netsh.exe", "wlan", "show", "networks", "mode=bssid"])
        return parse_netsh_scan(r.stdout) if r and r.stdout else []
    return []


def _risk_badge(risk: str) -> str:
    if risk == "CRITICAL":
        return f"{c(C.R)}{c(C.BOLD)}CRIT{c(C.D)}"
    if risk == "HIGH":
        return f"{c(C.R)}HIGH{c(C.D)}"
    if risk == "MEDIUM":
        return f"{c(C.Y)}MED {c(C.D)}"
    return f"{c(C.G)}LOW {c(C.D)}"


def cmd_scan(args) -> None:
    fam = os_family()
    info(f"OS terdeteksi: {OS_HUMAN[fam]}")
    info("Scanning jaringan sekitar...")

    nets = scan_networks()
    if not nets:
        warn("Tidak ada jaringan terdeteksi.")
        return

    # Filters
    band_filter = getattr(args, "band", None)
    if band_filter:
        target_band = f"{band_filter}GHz" if not band_filter.endswith("GHz") else band_filter
        nets = [n for n in nets if n.band.lower() == target_band.lower()]
    if getattr(args, "weak", False):
        nets = [n for n in nets if n.risk in ("CRITICAL", "HIGH")]

    # Sort
    sort_by = getattr(args, "sort", "signal")
    if sort_by == "signal":
        nets.sort(key=lambda n: n.signal, reverse=True)
    elif sort_by == "channel":
        nets.sort(key=lambda n: (n.channel, -n.signal))
    elif sort_by == "ssid":
        nets.sort(key=lambda n: n.ssid.lower())
    elif sort_by == "risk":
        order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
        nets.sort(key=lambda n: (order.get(n.risk, 9), -n.signal))

    if not nets:
        warn("Tidak ada jaringan yang cocok dengan filter.")
        return

    print(
        f"\n{'':2} {'SSID':<22} {'BSSID':<18} {'CH':<4} {'BAND':<6} "
        f"{'SIG':<10} {'RISK':<5} {'SECURITY':<14} {'VENDOR'}"
    )
    print("-" * 102)
    for n in nets:
        mark = f"{c(C.G)}*{c(C.D)}" if n.active else " "
        ssid_s = (n.ssid[:21] + "…") if len(n.ssid) > 22 else n.ssid
        sig_s = f"{signal_bars(n.signal)} {n.signal:>3}%"
        sec_s = (n.security[:13] + "…") if len(n.security) > 14 else n.security
        print(
            f"{mark}  {ssid_s:<22} {n.bssid:<18} {n.channel:<4} {n.band:<6} "
            f"{sig_s:<10} {_risk_badge(n.risk)}  {sec_s:<14} {n.vendor}"
        )

    print(f"\n{c(C.B)}Ringkasan:{c(C.D)} {len(nets)} AP terdeteksi | "
          f"CRIT/HIGH: {sum(1 for n in nets if n.risk in ('CRITICAL', 'HIGH'))} | "
          f"2.4GHz: {sum(1 for n in nets if n.band == '2.4GHz')} | "
          f"5GHz: {sum(1 for n in nets if n.band == '5GHz')}")

    if getattr(args, "json", None):
        Path(args.json).write_text(
            json.dumps([asdict(n) for n in nets], indent=2, ensure_ascii=False),
            encoding="utf-8",
        )
        ok(f"Export JSON: {args.json}")
    if getattr(args, "csv", None):
        with open(args.csv, "w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=list(asdict(nets[0]).keys()))
            w.writeheader()
            for n in nets:
                w.writerow(asdict(n))
        ok(f"Export CSV: {args.csv}")


# ─────────────────────────────────────────────────────────────
# 3. CHANNEL & SPECTRUM ANALYZER
# ─────────────────────────────────────────────────────────────
def analyze_channels(nets: list[Network]) -> dict:
    """Compute 2.4GHz & 5GHz channel congestion and recommend cleanest channels."""
    # 2.4GHz non-overlapping channels: 1, 6, 11 (each overlaps +/-2 channels)
    ch24_scores: dict[int, float] = {ch: 0.0 for ch in range(1, 14)}
    ch24_counts: dict[int, int] = defaultdict(int)
    ch5_scores: dict[int, float] = defaultdict(float)
    ch5_counts: dict[int, int] = defaultdict(int)

    for n in nets:
        weight = max(0.15, n.signal / 100.0)
        if 1 <= n.channel <= 13:
            ch24_counts[n.channel] += 1
            for ch in range(1, 14):
                dist = abs(ch - n.channel)
                if dist == 0:
                    ch24_scores[ch] += weight * 1.0
                elif dist == 1:
                    ch24_scores[ch] += weight * 0.7
                elif dist == 2:
                    ch24_scores[ch] += weight * 0.4
                elif dist == 3:
                    ch24_scores[ch] += weight * 0.15
        elif n.channel >= 36:
            ch5_counts[n.channel] += 1
            ch5_scores[n.channel] += weight

    best_24 = min([1, 6, 11], key=lambda ch: (ch24_scores[ch], ch24_counts[ch]))
    common_5g = [36, 40, 44, 48, 149, 153, 157, 161]
    best_5 = min(common_5g, key=lambda ch: (ch5_scores.get(ch, 0.0), ch5_counts.get(ch, 0)))

    return {
        "ch24_counts": dict(ch24_counts),
        "ch24_scores": {k: round(v, 2) for k, v in ch24_scores.items()},
        "best_24": best_24,
        "ch5_counts": dict(ch5_counts),
        "ch5_scores": {k: round(v, 2) for k, v in ch5_scores.items()},
        "best_5": best_5,
    }


def cmd_analyze(_args) -> None:
    info("Memindai spektrum kanal Wi-Fi...")
    nets = scan_networks()
    if not nets:
        warn("Tidak ada jaringan terdeteksi untuk dianalisis.")
        return

    res = analyze_channels(nets)
    head("\nAnalisis Kepadatan Kanal 2.4 GHz (termasuk interferensi kanal berdekatan):")
    max_s = max(res["ch24_scores"].values()) or 1.0
    for ch in range(1, 14):
        sc = res["ch24_scores"][ch]
        cnt = res["ch24_counts"].get(ch, 0)
        bar_len = int((sc / max_s) * 28) if sc > 0 else 0
        bar = ("█" * bar_len) if bar_len else "·"
        col = C.G if sc < 1.0 else (C.Y if sc < 2.5 else C.R)
        tag = f"  {c(C.G)}<-- REKOMENDASI{c(C.D)}" if ch == res["best_24"] else ""
        non_ov = "*" if ch in (1, 6, 11) else " "
        print(f"  CH {ch:>2}{non_ov} | {c(col)}{bar:<28}{c(C.D)} | AP: {cnt:>2} | Load: {sc:>4.2f}{tag}")

    head("\nAnalisis Kanal 5 GHz:")
    common_5g = [36, 40, 44, 48, 149, 153, 157, 161]
    for ch in common_5g:
        cnt = res["ch5_counts"].get(ch, 0)
        sc = res["ch5_scores"].get(ch, 0.0)
        tag = f"  {c(C.G)}<-- REKOMENDASI{c(C.D)}" if ch == res["best_5"] else ""
        print(f"  CH {ch:>3} | AP: {cnt:>2} | Load: {sc:>4.2f}{tag}")

    print()
    ok(f"Kanal 2.4 GHz paling bersih (non-overlapping): Channel {res['best_24']}")
    ok(f"Kanal 5 GHz paling bersih                    : Channel {res['best_5']}")


# ─────────────────────────────────────────────────────────────
# 4. LAN DEVICE DISCOVERY (ARP / NEIGHBOR TABLE)
# ─────────────────────────────────────────────────────────────
def discover_devices() -> list[dict]:
    fam = os_family()
    devices: list[dict] = []
    seen: set[str] = set()

    if fam in ("linux", "wsl", "termux") and has("ip"):
        r = run(["ip", "neigh", "show"])
        if r and r.stdout:
            for line in r.stdout.splitlines():
                m = re.match(r"^(\d+\.\d+\.\d+\.\d+)\s+dev\s+\S+\s+lladdr\s+([0-9a-fA-F:]{17})\s+(\S+)", line)
                if m:
                    ip, mac, state = m.group(1), m.group(2).lower(), m.group(3)
                    if ip not in seen:
                        seen.add(ip)
                        devices.append(
                            {
                                "ip": ip,
                                "mac": mac,
                                "vendor": lookup_vendor(mac),
                                "state": state,
                            }
                        )
    if not devices and has("arp"):
        r = run(["arp", "-a"])
        if r and r.stdout:
            for line in r.stdout.splitlines():
                m_ip = re.search(r"(\d+\.\d+\.\d+\.\d+)", line)
                m_mac = re.search(r"([0-9a-fA-F]{1,2}[:-]){5}[0-9a-fA-F]{1,2}", line)
                if m_ip and m_mac:
                    ip = m_ip.group(1)
                    mac = ":".join(p.zfill(2) for p in m_mac.group(0).replace("-", ":").lower().split(":"))
                    if mac in ("ff:ff:ff:ff:ff:ff", "00:00:00:00:00:00") or ip.startswith("224.") or ip.startswith("239."):
                        continue
                    if ip not in seen:
                        seen.add(ip)
                        devices.append(
                            {
                                "ip": ip,
                                "mac": mac,
                                "vendor": lookup_vendor(mac),
                                "state": "ARP",
                            }
                        )
    return sorted(devices, key=lambda d: [int(x) for x in d["ip"].split(".")])


def cmd_devices(args) -> None:
    info("Membaca tabel perangkat aktif di jaringan lokal (ARP/Neighbor)...")
    devs = discover_devices()
    if not devs:
        warn("Tidak ada perangkat lain terdeteksi di ARP cache.")
        return

    print(f"\n{'IP ADDRESS':<18} {'MAC ADDRESS':<20} {'STATE':<12} {'VENDOR'}")
    print("-" * 72)
    for d in devs:
        print(f"{d['ip']:<18} {d['mac']:<20} {d['state']:<12} {d['vendor']}")
    print(f"\n{c(C.B)}Total perangkat terdeteksi:{c(C.D)} {len(devs)}")

    if getattr(args, "json", None):
        Path(args.json).write_text(json.dumps(devs, indent=2), encoding="utf-8")
        ok(f"Export JSON: {args.json}")
