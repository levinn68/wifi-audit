#!/usr/bin/env python3
"""
wifi-audit v1.1 — terminal toolkit audit Wi-Fi, cross-platform.

Didukung:
  - Linux   (nmcli / iw / airmon-ng / aircrack-ng)
  - macOS   (networksetup / security / airport)
  - Windows (netsh wlan) — mode 'saved' & 'scan' jalan tanpa WSL
  - WSL     (tools Linux + fallback netsh.exe ke Windows)

Zero dependency: hanya Python standard library. Tidak perlu pip install.

Gunakan hanya pada jaringan yang kamu miliki atau punya izin eksplisit.
"""

from __future__ import annotations

import argparse
import os
import platform
import re
import shutil
import subprocess
import sys
from pathlib import Path

VERSION = "1.1.0"

AIRPORT = ("/System/Library/PrivateFrameworks/Apple80211.framework"
           "/Versions/Current/Resources/airport")

WORDLIST_CANDIDATES = [
    "/usr/share/wordlists/rockyou.txt",
    "/usr/local/share/wordlists/rockyou.txt",
    "/opt/homebrew/share/wordlists/rockyou.txt",
    "rockyou.txt",
]


# ─────────────────────────────────────────────────────────────
# Warna & simbol (aman di semua terminal)
# ─────────────────────────────────────────────────────────────
class C:
    G = "\033[92m"
    Y = "\033[93m"
    R = "\033[91m"
    B = "\033[94m"
    M = "\033[96m"
    BOLD = "\033[1m"
    D = "\033[0m"


COLOR = True
UNICODE = True
OK_S = "✓"
NO_S = "✗"


def _enable_ansi_windows():
    """Aktifkan VT100 di console Windows 10+ supaya ANSI jalan."""
    if os.name != "nt":
        return
    try:
        import ctypes
        k32 = ctypes.windll.kernel32
        handle = k32.GetStdHandle(-11)
        mode = ctypes.c_ulong()
        if k32.GetConsoleMode(handle, ctypes.byref(mode)):
            k32.SetConsoleMode(handle, mode.value | 0x0004)
    except Exception:
        pass


def _supports_unicode() -> bool:
    enc = getattr(sys.stdout, "encoding", None) or "utf-8"
    try:
        "✓✗─━".encode(enc)
        return True
    except Exception:
        return False


def setup():
    global COLOR, UNICODE, OK_S, NO_S
    _enable_ansi_windows()
    if os.environ.get("NO_COLOR"):
        COLOR = False
    if not sys.stdout.isatty():
        COLOR = False
    UNICODE = _supports_unicode()
    if not UNICODE:
        OK_S, NO_S = "+", "x"


def _c(code: str) -> str:
    return code if COLOR else ""


def info(msg):
    print(f"{_c(C.B)}[*]{_c(C.D)} {msg}")


def ok(msg):
    print(f"{_c(C.G)}[{OK_S}]{_c(C.D)} {msg}")


def warn(msg):
    print(f"{_c(C.Y)}[!]{_c(C.D)} {msg}")


def err(msg):
    print(f"{_c(C.R)}[x]{_c(C.D)} {msg}")


def head(msg):
    print(f"{_c(C.M)}{_c(C.BOLD)}{msg}{_c(C.D)}")


# ─────────────────────────────────────────────────────────────
# Deteksi OS
# ─────────────────────────────────────────────────────────────
def os_family() -> str:
    """Kembalikan salah satu: windows | darwin | wsl | linux"""
    if os.name == "nt":
        return "windows"
    if platform.system().lower() == "darwin":
        return "darwin"
    rel = platform.release().lower()
    if ("microsoft" in rel or "wsl" in rel
            or os.environ.get("WSL_DISTRO_NAME")):
        return "wsl"
    return "linux"


OS_HUMAN = {
    "windows": "Windows",
    "darwin": "macOS",
    "wsl": "WSL (Linux di Windows)",
    "linux": "Linux",
}


# ─────────────────────────────────────────────────────────────
# Utilitas
# ─────────────────────────────────────────────────────────────
def run(cmd, capture=True, timeout=300):
    """Jalankan command. Anti-crash di Windows (errors=replace)."""
    if isinstance(cmd, str):
        cmd = cmd.split()
    try:
        return subprocess.run(
            cmd,
            capture_output=capture,
            text=True,
            errors="replace",
            timeout=timeout,
        )
    except FileNotFoundError:
        err(f"Tool tidak ditemukan: {cmd[0]}")
        return None
    except subprocess.TimeoutExpired:
        err("Timeout.")
        return None
    except Exception as e:  # pragma: no cover
        err(f"Gagal menjalankan {' '.join(cmd)}: {e}")
        return None


def has(cmd: str) -> bool:
    return shutil.which(cmd) is not None


def require_root():
    """Butuh root di Unix. Di Windows: cek admin via ctypes."""
    fam = os_family()
    if fam == "windows":
        try:
            import ctypes
            if not ctypes.windll.shell32.IsUserAnAdmin():
                warn("Disarankan jalankan PowerShell sebagai Administrator.")
        except Exception:
            pass
        return
    if hasattr(os, "geteuid") and os.geteuid() != 0:
        err("Butuh root. Jalankan ulang dengan: sudo wifi-audit ...")
        sys.exit(1)


def confirm(prompt: str) -> bool:
    return input(f"{_c(C.Y)}{prompt}{_c(C.D)} [y/N]: ").strip().lower() == "y"


def banner():
    if UNICODE:
        print(f"""
{_c(C.B)}╔══════════════════════════════════════════════════════════╗
║                  WIFI-AUDIT  v{VERSION}                    ║
║   cross-platform: Linux · macOS · Windows · WSL           ║
╚══════════════════════════════════════════════════════════╝{_c(C.D)}
""")
    else:
        print(f"""
{_c(C.B)}+------------------------------------------------------------+
|                  WIFI-AUDIT  v{VERSION}                    |
|   cross-platform: Linux - macOS - Windows - WSL            |
+------------------------------------------------------------+{_c(C.D)}
""")


# ─────────────────────────────────────────────────────────────
# 1. SAVED
# ─────────────────────────────────────────────────────────────
def _saved_windows(binary: str = "netsh"):
    r = run([binary, "wlan", "show", "profiles"])
    if not r or not r.stdout.strip():
        err("Gagal membaca profil Wi-Fi.")
        return
    profiles = []
    for line in r.stdout.splitlines():
        low = line.lower()
        if ("profile" in low or "profil" in low) and ":" in line:
            name = line.split(":", 1)[1].strip()
            if name:
                profiles.append(name)
    if not profiles:
        warn("Tidak ada profil Wi-Fi tersimpan.")
        return

    print(f"\n{'SSID':<30} {'PASSWORD'}")
    print("-" * 60)
    for ssid in profiles:
        p = run([binary, "wlan", "show", "profile", f"name={ssid}", "key=clear"])
        pw = "(tidak terbaca)"
        if p and p.stdout:
            for l in p.stdout.splitlines():
                if "key content" in l.lower() or "kunci konten" in l.lower():
                    val = l.split(":", 1)[-1].strip()
                    pw = val if val else "(open/kosong)"
                    break
        print(f"{ssid:<30} {pw}")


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


def _saved_macos():
    dev = _mac_wifi_device()
    info(f"Interface Wi-Fi: {dev}")
    r = run(["networksetup", "-listpreferredwirelessnetworks", dev])
    if not r or not r.stdout.strip():
        warn("Tidak bisa membaca daftar jaringan tersimpan.")
        return
    names = [l.strip() for l in r.stdout.splitlines()[1:] if l.strip()]
    if not names:
        warn("Tidak ada jaringan tersimpan.")
        return

    print(f"\n{'SSID':<30} {'PASSWORD'}")
    print("-" * 60)
    for name in names:
        p = run(["security", "find-generic-password", "-D", "AirPort", "-w", name])
        pw = p.stdout.strip() if p and p.stdout and p.stdout.strip() else "(tidak ditemukan / izin)"
        print(f"{name:<30} {pw}")


def _saved_linux() -> bool:
    if has("nmcli"):
        r = run(["nmcli", "-t", "-f", "NAME,TYPE", "connection", "show"])
        if r and r.stdout.strip():
            names = []
            for line in r.stdout.strip().splitlines():
                parts = line.split(":")
                if len(parts) >= 2 and "wireless" in parts[1]:
                    names.append(parts[0])
            if names:
                print(f"\n{'SSID':<30} {'PASSWORD'}")
                print("-" * 60)
                for n in names:
                    p = run(["nmcli", "-s", "-g", "wifi-sec.psk", "connection", "show", n])
                    pw = p.stdout.strip() if p and p.stdout else ""
                    print(f"{n:<30} {pw or '(tidak terbaca — coba sudo)'}")
                return True

    # Fallback: baca file NetworkManager
    d = Path("/etc/NetworkManager/system-connections")
    if not d.exists():
        return False
    rows = []
    for f in sorted(d.glob("*")):
        try:
            text = f.read_text(errors="replace")
        except PermissionError:
            warn("Butuh root untuk membaca /etc/NetworkManager/system-connections")
            return False
        except Exception:
            continue
        if "802-11-wireless" not in text and "wifi" not in text:
            continue
        ssid = re.search(r"^ssid=(.*)$", text, re.M)
        psk = re.search(r"^psk=(.*)$", text, re.M)
        rows.append((ssid.group(1).strip() if ssid else f.stem,
                     psk.group(1).strip() if psk else "(open/kosong)"))
    if not rows:
        return False
    print(f"\n{'SSID':<30} {'PASSWORD'}")
    print("-" * 60)
    for ssid, pw in rows:
        print(f"{ssid:<30} {pw}")
    return True


def cmd_saved(_args):
    fam = os_family()
    info(f"OS terdeteksi: {OS_HUMAN[fam]}")

    if fam == "windows":
        _saved_windows("netsh")
        return

    if fam == "darwin":
        _saved_macos()
        return

    # linux / wsl
    if _saved_linux():
        return

    # fallback terakhir: pakai netsh.exe dari WSL
    if fam == "wsl" and has("netsh.exe"):
        info("Fallback ke netsh.exe (Windows)…")
        _saved_windows("netsh.exe")
        return

    warn("Tidak bisa membaca password tersimpan di sistem ini.")


# ─────────────────────────────────────────────────────────────
# 2. SCAN
# ─────────────────────────────────────────────────────────────
def _scan_linux():
    if not has("nmcli"):
        return []
    r = run(["nmcli", "-t", "-f", "ACTIVE,SSID,BSSID,CHAN,SECURITY",
             "dev", "wifi", "--rescan", "yes"])
    if not r or not r.stdout.strip():
        return []
    rows = []
    for line in r.stdout.strip().splitlines():
        parts = line.split(":")
        if len(parts) < 5:
            continue
        active = parts[0] == "yes"
        sec = parts[-1] or "--"
        chan = parts[-2]
        bssid = parts[-3]
        ssid = ":".join(parts[1:-3])
        rows.append((ssid, bssid, chan, sec, active))
    return rows


def _scan_windows(binary: str = "netsh"):
    r = run([binary, "wlan", "show", "networks", "mode=bssid"])
    if not r or not r.stdout.strip():
        return []
    rows = []
    ssid = None
    cur_bssid, chan, sec = None, "", ""
    for line in r.stdout.splitlines():
        m = re.match(r"\s*SSID\s+\d+\s*:\s*(.*)", line)
        if m:
            if cur_bssid:
                rows.append((ssid or "<hidden>", cur_bssid, chan, sec or "--", False))
                cur_bssid = None
            ssid = m.group(1).strip()
            continue
        m = re.match(r"\s*BSSID\s+\d+\s*:\s*([0-9a-fA-F:]{17})", line)
        if m:
            if cur_bssid:
                rows.append((ssid or "<hidden>", cur_bssid, chan, sec or "--", False))
            cur_bssid, chan, sec = m.group(1).lower(), "", ""
            continue
        m = re.match(r"\s*(?:Channel|Kanal)\s*:\s*(\d+)", line)
        if m:
            chan = m.group(1)
            continue
        m = re.match(r"\s*(?:Authentication|Autentikasi)\s*:\s*(.*)", line)
        if m:
            sec = m.group(1).strip()
            continue
    if cur_bssid:
        rows.append((ssid or "<hidden>", cur_bssid, chan, sec or "--", False))
    return rows


def _scan_macos():
    if not Path(AIRPORT).exists():
        return []
    r = run([AIRPORT, "-s"])
    if not r or not r.stdout.strip():
        return []
    rows = []
    for line in r.stdout.splitlines()[1:]:
        if not line.strip():
            continue
        m = re.search(r"([0-9a-fA-F:]{17})", line)
        if not m:
            continue
        bssid = m.group(1).lower()
        ssid = line[:m.start()].strip()
        rest = line[m.end():].split()
        chan = ""
        for tok in rest:
            if re.fullmatch(r"\d+", tok):
                chan = tok
                break
        sec = " ".join(rest[3:]) if len(rest) > 3 else "--"
        rows.append((ssid, bssid, chan, sec or "--", False))
    return rows


def _print_scan(rows):
    if not rows:
        warn("Tidak ada jaringan terdeteksi.")
        return
    print(f"\n{'':2} {'SSID':<24} {'BSSID':<20} {'CH':<4} {'SECURITY'}")
    print("-" * 72)
    for ssid, bssid, chan, sec, active in rows:
        mark = f"{_c(C.G)}*{_c(C.D)}" if active else " "
        if "WPA3" in sec.upper() or "SAE" in sec.upper():
            sec_col = f"{_c(C.R)}{sec}{_c(C.D)}"
        elif "WPA" in sec.upper():
            sec_col = f"{_c(C.Y)}{sec}{_c(C.D)}"
        else:
            sec_col = sec
        print(f"{mark}  {ssid:<24} {bssid:<20} {chan:<4} {sec_col}")
    print(f"\n{_c(C.B)}Catatan:{_c(C.D)}")
    print("  WPA/WPA2  -> bisa diaudit offline (handshake + wordlist)")
    print("  WPS       -> bisa diaudit PIN (jika WPS aktif di router)")
    print("  WPA3-SAE  -> sulit di-brute offline")


def cmd_scan(_args):
    fam = os_family()
    info(f"OS terdeteksi: {OS_HUMAN[fam]}")
    info("Scanning jaringan...")

    rows = []
    if fam == "windows":
        rows = _scan_windows("netsh")
    elif fam == "darwin":
        rows = _scan_macos()
    else:
        rows = _scan_linux()
        if not rows and fam == "wsl" and has("netsh.exe"):
            info("nmcli tidak tersedia — fallback ke netsh.exe…")
            rows = _scan_windows("netsh.exe")

    _print_scan(rows)


# ─────────────────────────────────────────────────────────────
# 3. CHECK
# ─────────────────────────────────────────────────────────────
def cmd_check(_args):
    fam = os_family()
    head(f"Sistem: {OS_HUMAN[fam]}  |  Python {platform.python_version()}  |  "
         f"wifi-audit v{VERSION}")

    if fam == "windows":
        tools = ["netsh"]
        extra = {"aircrack-ng": "opsional (butuh WSL untuk monitor mode)"}
    elif fam == "darwin":
        tools = ["networksetup", "security"]
        extra = {"airport": f"{AIRPORT}", "aircrack-ng": "opsional (brew install aircrack-ng)"}
    else:
        tools = ["nmcli", "iw", "airodump-ng", "aireplay-ng",
                 "aircrack-ng", "reaver", "wash"]
        extra = {"bully": "opsional"}

    info("Dependensi:")
    for t in tools:
        print(f"    {OK_S if has(t) else NO_S} {t}")
    for t, note in extra.items():
        state = OK_S if has(t) else NO_S
        print(f"    {state} {t}  {_c(C.Y)}({note}){_c(C.D)}")

    print()
    info("Interface Wi-Fi:")
    if fam == "windows":
        r = run(["netsh", "wlan", "show", "interfaces"])
        print(r.stdout.strip() if r and r.stdout.strip() else "    (tidak terbaca)")
    elif fam == "darwin":
        r = run(["networksetup", "-listallhardwareports"])
        print(r.stdout.strip() if r and r.stdout.strip() else "    (tidak terbaca)")
    else:
        r = run(["iw", "dev"])
        if r and r.stdout.strip():
            print(r.stdout.strip())
        else:
            warn("iw tidak tersedia / tidak ada interface.")

    if fam in ("linux", "wsl"):
        print()
        info("Dukungan monitor mode:")
        r = run(["iw", "list"])
        if r and r.stdout:
            if "monitor" in r.stdout.lower():
                ok("Kartu mendukung monitor mode")
            else:
                warn("'monitor' tidak terdeteksi — kemungkinan tidak support")
        else:
            warn("gagal membaca 'iw list'")
    elif fam == "windows":
        print()
        info("Catatan: monitor mode / packet injection di Windows butuh WSL atau "
             "adapter khusus. Mode 'saved' & 'scan' tetap jalan native.")


# ─────────────────────────────────────────────────────────────
# 4. WPS
# ─────────────────────────────────────────────────────────────
def cmd_wps(args):
    require_root()

    tool = "reaver" if has("reaver") else ("bully" if has("bully") else None)
    if not tool:
        err("Perlu reaver/bully.")
        if os_family() == "windows":
            print("    Windows: jalankan lewat WSL, atau pakai mode 'saved'/'scan'.")
        else:
            print("    Install: sudo apt install reaver")
        return

    info(f"Tool       : {tool}")
    info(f"Target     : {args.target}")
    info(f"Interface  : {args.interface}")
    if args.channel:
        info(f"Channel    : {args.channel}")
    info(f"Mode       : {'PIXIE DUST' if args.pixie else 'normal PIN brute'}")

    if not confirm("Lanjutkan audit WPS?"):
        warn("Dibatalkan.")
        return

    cmd = [tool, "-i", args.interface, "-b", args.target, "-vv"]
    if args.channel:
        cmd += ["-c", args.channel]
    if args.pixie:
        cmd += ["-S", "-p", "00000000"]
    if args.timeout:
        cmd += ["-t", str(args.timeout)]

    print()
    run(cmd, capture=False)
    if run is None:
        pass


# ─────────────────────────────────────────────────────────────
# 5. HANDSHAKE
# ─────────────────────────────────────────────────────────────
def cmd_handshake(args):
    require_root()

    if not has("airodump-ng"):
        err("Perlu aircrack-ng (airodump-ng).")
        if os_family() == "windows":
            print("    Windows: pakai WSL — sudo apt install aircrack-ng")
        else:
            print("    Install: sudo apt install aircrack-ng")
        return

    mon = args.interface if args.interface.endswith("mon") else args.interface + "mon"

    print(f"""
{_c(C.B)}Alur lengkap:{_c(C.D)}
  1. sudo airmon-ng start {args.interface}
  2. airodump-ng -c {args.channel} --bssid {args.target} -w {args.output} {mon}
  3. (terminal lain) sudo aireplay-ng -0 5 -a {args.target} -c <CLIENT_MAC> {mon}
  4. Tunggu baris {_c(C.Y)}WPA handshake{_c(C.D)} muncul, lalu Ctrl+C
  5. wifi-audit crack --cap {args.output}-01.cap --wordlist rockyou.txt
""")

    if confirm("Jalankan airodump-ng sekarang?"):
        run(["airodump-ng", "-c", args.channel, "--bssid", args.target,
             "-w", args.output, mon], capture=False)


# ─────────────────────────────────────────────────────────────
# 6. CRACK
# ─────────────────────────────────────────────────────────────
def _find_wordlist(given: str | None) -> Path | None:
    if given:
        p = Path(given).expanduser()
        return p if p.exists() else None
    for cand in WORDLIST_CANDIDATES:
        p = Path(cand).expanduser()
        if p.exists():
            return p
    return None


def cmd_crack(args):
    if not has("aircrack-ng"):
        err("Perlu aircrack-ng.")
        if os_family() == "windows":
            print("    Windows: pakai WSL — sudo apt install aircrack-ng")
        elif os_family() == "darwin":
            print("    macOS: brew install aircrack-ng")
        else:
            print("    Install: sudo apt install aircrack-ng")
        return

    cap = Path(args.cap).expanduser()
    if not cap.exists():
        err(f"File .cap tidak ditemukan: {cap}")
        return

    wl = _find_wordlist(args.wordlist)
    if wl is None:
        err("Wordlist tidak ditemukan.")
        print("    Berikan path: --wordlist /path/rockyou.txt")
        print("    Linux : sudo apt install wordlists && gunzip /usr/share/wordlists/rockyou.txt.gz")
        print("    macOS : brew install aircrack-ng   (atau unduh rockyou.txt manual)")
        return

    info(f"Capture  : {cap}")
    info(f"Wordlist : {wl} ({wl.stat().st_size / 1_048_576:.1f} MB)")
    info("Mulai brute-force... (Ctrl+C untuk berhenti)")
    print()

    cmd = ["aircrack-ng", "-w", str(wl), str(cap)]
    if args.bssid:
        cmd += ["-b", args.bssid]
    run(cmd, capture=False)


# ─────────────────────────────────────────────────────────────
# MAIN
# ─────────────────────────────────────────────────────────────
def main():
    setup()
    banner()

    p = argparse.ArgumentParser(
        prog="wifi-audit",
        description="Toolkit audit Wi-Fi cross-platform (Linux/macOS/Windows/WSL).",
    )
    p.add_argument("--no-color", action="store_true", help="Matikan warna ANSI")
    p.add_argument("--version", action="version", version=f"wifi-audit {VERSION}")
    sub = p.add_subparsers(dest="cmd", required=True)

    sub.add_parser("saved", help="Baca password Wi-Fi tersimpan di OS sendiri")
    sub.add_parser("scan", help="Daftar jaringan + jenis enkripsi")
    sub.add_parser("check", help="Cek dependensi & hardware")

    w = sub.add_parser("wps", help="Audit WPS PIN")
    w.add_argument("--target", required=True, help="BSSID target (AA:BB:CC:DD:EE:FF)")
    w.add_argument("--interface", default="wlan0mon")
    w.add_argument("--channel", default="")
    w.add_argument("--pixie", action="store_true", help="Pixie Dust attack (lebih cepat)")
    w.add_argument("--timeout", type=int, default=0, help="Timeout per PIN (detik)")

    h = sub.add_parser("handshake", help="Tangkap WPA handshake")
    h.add_argument("--target", required=True, help="BSSID target")
    h.add_argument("--channel", required=True)
    h.add_argument("--interface", default="wlan0")
    h.add_argument("--output", default="capture")

    c = sub.add_parser("crack", help="Brute-force .cap dengan wordlist")
    c.add_argument("--cap", required=True)
    c.add_argument("--wordlist", default=None,
                   help="Opsional — auto-detect kalau tidak diisi")
    c.add_argument("--bssid", default="")

    args = p.parse_args()

    if getattr(args, "no_color", False):
        global COLOR
        COLOR = False

    handlers = {
        "saved": cmd_saved,
        "scan": cmd_scan,
        "check": cmd_check,
        "wps": cmd_wps,
        "handshake": cmd_handshake,
        "crack": cmd_crack,
    }
    handlers[args.cmd](args)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print(f"\n{_c(C.Y)}[!] Dibatalkan oleh user.{_c(C.D)}")
        sys.exit(0)
