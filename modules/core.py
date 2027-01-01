"""Core utilities: OS detection, terminal styling, command runner, OUI lookup, parsers."""

from __future__ import annotations

import ctypes
import os
import platform
import re
import shutil
import subprocess
import sys
from typing import Optional

VERSION = "2.0.0"

AIRPORT = (
    "/System/Library/PrivateFrameworks/Apple80211.framework"
    "/Versions/Current/Resources/airport"
)

WORDLIST_CANDIDATES = [
    "/usr/share/wordlists/rockyou.txt",
    "/usr/local/share/wordlists/rockyou.txt",
    "/opt/homebrew/share/wordlists/rockyou.txt",
    "/usr/share/seclists/Passwords/WiFi-WPA/probable-v2-wpa-top4800.txt",
    "rockyou.txt",
]


class C:
    G = "\033[92m"
    Y = "\033[93m"
    R = "\033[91m"
    B = "\033[94m"
    M = "\033[96m"
    W = "\033[97m"
    DIM = "\033[90m"
    BOLD = "\033[1m"
    D = "\033[0m"


COLOR = True
UNICODE = True
OK_S = "✓"
NO_S = "✗"


def _enable_ansi_windows() -> None:
    if os.name != "nt":
        return
    try:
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
        "✓✗─━▂▄▆█╔╗╚╝║".encode(enc)
        return True
    except Exception:
        return False


def setup(no_color: bool = False) -> None:
    global COLOR, UNICODE, OK_S, NO_S
    _enable_ansi_windows()
    COLOR = True
    if no_color or os.environ.get("NO_COLOR") or not sys.stdout.isatty():
        COLOR = False
    UNICODE = _supports_unicode()
    if not UNICODE:
        OK_S, NO_S = "+", "x"
    else:
        OK_S, NO_S = "✓", "✗"


def set_color(enabled: bool) -> None:
    global COLOR
    COLOR = enabled


def c(code: str) -> str:
    return code if COLOR else ""


def info(msg: str) -> None:
    print(f"{c(C.B)}[*]{c(C.D)} {msg}")


def ok(msg: str) -> None:
    print(f"{c(C.G)}[{OK_S}]{c(C.D)} {msg}")


def warn(msg: str) -> None:
    print(f"{c(C.Y)}[!]{c(C.D)} {msg}")


def err(msg: str) -> None:
    print(f"{c(C.R)}[x]{c(C.D)} {msg}")


def head(msg: str) -> None:
    print(f"{c(C.M)}{c(C.BOLD)}{msg}{c(C.D)}")


def banner() -> None:
    if UNICODE:
        print(
            f"\n{c(C.B)}╔════════════════════════════════════════════════════════════╗\n"
            f"║                   WIFI-AUDIT  v{VERSION}                       ║\n"
            f"║   Linux · macOS · Windows · WSL · Termux  (zero-dep)      ║\n"
            f"╚════════════════════════════════════════════════════════════╝{c(C.D)}\n"
        )
    else:
        print(
            f"\n{c(C.B)}+------------------------------------------------------------+\n"
            f"|                   WIFI-AUDIT  v{VERSION}                       |\n"
            f"|   Linux - macOS - Windows - WSL - Termux  (zero-dep)       |\n"
            f"+------------------------------------------------------------+{c(C.D)}\n"
        )


def os_family() -> str:
    """Return one of: windows | darwin | wsl | termux | linux"""
    if os.name == "nt":
        return "windows"
    if platform.system().lower() == "darwin":
        return "darwin"
    if os.environ.get("TERMUX_VERSION") or os.path.isdir("/data/data/com.termux"):
        return "termux"
    rel = platform.release().lower()
    if "microsoft" in rel or "wsl" in rel or os.environ.get("WSL_DISTRO_NAME"):
        return "wsl"
    return "linux"


OS_HUMAN = {
    "windows": "Windows",
    "darwin": "macOS",
    "wsl": "WSL (Linux di Windows)",
    "termux": "Android (Termux)",
    "linux": "Linux",
}


def run(cmd, capture: bool = True, timeout: int = 300) -> Optional[subprocess.CompletedProcess]:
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
        err(f"Timeout menjalankan: {cmd[0]}")
        return None
    except Exception as e:
        err(f"Gagal menjalankan {' '.join(cmd)}: {e}")
        return None


def has(cmd: str) -> bool:
    return shutil.which(cmd) is not None


def require_root() -> None:
    fam = os_family()
    if fam == "windows":
        try:
            if not ctypes.windll.shell32.IsUserAnAdmin():
                warn("Disarankan jalankan PowerShell sebagai Administrator.")
        except Exception:
            pass
        return
    if hasattr(os, "geteuid") and os.geteuid() != 0:
        err("Butuh root. Jalankan ulang dengan: sudo wifi-audit ...")
        sys.exit(1)


def confirm(prompt: str, assume_yes: bool = False) -> bool:
    if assume_yes:
        return True
    try:
        return input(f"{c(C.Y)}{prompt}{c(C.D)} [y/N]: ").strip().lower() == "y"
    except EOFError:
        return False


def split_nmcli_line(line: str) -> list[str]:
    """Split `nmcli -t` output respecting backslash-escaped colons (\\:)."""
    parts: list[str] = []
    buf: list[str] = []
    esc = False
    for ch in line:
        if esc:
            buf.append(ch)
            esc = False
        elif ch == "\\":
            esc = True
        elif ch == ":":
            parts.append("".join(buf))
            buf = []
        else:
            buf.append(ch)
    parts.append("".join(buf))
    return parts


def rssi_to_percent(rssi: int) -> int:
    """Convert dBm (typically -100 to -30) into 0..100 percentage."""
    if rssi >= -30:
        return 100
    if rssi <= -100:
        return 0
    return max(0, min(100, int((rssi + 100) * 100 / 70)))


def percent_to_rssi(pct: int) -> int:
    """Approximate dBm from 0..100 percentage."""
    pct = max(0, min(100, pct))
    return int(-100 + (pct * 0.7))


def signal_bars(pct: int) -> str:
    if UNICODE:
        if pct >= 80:
            return f"{c(C.G)}▂▄▆█{c(C.D)}"
        if pct >= 60:
            return f"{c(C.G)}▂▄▆{c(C.DIM)}█{c(C.D)}"
        if pct >= 35:
            return f"{c(C.Y)}▂▄{c(C.DIM)}▆█{c(C.D)}"
        if pct > 0:
            return f"{c(C.R)}▂{c(C.DIM)}▄▆█{c(C.D)}"
        return f"{c(C.DIM)}▂▄▆█{c(C.D)}"
    filled = max(0, min(4, round(pct / 25)))
    return "#" * filled + "." * (4 - filled)


def channel_to_band(channel: int) -> str:
    if 1 <= channel <= 14:
        return "2.4GHz"
    if 32 <= channel <= 177:
        return "5GHz"
    if channel > 177:
        return "6GHz"
    return "?"


def classify_security(sec: str) -> tuple[str, str, int]:
    """Return (label, risk_level, score_penalty)."""
    s = (sec or "").upper().strip()
    if not s or s in ("--", "OPEN", "NONE", "TERBUKA"):
        return ("OPEN", "CRITICAL", 45)
    if "WEP" in s:
        return ("WEP", "CRITICAL", 45)
    if "WPA3" in s or "SAE" in s:
        if "WPA2" in s:
            return ("WPA2/WPA3", "LOW", 0)
        return ("WPA3-SAE", "LOW", 0)
    if "WPA2" in s or "RSN" in s:
        if "TKIP" in s:
            return ("WPA2-TKIP", "MEDIUM", 15)
        return ("WPA2", "MEDIUM", 5)
    if "WPA" in s:
        return ("WPA1", "HIGH", 30)
    return (sec or "UNKNOWN", "MEDIUM", 10)


def is_valid_mac(mac: str) -> bool:
    return bool(re.fullmatch(r"([0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}", mac.strip()))


# Compact built-in OUI database (top router, ISP modem, and client vendors in ID & global)
OUI_VENDORS: dict[str, str] = {
    "00:0C:29": "VMware",
    "00:1A:2B": "Ayecom",
    "00:1D:0F": "TP-Link",
    "00:23:CD": "TP-Link",
    "00:25:9C": "Cisco-Linksys",
    "00:26:5A": "D-Link",
    "00:50:56": "VMware",
    "04:95:E6": "Tenda",
    "04:D9:F5": "ASUS",
    "08:00:27": "VirtualBox",
    "0C:80:63": "TP-Link",
    "10:FE:ED": "TP-Link",
    "14:CC:20": "TP-Link",
    "18:D6:C7": "TP-Link",
    "1C:3B:F3": "TP-Link",
    "20:4E:7F": "Netgear",
    "24:5E:BE": "QNAP",
    "28:6C:07": "Xiaomi",
    "2C:F0:5D": "Micro-Star",
    "30:B5:C2": "TP-Link",
    "34:CE:00": "Xiaomi",
    "38:D5:47": "ASUS",
    "3C:52:82": "HP",
    "40:31:3C": "Xiaomi",
    "44:D9:E7": "Ubiquiti",
    "48:5B:39": "ASUS",
    "4C:5E:0C": "MikroTik",
    "50:C7:BF": "TP-Link",
    "54:04:A6": "ASUS",
    "58:D5:6E": "D-Link",
    "5C:E9:31": "TP-Link",
    "60:E3:27": "TP-Link",
    "64:66:B3": "TP-Link",
    "64:70:02": "TP-Link",
    "68:FF:7B": "TP-Link",
    "6C:3B:6B": "MikroTik",
    "70:4F:57": "TP-Link",
    "74:4D:28": "MikroTik",
    "74:83:C2": "Ubiquiti",
    "74:DA:38": "Edimax",
    "78:8A:20": "Ubiquiti",
    "7C:8B:CA": "TP-Link",
    "80:2A:A8": "Ubiquiti",
    "84:16:F9": "TP-Link",
    "88:C3:97": "Huawei",
    "8C:AB:8E": "Huawei",
    "90:F6:52": "TP-Link",
    "94:0C:6D": "TP-Link",
    "98:DA:C4": "TP-Link",
    "9C:21:6A": "TP-Link",
    "A0:F3:C1": "TP-Link",
    "A4:2B:B0": "TP-Link",
    "A8:5E:45": "ASUS",
    "AC:84:C6": "TP-Link",
    "B0:4E:26": "TP-Link",
    "B0:95:75": "TP-Link",
    "B4:B0:24": "TP-Link",
    "B8:27:EB": "Raspberry Pi",
    "BC:96:80": "Huawei",
    "C0:25:E9": "TP-Link",
    "C4:6E:1F": "TP-Link",
    "C8:3A:35": "Tenda",
    "CC:2D:E0": "MikroTik",
    "D0:76:E7": "TP-Link",
    "D4:6E:0E": "TP-Link",
    "D8:0D:17": "TP-Link",
    "DC:A6:32": "Raspberry Pi",
    "E0:05:C5": "TP-Link",
    "E4:5F:01": "Raspberry Pi",
    "E4:8D:8C": "MikroTik",
    "E8:48:B8": "TP-Link",
    "E8:94:F6": "TP-Link",
    "EC:08:6B": "TP-Link",
    "F0:9F:C2": "Ubiquiti",
    "F4:F2:6D": "TP-Link",
    "F8:1A:67": "TP-Link",
    "FC:EC:DA": "Ubiquiti",
    # Common Indonesian ISP ONT/Modem vendors (ZTE, FiberHome, Huawei, Ruijie, Totolink)
    "00:1E:10": "Huawei",
    "00:25:9E": "Huawei",
    "04:F9:38": "Huawei",
    "08:19:A6": "Huawei",
    "24:09:95": "Huawei",
    "48:46:FB": "Huawei",
    "54:89:98": "Huawei",
    "70:72:3C": "Huawei",
    "80:FB:06": "Huawei",
    "AC:E2:15": "Huawei",
    "D4:6A:A8": "Huawei",
    "F4:E3:FB": "Huawei",
    "00:19:C6": "ZTE",
    "00:22:93": "ZTE",
    "14:60:80": "ZTE",
    "20:89:86": "ZTE",
    "34:4B:50": "ZTE",
    "4C:16:F1": "ZTE",
    "54:22:F8": "ZTE",
    "68:1A:B2": "ZTE",
    "78:96:82": "ZTE",
    "84:74:2A": "ZTE",
    "9C:D2:4B": "ZTE",
    "B4:98:42": "ZTE",
    "CC:1A:FA": "ZTE",
    "DC:02:8E": "ZTE",
    "E0:C3:F3": "ZTE",
    "F4:B8:A7": "ZTE",
    "00:0A:C2": "FiberHome",
    "00:1A:A9": "FiberHome",
    "20:2B:C1": "FiberHome",
    "48:7A:DA": "FiberHome",
    "64:13:6C": "FiberHome",
    "88:E3:AB": "FiberHome",
    "A4:A1:C2": "FiberHome",
    "C8:50:E9": "FiberHome",
    "E8:65:D4": "FiberHome",
    "00:D0:F8": "Ruijie",
    "14:14:4B": "Ruijie",
    "58:69:6C": "Ruijie",
    "C8:3A:6B": "Totolink",
    "78:44:76": "Totolink",
    "F4:28:53": "Mercusys",
    "24:6F:28": "Espressif (IoT)",
    "30:AE:A4": "Espressif (IoT)",
    "A4:CF:12": "Espressif (IoT)",
    "AC:67:B2": "Espressif (IoT)",
    "00:1C:B3": "Apple",
    "3C:15:C2": "Apple",
    "A4:83:E7": "Apple",
    "F0:18:98": "Apple",
    "00:12:47": "Samsung",
    "34:23:BA": "Samsung",
    "88:32:9B": "Samsung",
    "BC:14:85": "Samsung",
    "00:1B:21": "Intel",
    "3C:A9:F4": "Intel",
    "80:86:F2": "Intel",
    "00:E0:4C": "Realtek",
}


def lookup_vendor(mac: str) -> str:
    if not mac:
        return "Unknown"
    norm = mac.upper().replace("-", ":")
    parts = norm.split(":")
    if len(parts) < 3:
        return "Unknown"
    prefix = ":".join(parts[:3])
    if prefix in OUI_VENDORS:
        return OUI_VENDORS[prefix]
    try:
        first_byte = int(parts[0], 16)
        if first_byte & 0x02:
            return "Randomized MAC"
    except ValueError:
        pass
    return "Unknown"
