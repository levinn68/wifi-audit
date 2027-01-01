#!/usr/bin/env python3
"""
wifi-audit v2.0 — cross-platform Wi-Fi security & diagnostics toolkit.

Didukung:
  - Linux   (nmcli / iw / airmon-ng / aircrack-ng / hcxdumptool / hashcat)
  - macOS   (networksetup / security / airport / system_profiler)
  - Windows (netsh wlan / ipconfig / ping / arp)
  - WSL     (tools Linux + fallback netsh.exe ke Windows)
  - Termux  (termux-wifi-scaninfo / ip / ping)

Zero dependency: hanya Python standard library. Tidak perlu pip install.
Gunakan hanya pada jaringan yang kamu miliki atau punya izin eksplisit.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

# Support running via symlink (e.g. /usr/local/bin/wifi-audit -> repo/wifi_audit.py)
_ROOT = Path(__file__).resolve().parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from modules.core import C, VERSION, banner, c, set_color, setup
from modules.diagnostics import cmd_check, cmd_diag
from modules.offensive import cmd_crack, cmd_handshake, cmd_monitor, cmd_wps
from modules.reporter import cmd_audit
from modules.scanner import cmd_analyze, cmd_devices, cmd_saved, cmd_scan


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="wifi-audit",
        description="Toolkit audit keamanan & diagnostik Wi-Fi cross-platform (zero dependency).",
    )
    p.add_argument("--no-color", action="store_true", help="Matikan warna ANSI")
    p.add_argument("--no-banner", action="store_true", help="Sembunyikan banner ASCII")
    p.add_argument("--version", action="version", version=f"wifi-audit {VERSION}")
    sub = p.add_subparsers(dest="cmd", required=True)

    # 1. check
    sub.add_parser("check", help="Cek dependensi, gateway, interface & monitor mode")

    # 2. saved
    s_saved = sub.add_parser("saved", help="Baca password Wi-Fi tersimpan di OS sendiri")
    s_saved.add_argument("--mask", action="store_true", help="Sensor sebagian password di layar")
    s_saved.add_argument("--json", metavar="FILE", help="Export hasil ke JSON")

    # 3. scan
    s_scan = sub.add_parser("scan", help="Scan jaringan + sinyal, band, vendor & risk score")
    s_scan.add_argument("--band", choices=["2.4", "5", "6"], help="Filter band frekuensi")
    s_scan.add_argument("--weak", action="store_true", help="Tampilkan hanya AP berisiko CRIT/HIGH")
    s_scan.add_argument(
        "--sort",
        choices=["signal", "channel", "ssid", "risk"],
        default="signal",
        help="Urutkan hasil (default: signal)",
    )
    s_scan.add_argument("--json", metavar="FILE", help="Export hasil ke JSON")
    s_scan.add_argument("--csv", metavar="FILE", help="Export hasil ke CSV")

    # 4. analyze
    sub.add_parser("analyze", help="Analisis kepadatan kanal 2.4/5 GHz & rekomendasi kanal terbaik")

    # 5. diag
    s_diag = sub.add_parser("diag", help="Diagnostik lag: gateway/WAN ping, jitter, packet loss & DNS")
    s_diag.add_argument("--count", type=int, default=5, help="Jumlah paket ping (default: 5)")
    s_diag.add_argument("--json", metavar="FILE", help="Export hasil ke JSON")

    # 6. devices
    s_dev = sub.add_parser("devices", help="Daftar perangkat aktif di jaringan lokal (ARP + vendor)")
    s_dev.add_argument("--json", metavar="FILE", help="Export hasil ke JSON")

    # 7. audit
    s_aud = sub.add_parser("audit", help="Full audit (scan + spektrum + diag + LAN) + skor & HTML report")
    s_aud.add_argument("--html", metavar="FILE", help="Generate dashboard laporan HTML interaktif")
    s_aud.add_argument("--json", metavar="FILE", help="Export laporan lengkap ke JSON")

    # 8. monitor
    s_mon = sub.add_parser("monitor", help="Kelola monitor mode (start/stop/status) + random MAC")
    s_mon.add_argument("action", choices=["start", "stop", "status"])
    s_mon.add_argument("interface", nargs="?", default="wlan0", help="Interface Wi-Fi (default: wlan0)")
    s_mon.add_argument("--kill", action="store_true", help="Jalankan airmon-ng check kill saat start")
    s_mon.add_argument("--random-mac", action="store_true", help="Acak MAC address dengan macchanger")

    # 9. wps
    s_wps = sub.add_parser("wps", help="Audit WPS PIN (reaver/bully) atau scan WPS (wash)")
    s_wps.add_argument("--scan", action="store_true", help="Scan AP dengan WPS aktif via wash")
    s_wps.add_argument("--target", help="BSSID target (AA:BB:CC:DD:EE:FF)")
    s_wps.add_argument("--interface", default="wlan0mon")
    s_wps.add_argument("--channel", default="")
    s_wps.add_argument("--pixie", action="store_true", help="Pixie Dust attack (reaver -K 1 / bully -d)")
    s_wps.add_argument("--tool", choices=["auto", "reaver", "bully"], default="auto")
    s_wps.add_argument("--timeout", type=int, default=0, help="Timeout per PIN (detik)")
    s_wps.add_argument("-y", "--yes", action="store_true", help="Lewati prompt konfirmasi")

    # 10. handshake
    s_hs = sub.add_parser("handshake", help="Tangkap WPA2 handshake atau PMKID (clientless)")
    s_hs.add_argument("--target", default="", help="BSSID target (wajib untuk mode airodump-ng)")
    s_hs.add_argument("--channel", default="", help="Channel target (wajib untuk mode airodump-ng)")
    s_hs.add_argument("--interface", default="wlan0")
    s_hs.add_argument("--output", default="capture", help="Prefix file output (default: capture)")
    s_hs.add_argument("--auto-mon", action="store_true", help="Aktifkan & bersihkan monitor mode otomatis")
    s_hs.add_argument("--pmkid", action="store_true", help="Capture PMKID tanpa client via hcxdumptool")
    s_hs.add_argument("-y", "--yes", action="store_true", help="Lewati prompt konfirmasi")

    # 11. crack
    s_cr = sub.add_parser("crack", help="Audit wordlist .cap / .hc22000 (aircrack-ng / hashcat GPU)")
    s_cr.add_argument("--cap", required=True, help="Path file .cap, .pcapng, atau .hc22000")
    s_cr.add_argument("--wordlist", default=None, help="Opsional — auto-detect jika kosong")
    s_cr.add_argument("--bssid", default="")
    s_cr.add_argument("--engine", choices=["auto", "aircrack", "hashcat"], default="auto")
    s_cr.add_argument("--rules", default=None, help="File rules hashcat (opsional)")

    return p


def main() -> None:
    parser = build_parser()
    args = parser.parse_args()

    setup(no_color=getattr(args, "no_color", False))
    if getattr(args, "no_color", False):
        set_color(False)
    if not getattr(args, "no_banner", False):
        banner()

    handlers = {
        "check": cmd_check,
        "saved": cmd_saved,
        "scan": cmd_scan,
        "analyze": cmd_analyze,
        "diag": cmd_diag,
        "devices": cmd_devices,
        "audit": cmd_audit,
        "monitor": cmd_monitor,
        "wps": cmd_wps,
        "handshake": cmd_handshake,
        "crack": cmd_crack,
    }
    handlers[args.cmd](args)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print(f"\n{c(C.Y)}[!] Dibatalkan oleh user.{c(C.D)}")
        sys.exit(0)
