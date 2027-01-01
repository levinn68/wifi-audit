"""Monitor mode manager, WPS audit, WPA/PMKID handshake capture, and offline cracking."""

from __future__ import annotations

import re
import shutil
from pathlib import Path
from typing import Optional

from modules.core import (
    C,
    WORDLIST_CANDIDATES,
    c,
    confirm,
    err,
    has,
    head,
    info,
    is_valid_mac,
    ok,
    os_family,
    require_root,
    run,
    warn,
)


# ─────────────────────────────────────────────────────────────
# 1. MONITOR MODE MANAGER
# ─────────────────────────────────────────────────────────────
def cmd_monitor(args) -> None:
    action = args.action
    iface = args.interface

    if action == "status":
        if not has("iw"):
            err("Perlu tool 'iw' (Linux).")
            return
        r = run(["iw", "dev"])
        print(r.stdout.strip() if r and r.stdout else "(tidak ada interface)")
        return

    require_root()
    if not has("airmon-ng") and not has("iw"):
        err("Perlu airmon-ng atau iw (Linux).")
        return

    if action == "start":
        if getattr(args, "kill", False) and has("airmon-ng"):
            info("Menghentikan proses pengganggu (airmon-ng check kill)...")
            run(["airmon-ng", "check", "kill"], capture=False)

        if getattr(args, "random_mac", False) and has("macchanger"):
            info(f"Mengacak MAC address pada {iface}...")
            run(["ip", "link", "set", iface, "down"])
            run(["macchanger", "-r", iface], capture=False)
            run(["ip", "link", "set", iface, "up"])

        if has("airmon-ng"):
            info(f"Mengaktifkan monitor mode pada {iface}...")
            run(["airmon-ng", "start", iface], capture=False)
        else:
            run(["ip", "link", "set", iface, "down"])
            run(["iw", iface, "set", "monitor", "control"])
            run(["ip", "link", "set", iface, "up"])
        ok("Monitor mode aktif. Cek nama interface dengan: wifi-audit monitor status")

    elif action == "stop":
        info(f"Mengembalikan {iface} ke managed mode...")
        if has("airmon-ng"):
            run(["airmon-ng", "stop", iface], capture=False)
        else:
            run(["ip", "link", "set", iface, "down"])
            run(["iw", iface, "set", "type", "managed"])
            run(["ip", "link", "set", iface, "up"])
        if has("systemctl"):
            info("Merestart NetworkManager...")
            run(["systemctl", "restart", "NetworkManager"])
        elif has("service"):
            run(["service", "NetworkManager", "restart"])
        ok("Interface dikembalikan ke mode normal.")


# ─────────────────────────────────────────────────────────────
# 2. WPS AUDIT (FIXED REAVER/BULLY FLAGS + WASH SCAN)
# ─────────────────────────────────────────────────────────────
def cmd_wps(args) -> None:
    require_root()

    if getattr(args, "scan", False):
        if not has("wash"):
            err("Perlu 'wash' (bagian dari paket reaver) untuk scan AP WPS.")
            return
        info(f"Memindai AP dengan WPS aktif di {args.interface} (Ctrl+C untuk berhenti)...")
        run(["wash", "-i", args.interface], capture=False)
        return

    if not args.target:
        err("Berikan --target BSSID atau gunakan --scan untuk mencari AP WPS.")
        return
    if not is_valid_mac(args.target):
        err(f"Format BSSID tidak valid: {args.target} (contoh: AA:BB:CC:DD:EE:FF)")
        return

    preferred = getattr(args, "tool", "auto")
    if preferred == "reaver":
        tool = "reaver" if has("reaver") else None
    elif preferred == "bully":
        tool = "bully" if has("bully") else None
    else:
        tool = "reaver" if has("reaver") else ("bully" if has("bully") else None)

    if not tool:
        err("Perlu reaver atau bully.")
        if os_family() == "windows":
            print("    Windows: jalankan lewat WSL atau Linux live USB.")
        else:
            print("    Install: sudo apt install reaver bully")
        return

    info(f"Tool       : {tool}")
    info(f"Target     : {args.target}")
    info(f"Interface  : {args.interface}")
    if args.channel:
        info(f"Channel    : {args.channel}")
    info(f"Mode       : {'PIXIE DUST' if args.pixie else 'PIN brute-force'}")

    if not confirm("Lanjutkan audit WPS pada jaringan yang kamu miliki/izinkan?", args.yes):
        warn("Dibatalkan.")
        return

    if tool == "reaver":
        cmd = ["reaver", "-i", args.interface, "-b", args.target, "-vv"]
        if args.channel:
            cmd += ["-c", str(args.channel)]
        if args.pixie:
            cmd += ["-K", "1"]
        if args.timeout:
            cmd += ["-t", str(args.timeout)]
    else:
        # bully syntax: bully <iface> -b <bssid> [-c <ch>] [-d]
        cmd = ["bully", args.interface, "-b", args.target, "-v", "3"]
        if args.channel:
            cmd += ["-c", str(args.channel)]
        if args.pixie:
            cmd += ["-d"]
        if args.timeout:
            cmd += ["-t", str(args.timeout)]

    print()
    run(cmd, capture=False, timeout=3600)


# ─────────────────────────────────────────────────────────────
# 3. HANDSHAKE & PMKID CAPTURE
# ─────────────────────────────────────────────────────────────
def _verify_capture(cap_file: Path) -> None:
    if not cap_file.exists():
        return
    if has("aircrack-ng"):
        r = run(["aircrack-ng", str(cap_file)], timeout=20)
        if r and r.stdout and re.search(r"[1-9]\s+handshake", r.stdout, re.I):
            ok(f"Handshake valid terverifikasi di {cap_file}!")
        else:
            warn(f"Belum terdeteksi handshake lengkap di {cap_file}. Coba tangkap ulang.")


def cmd_handshake(args) -> None:
    require_root()

    # PMKID clientless mode
    if getattr(args, "pmkid", False):
        if not has("hcxdumptool"):
            err("Mode --pmkid butuh hcxdumptool (sudo apt install hcxdumptool hcxtools).")
            return
        pcapng = Path(f"{args.output}.pcapng")
        info(f"Mode PMKID (clientless) pada {args.interface} -> {pcapng}")
        if not confirm("Mulai capture PMKID (Ctrl+C setelah 30-60 detik)?", args.yes):
            warn("Dibatalkan.")
            return
        try:
            run(["hcxdumptool", "-i", args.interface, "-w", str(pcapng)], capture=False, timeout=3600)
        except KeyboardInterrupt:
            pass
        if pcapng.exists() and has("hcxpcapngtool"):
            hc_out = Path(f"{args.output}.hc22000")
            info(f"Mengonversi {pcapng} -> {hc_out}...")
            run(["hcxpcapngtool", "-o", str(hc_out), str(pcapng)], capture=False)
            if hc_out.exists() and hc_out.stat().st_size > 0:
                ok(f"Hash PMKID/EAPOL siap di-audit: wifi-audit crack --cap {hc_out}")
        return

    if not has("airodump-ng"):
        err("Perlu aircrack-ng (airodump-ng).")
        print("    Install: sudo apt install aircrack-ng")
        return

    if not is_valid_mac(args.target):
        err(f"Format BSSID tidak valid: {args.target}")
        return

    mon = args.interface if args.interface.endswith("mon") else args.interface + "mon"
    auto_mon = getattr(args, "auto_mon", False)

    print(
        f"\n{c(C.B)}Alur capture WPA2 handshake:{c(C.D)}\n"
        f"  1. Interface monitor : {mon}\n"
        f"  2. Capture           : airodump-ng -c {args.channel} --bssid {args.target} -w {args.output} {mon}\n"
        f"  3. (Opsional) Deauth : sudo aireplay-ng -0 5 -a {args.target} -c <CLIENT_MAC> {mon}\n"
        f"  4. Tunggu {c(C.Y)}WPA handshake{c(C.D)} muncul, lalu Ctrl+C\n"
        f"  5. Audit wordlist    : wifi-audit crack --cap {args.output}-01.cap\n"
    )

    if not confirm("Jalankan airodump-ng sekarang?", args.yes):
        warn("Dibatalkan.")
        return

    started_mon = False
    try:
        if auto_mon and has("airmon-ng"):
            info(f"Mengaktifkan monitor mode otomatis pada {args.interface}...")
            run(["airmon-ng", "start", args.interface], capture=False)
            started_mon = True

        run(
            [
                "airodump-ng",
                "-c",
                str(args.channel),
                "--bssid",
                args.target,
                "-w",
                args.output,
                mon,
            ],
            capture=False,
            timeout=3600,
        )
    except KeyboardInterrupt:
        print()
    finally:
        if started_mon and has("airmon-ng"):
            info(f"Membersihkan monitor mode ({mon}) dan merestart NetworkManager...")
            run(["airmon-ng", "stop", mon])
            if has("systemctl"):
                run(["systemctl", "restart", "NetworkManager"])

    cap_file = Path(f"{args.output}-01.cap")
    _verify_capture(cap_file)


# ─────────────────────────────────────────────────────────────
# 4. CRACK (AIRCRACK-NG + HASHCAT GPU MODE 22000)
# ─────────────────────────────────────────────────────────────
def _find_wordlist(given: Optional[str]) -> Optional[Path]:
    if given:
        p = Path(given).expanduser()
        return p if p.exists() else None
    for cand in WORDLIST_CANDIDATES:
        p = Path(cand).expanduser()
        if p.exists():
            return p
    return None


def cmd_crack(args) -> None:
    cap = Path(args.cap).expanduser()
    if not cap.exists():
        err(f"File capture tidak ditemukan: {cap}")
        return

    wl = _find_wordlist(args.wordlist)
    if wl is None:
        err("Wordlist tidak ditemukan.")
        print("    Berikan path: --wordlist /path/rockyou.txt")
        print("    Linux : sudo apt install wordlists && sudo gunzip -k /usr/share/wordlists/rockyou.txt.gz")
        return

    engine = getattr(args, "engine", "auto")
    use_hashcat = False
    if engine == "hashcat":
        use_hashcat = True
    elif engine == "auto":
        if cap.suffix.lower() == ".hc22000" and has("hashcat"):
            use_hashcat = True

    info(f"Capture  : {cap}")
    info(f"Wordlist : {wl} ({wl.stat().st_size / 1_048_576:.1f} MB)")

    if use_hashcat:
        if not has("hashcat"):
            err("Engine hashcat dipilih tetapi 'hashcat' tidak terinstall.")
            return
        target_hash = cap
        if cap.suffix.lower() != ".hc22000":
            if not has("hcxpcapngtool"):
                err("Butuh hcxpcapngtool untuk konversi .cap -> .hc22000.")
                return
            target_hash = cap.with_suffix(".hc22000")
            info(f"Mengonversi {cap} -> {target_hash}...")
            run(["hcxpcapngtool", "-o", str(target_hash), str(cap)], capture=False)
            if not target_hash.exists() or target_hash.stat().st_size == 0:
                err("Konversi gagal atau tidak ada handshake/PMKID valid.")
                return
        head("Menjalankan hashcat (mode 22000 — WPA-PBKDF2-PMKID+EAPOL)...")
        cmd = ["hashcat", "-m", "22000", str(target_hash), str(wl)]
        if getattr(args, "rules", None):
            cmd += ["-r", args.rules]
        run(cmd, capture=False, timeout=86400)
        return

    if not has("aircrack-ng"):
        err("Perlu aircrack-ng.")
        if os_family() == "windows":
            print("    Windows: pakai WSL — sudo apt install aircrack-ng")
        elif os_family() == "darwin":
            print("    macOS: brew install aircrack-ng")
        else:
            print("    Install: sudo apt install aircrack-ng")
        return

    info("Mulai audit wordlist dengan aircrack-ng... (Ctrl+C untuk berhenti)\n")
    cmd = ["aircrack-ng", "-w", str(wl), str(cap)]
    if args.bssid:
        cmd += ["-b", args.bssid]
    run(cmd, capture=False, timeout=86400)
