# wifi-audit v2.0

Terminal toolkit untuk **audit keamanan & diagnostik Wi-Fi** — **cross-platform**: Linux, macOS, Windows, WSL, dan Android (Termux).

**Zero dependency:** 100% Python standard library. Tidak perlu `pip install`.

> ⚠️ **Etika & legalitas**
> Gunakan **hanya** pada jaringan yang kamu miliki, atau yang kamu punya izin eksplisit untuk mengaudit.

---

## Apa yang baru di v2.0?

- **Arsitektur modular (`modules/`)** tetap 100% stdlib-only & kompatibel symlink `/usr/local/bin/wifi-audit`.
- **Perbaikan bug parser kritis:**
  - `nmcli -t` sekarang meng-unescape `\\:` dengan benar (BSSID & SSID bertanda `:` tidak lagi rusak).
  - `netsh` Windows sekarang mempertahankan `Authentication` untuk semua BSSID di bawah satu SSID dan menangkap persentase `Signal` + `Band`.
  - Fallback `system_profiler SPAirPortDataType` untuk **macOS Sonoma 14.4+** yang menghapus binary `airport`.
  - Flag Pixie Dust diperbaiki per tool (`reaver -K 1` vs `bully -d`) + tambah mode `--scan` (`wash`).
- **Fitur baru:**
  - `analyze` — Analisis kepadatan kanal 2.4 GHz (termasuk interferensi kanal berdekatan) & 5 GHz + rekomendasi kanal terbaik.
  - `diag` — Diagnostik lag: ping Gateway & WAN, jitter, packet loss, benchmark System DNS vs Cloudflare/Google/Quad9, dan diagnosa penyebab lag.
  - `devices` — Inventaris perangkat aktif di jaringan lokal (ARP/Neighbor + identifikasi vendor OUI).
  - `audit` — Full audit otomatis dengan **skor 0–100**, deteksi **Evil Twin / Rogue AP**, serta export **HTML Dashboard Report** & JSON.
  - `monitor` — Manajemen monitor mode (`start`/`stop`/`status`) + opsional `--random-mac` (`macchanger`).
  - `handshake --pmkid` & `--auto-mon` — Capture PMKID clientless (`hcxdumptool`) + auto cleanup monitor mode saat Ctrl+C.
  - `crack --engine hashcat` — Dukungan GPU cracking mode `22000` dengan konversi otomatis via `hcxpcapngtool`.
  - **Dukungan Android Termux** (`termux-wifi-scaninfo`).

---

## Daftar Perintah

| Perintah | Fungsi | Butuh root/admin |
|---|---|---|
| `check` | Cek dependensi, gateway, interface & dukungan monitor mode | tidak |
| `saved` | Baca password Wi-Fi tersimpan (`--mask`, `--json`) | kadang |
| `scan` | Scan AP + sinyal bar, band, vendor OUI, risk score (`--band`, `--weak`, `--sort`, `--json`, `--csv`) | tidak |
| `analyze` | Analisis kepadatan kanal 2.4/5 GHz + rekomendasi kanal terbersih | tidak |
| `diag` | Diagnostik lag: gateway/WAN ping, jitter, packet loss & DNS benchmark | tidak |
| `devices` | Daftar perangkat aktif di LAN (ARP + vendor OUI) | tidak |
| `audit` | Full audit + skor keamanan 0–100 + export `--html` & `--json` | tidak |
| `monitor` | Kelola monitor mode (`start`, `stop`, `status`, `--kill`, `--random-mac`) | ya |
| `wps` | Scan WPS (`--scan` via `wash`) & audit WPS PIN (`reaver`/`bully`, `--pixie`) | ya |
| `handshake` | Tangkap WPA2 handshake (`--auto-mon`) atau PMKID clientless (`--pmkid`) | ya |
| `crack` | Audit wordlist `.cap`/`.hc22000` via `aircrack-ng` atau `hashcat` GPU | tidak |

---

## Instalasi

### Linux / macOS / Termux

```bash
git clone https://github.com/levinn68/wifi-audit.git
cd wifi-audit
chmod +x install.sh wifi_audit.py
./install.sh
```

### Windows (PowerShell, native)

```powershell
git clone https://github.com/levinn68/wifi-audit.git
cd wifi-audit
python wifi_audit.py check
python wifi_audit.py audit --html report.html
```

---

## Contoh Penggunaan Cepat

```bash
# 1. Cek sistem & dependensi
wifi-audit check

# 2. Scan jaringan sekitar, urutkan dari risiko tertinggi & export JSON
wifi-audit scan --sort risk --json scan.json

# 3. Cari kanal Wi-Fi paling bersih untuk router kamu
wifi-audit analyze

# 4. Cek penyebab lag (Wi-Fi lokal vs DNS vs ISP)
wifi-audit diag --count 10

# 5. Lihat semua perangkat yang sedang konek di jaringan lokal
wifi-audit devices

# 6. Full Audit + generate HTML Dashboard Report
wifi-audit audit --html report.html --json report.json

# 7. Kelola monitor mode + random MAC (Linux)
sudo wifi-audit monitor start wlan0 --kill --random-mac
sudo wifi-audit monitor stop wlan0mon

# 8. Capture PMKID clientless atau WPA2 handshake dengan auto-cleanup
sudo wifi-audit handshake --pmkid --interface wlan0mon --output pmkid
sudo wifi-audit handshake --target AA:BB:CC:DD:EE:FF --channel 6 --interface wlan0 --auto-mon

# 9. Audit wordlist (CPU aircrack-ng atau GPU hashcat)
wifi-audit crack --cap capture-01.cap
wifi-audit crack --cap pmkid.hc22000 --engine hashcat --wordlist /usr/share/wordlists/rockyou.txt
```

---

## Menjalankan Unit Test

```bash
python3 -m unittest discover -s tests -v
```

---

## Struktur Project

```
wifi-audit/
├── wifi_audit.py          # Entry point CLI utama (symlink-safe)
├── modules/
│   ├── __init__.py
│   ├── core.py            # OS detection, ANSI/UI, nmcli unescape, OUI vendor DB
│   ├── scanner.py         # saved, scan, analyze (spektrum), devices (ARP)
│   ├── diagnostics.py     # check, diag (ping/jitter/loss/DNS benchmark)
│   ├── offensive.py       # monitor, wps, handshake/PMKID, crack (aircrack/hashcat)
│   └── reporter.py        # audit scoring, Evil Twin detection, HTML/JSON report
├── tests/
│   └── test_parsers.py    # Unit test (stdlib unittest)
├── install.sh             # Installer Linux (apt/pacman/dnf), macOS, Termux
├── README.md
└── LICENSE
```

---

## Lisensi

MIT — lihat [LICENSE](LICENSE).
