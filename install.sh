#!/usr/bin/env bash
set -e

echo "[*] wifi-audit v2.0 installer"

if [[ -n "${TERMUX_VERSION:-}" ]] || [[ -d "/data/data/com.termux" ]]; then
    echo "[*] Termux terdeteksi — menginstall termux-api & python..."
    pkg update -y
    pkg install -y python termux-api
    chmod +x wifi_audit.py
    ln -sf "$(pwd)/wifi_audit.py" "$PREFIX/bin/wifi-audit"
    echo "[✓] Selesai. Jalankan: wifi-audit check"
elif [[ "$OSTYPE" == "linux-gnu"* ]]; then
    if command -v apt >/dev/null 2>&1; then
        sudo apt update
        sudo apt install -y \
            network-manager \
            aircrack-ng \
            reaver \
            iw \
            usbutils \
            wordlists || true
        sudo apt install -y hcxdumptool hcxtools macchanger 2>/dev/null || true
    elif command -v pacman >/dev/null 2>&1; then
        sudo pacman -Sy --noconfirm networkmanager aircrack-ng reaver iw usbutils || true
    elif command -v dnf >/dev/null 2>&1; then
        sudo dnf install -y NetworkManager aircrack-ng reaver iw usbutils || true
    fi

    if [ -f /usr/share/wordlists/rockyou.txt.gz ] && [ ! -f /usr/share/wordlists/rockyou.txt ]; then
        sudo gunzip -k /usr/share/wordlists/rockyou.txt.gz 2>/dev/null || true
    fi
    chmod +x wifi_audit.py
    sudo ln -sf "$(pwd)/wifi_audit.py" /usr/local/bin/wifi-audit
    echo "[✓] Selesai. Jalankan: wifi-audit check"
elif [[ "$OSTYPE" == "darwin"* ]]; then
    echo "[*] macOS: install aircrack-ng (opsional)"
    brew install aircrack-ng || true
    chmod +x wifi_audit.py
    sudo ln -sf "$(pwd)/wifi_audit.py" /usr/local/bin/wifi-audit 2>/dev/null || true
    echo "[✓] Selesai. Jalankan: wifi-audit check (atau python3 wifi_audit.py check)"
else
    echo "[!] Windows: jalankan langsung di PowerShell:"
    echo "    python wifi_audit.py check"
    echo "    python wifi_audit.py audit --html report.html"
fi
