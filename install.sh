#!/usr/bin/env bash
set -e

echo "[*] wifi-audit installer"

if [[ "$OSTYPE" == "linux-gnu"* ]]; then
    sudo apt update
    sudo apt install -y \
        network-manager \
        aircrack-ng \
        reaver \
        iw \
        usbutils \
        wordlists
    if [ -f /usr/share/wordlists/rockyou.txt.gz ]; then
        sudo gunzip -k /usr/share/wordlists/rockyou.txt.gz 2>/dev/null || true
    fi
elif [[ "$OSTYPE" == "darwin"* ]]; then
    brew install aircrack-ng
else
    echo "[!] Windows: pakai WSL2, atau minimal jalankan mode 'saved' di PowerShell"
fi

chmod +x wifi_audit.py
sudo ln -sf "$(pwd)/wifi_audit.py" /usr/local/bin/wifi-audit
echo "[✓] Selesai. Jalankan: wifi-audit check"
