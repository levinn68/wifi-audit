#!/usr/bin/env bash
set -e

echo "[*] wifi-audit installer (Linux)"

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
    chmod +x wifi_audit.py
    sudo ln -sf "$(pwd)/wifi_audit.py" /usr/local/bin/wifi-audit
    echo "[✓] Selesai. Jalankan: wifi-audit check"
elif [[ "$OSTYPE" == "darwin"* ]]; then
    echo "[*] macOS: install aircrack-ng (opsional)"
    brew install aircrack-ng || true
    chmod +x wifi_audit.py
    echo "[✓] Selesai. Jalankan: python3 wifi_audit.py check"
else
    echo "[!] Windows: pakai WSL2, atau jalankan langsung di PowerShell"
    echo "    python wifi_audit.py scan"
    echo "    python wifi_audit.py saved"
fi
