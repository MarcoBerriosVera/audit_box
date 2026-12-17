#!/bin/bash
# audit_box — Script de instalación (Kali Linux / Debian / Ubuntu)

echo "🔧 Instalando dependencias del sistema..."
sudo apt-get update -q
# exiftool, dig y whois los usan los módulos de metadatos y DNS
sudo apt-get install -y nmap nikto whatweb libimage-exiftool-perl dnsutils whois python3 python3-pip

echo "🐍 Instalando dependencias Python..."
pip3 install -r requirements.txt --break-system-packages

echo ""
echo "✅ Instalación completa."
echo ""
echo "Para iniciar audit_box:"
echo "  cd audit_box"
echo "  python3 app.py"
echo ""
echo "Luego abre: http://127.0.0.1:5000"
