#!/usr/bin/env bash
set -euo pipefail

if [ "${EUID:-$(id -u)}" -ne 0 ]; then
  echo "[ERROR] Jalankan skrip ini dengan sudo: sudo bash deploy/setup_vps.sh"
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
APP_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
RUN_USER="${SUDO_USER:-$(logname 2>/dev/null || echo root)}"
ENABLE_HTTPS="false"
CUSTOM_DOMAIN=""
TURSO_URL="${TURSO_DATABASE_URL:-}"
TURSO_TOKEN="${TURSO_AUTH_TOKEN:-}"

while [ "$#" -gt 0 ]; do
  case "$1" in
    --https) ENABLE_HTTPS="true"; shift ;;
    --domain) CUSTOM_DOMAIN="${2:-}"; ENABLE_HTTPS="true"; shift 2 ;;
    --turso-url) TURSO_URL="${2:-}"; shift 2 ;;
    --turso-token) TURSO_TOKEN="${2:-}"; shift 2 ;;
    *) shift ;;
  esac
done

echo "=========================================================="
echo "  ServerPulse Cyber-SOC Azure VPS 24/7 Provisioner"
echo "=========================================================="

# 1. Buat Swap 2GB jika belum ada agar npm build dan beban puncak aman
if ! /sbin/swapon --show 2>/dev/null | grep -q '/swapfile'; then
  echo "[1/7] Menambahkan 2GB swapfile..."
  fallocate -l 2G /swapfile || dd if=/dev/zero of=/swapfile bs=1M count=2048
  chmod 600 /swapfile
  mkswap /swapfile
  /sbin/swapon /swapfile
  if ! grep -q '^/swapfile ' /etc/fstab; then
    echo '/swapfile none swap sw 0 0' >> /etc/fstab
  fi
fi

# 2. Pasang paket sistem dasar: Node 22 LTS, Nginx, Netdata, Ansible, Python psutil
echo "[2/7] Memasang dependensi sistem (Nginx, Ansible, Netdata, Node.js 22)..."
export DEBIAN_FRONTEND=noninteractive
apt-get update -y
apt-get install -y curl git gnupg ca-certificates nginx ansible iptables python3-psutil

NODE_MAJOR=$(node -v 2>/dev/null | sed 's/v//' | cut -d. -f1 || echo 0)
if [ "${NODE_MAJOR:-0}" -lt 20 ]; then
  curl -fsSL https://deb.nodesource.com/setup_22.x | bash -
  apt-get install -y nodejs
fi

if ! command -v netdata >/dev/null 2>&1; then
  apt-get install -y netdata || true
fi

# 3. Deteksi IP Publik & siapkan .env
echo "[3/7] Mengonfigurasi environment (.env)..."
VPS_IP=$(curl -sS --max-time 4 https://api.ipify.org || hostname -I | awk '{print $1}')
if [ -n "${CUSTOM_DOMAIN}" ]; then
  PUBLIC_HOST="${CUSTOM_DOMAIN}"
  PUBLIC_URL="https://${CUSTOM_DOMAIN}"
elif [ "${ENABLE_HTTPS}" = "true" ]; then
  SLIP_DOMAIN="$(echo "${VPS_IP}" | tr '.' '-').sslip.io"
  PUBLIC_HOST="${SLIP_DOMAIN}"
  PUBLIC_URL="https://${SLIP_DOMAIN}"
else
  PUBLIC_HOST="${VPS_IP}"
  PUBLIC_URL="http://${VPS_IP}"
fi

ENV_FILE="${APP_DIR}/.env"
if [ -f "${ENV_FILE}" ]; then
  set -a
  . "${ENV_FILE}"
  set +a
  TURSO_URL="${TURSO_URL:-${TURSO_DATABASE_URL:-}}"
  TURSO_TOKEN="${TURSO_TOKEN:-${TURSO_AUTH_TOKEN:-}}"
fi

if [ -z "${TURSO_URL}" ] && [ -t 0 ]; then
  read -r -p "Masukkan TURSO_DATABASE_URL (kosongkan untuk SQLite lokal): " TURSO_URL
fi
if [ -n "${TURSO_URL}" ] && [ -z "${TURSO_TOKEN}" ] && [ -t 0 ]; then
  read -r -s -p "Masukkan TURSO_AUTH_TOKEN: " TURSO_TOKEN
  echo ""
fi

cat > "${ENV_FILE}" <<EOF
PORT=3000
HOST=127.0.0.1
NODE_ENV=production
TURSO_DATABASE_URL=${TURSO_URL}
TURSO_AUTH_TOKEN=${TURSO_TOKEN}
PUBLIC_DASHBOARD_URL=${PUBLIC_URL}
ALLOWED_ORIGINS=*
ENABLE_BACKGROUND_WORKERS=true
ENABLE_TAILSCALE_BRIDGE=false
EOF
chmod 600 "${ENV_FILE}"

# 4. Install NPM & Build Frontend React + Vite
echo "[4/7] Membangun aplikasi ServerPulse & frontend React (dist/)..."
cd "${APP_DIR}"
NODE_BIN="$(command -v node)"
npm install --include=dev
npm run build
if [ "${RUN_USER}" != "root" ] && id "${RUN_USER}" >/dev/null 2>&1; then
  chown -R "${RUN_USER}:${RUN_USER}" "${APP_DIR}"
fi

# 5. Konfigurasi Nginx Reverse Proxy + WebSocket + Real-IP + Loopback stub_status
echo "[5/7] Memasang konfigurasi Nginx Reverse Proxy..."
mkdir -p /etc/nginx/snippets
if [ ! -f /etc/nginx/snippets/serverpulse_l7_active.conf ]; then
  echo "# inactive (Level 0 NORMAL)" > /etc/nginx/snippets/serverpulse_l7_active.conf
fi
if [ ! -f /etc/nginx/snippets/serverpulse_l7_blacklist.conf ]; then
  echo "# empty (Level 0 NORMAL)" > /etc/nginx/snippets/serverpulse_l7_blacklist.conf
fi
cp "${APP_DIR}/infra/monitoring/nginx_stub_status.conf" /etc/nginx/conf.d/stub_status.conf
cp "${APP_DIR}/infra/monitoring/nginx_vps_site.conf" /etc/nginx/sites-available/serverpulse
sed -i "s/server_name _;/server_name ${PUBLIC_HOST} _;/" /etc/nginx/sites-available/serverpulse
rm -f /etc/nginx/sites-enabled/default
ln -sf /etc/nginx/sites-available/serverpulse /etc/nginx/sites-enabled/serverpulse
nginx -t
systemctl enable nginx
systemctl restart nginx

if [ "${ENABLE_HTTPS}" = "true" ]; then
  echo "[HTTPS] Memasang sertifikat SSL Let's Encrypt untuk ${PUBLIC_HOST}..."
  apt-get install -y certbot python3-certbot-nginx
  certbot --nginx -d "${PUBLIC_HOST}" --non-interactive --agree-tos --register-unsafely-without-email --redirect || true
fi

# 6. Konfigurasi Netdata Webhook, Alarm DDoS, & Collector nginx_local
echo "[6/7] Menyambungkan Netdata alarms dan webhook lokal..."
if [ -d /etc/netdata ]; then
  mkdir -p /etc/netdata/health.d /etc/netdata/go.d /etc/netdata/python.d
  cp "${APP_DIR}/infra/monitoring/ddos_alarms.conf" /etc/netdata/health.d/ddos_alarms.conf
  cp "${APP_DIR}/infra/monitoring/netdata_webhook.conf" /etc/netdata/health_alarm_notify.conf
  cp "${APP_DIR}/infra/monitoring/netdata_nginx.conf" /etc/netdata/go.d/nginx.conf
  cp "${APP_DIR}/infra/monitoring/netdata_nginx.conf" /etc/netdata/python.d/nginx_local.conf
  cp "${APP_DIR}/infra/monitoring/netdata_weblog.conf" /etc/netdata/go.d/web_log.conf
  if [ -d /usr/lib/netdata/python.d ]; then
    cp "${APP_DIR}/infra/monitoring/netdata_nginx_local.chart.py" /usr/lib/netdata/python.d/nginx_local.chart.py
    chmod 644 /usr/lib/netdata/python.d/nginx_local.chart.py
  fi
  systemctl enable netdata || true
  systemctl restart netdata || true
fi

# 7. Pasang systemd service agar ServerPulse aktif 24/7 otomatis saat boot
echo "[7/7] Mengaktifkan systemd service serverpulse.service (24/7)..."
cat > /etc/systemd/system/serverpulse.service <<EOF
[Unit]
Description=ServerPulse Cyber-SOC Backend & Telegram Bot (24/7)
After=network.target nginx.service

[Service]
Type=simple
User=root
WorkingDirectory=${APP_DIR}
EnvironmentFile=${ENV_FILE}
ExecStart=${NODE_BIN} ${APP_DIR}/server.js
Restart=always
RestartSec=3
StandardOutput=journal
StandardError=journal

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable serverpulse
systemctl restart serverpulse
sleep 2

echo "=========================================================="
echo "  SELESAI! SERVERPULSE BERJALAN 24/7 DI AZURE VPS"
echo "  URL Website  : ${PUBLIC_URL}"
echo "  Health Check : ${PUBLIC_URL}/api/health"
echo "  Cek Status   : sudo systemctl status serverpulse"
echo "  Log Live     : sudo journalctl -u serverpulse -f"
echo "=========================================================="
