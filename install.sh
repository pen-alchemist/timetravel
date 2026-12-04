#!/usr/bin/env bash
set -euo pipefail

# timetravel Server Installer (Docker or Host mode)
# Usage: ./install.sh [--mode docker|host] [--domain example.com|IP] [--port 8000] [--user admin] [--https yes|no]

MODE=""
DOMAIN=""
PORT="8000"
ADMIN_USER="admin"
ADMIN_PASS=""
USE_HTTPS=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --mode) MODE="$2"; shift 2 ;;
    --domain) DOMAIN="$2"; shift 2 ;;
    --port) PORT="$2"; shift 2 ;;
    --user) ADMIN_USER="$2"; shift 2 ;;
    --password) ADMIN_PASS="$2"; shift 2 ;;
    --https) USE_HTTPS="$2"; shift 2 ;;
    *) echo "Unknown option: $1"; exit 1 ;;
  esac
done

echo "============================================================"
echo "  timetravel — Paranoia Wireshark-in-Browser Installer"
echo "============================================================"

if [[ -z "$MODE" ]]; then
  echo "Select installation mode:"
  echo "  1) docker  (Recommended: isolated container with host network sniffing)"
  echo "  2) host    (Native Python venv + systemd service + built-in SPA)"
  read -r -p "Choice [1/2]: " choice
  case "$choice" in
    1|docker) MODE="docker" ;;
    2|host) MODE="host" ;;
    *) echo "Invalid choice"; exit 1 ;;
  esac
fi

if [[ -z "$DOMAIN" ]]; then
  read -r -p "Server domain or public IP (e.g. net.example.com or 203.0.113.10): " DOMAIN
fi

if [[ -z "$USE_HTTPS" ]]; then
  read -r -p "Enable HTTPS/HSTS flags (recommended if fronted by TLS/Caddy/Nginx)? [y/N]: " ans
  if [[ "${ans,,}" == "y" || "${ans,,}" == "yes" ]]; then
    USE_HTTPS="1"
  else
    USE_HTTPS="0"
  fi
fi

if [[ -z "$ADMIN_PASS" ]]; then
  ADMIN_PASS=$(tr -dc 'A-Za-z0-9!@#%^&*' </dev/urandom | head -c 20 || true)
  if [[ ${#ADMIN_PASS} -lt 16 ]]; then
    ADMIN_PASS="$(openssl rand -base64 18)"
  fi
fi

ORIGIN_SCHEME="http"
if [[ "$USE_HTTPS" == "1" ]]; then
  ORIGIN_SCHEME="https"
fi

cat > .env <<EOF
TIMETRAVEL_PORT=${PORT}
DJANGO_DEBUG=0
DJANGO_HTTPS=${USE_HTTPS}
DJANGO_ALLOWED_HOSTS=${DOMAIN},localhost,127.0.0.1
DJANGO_CSRF_ORIGINS=${ORIGIN_SCHEME}://${DOMAIN},${ORIGIN_SCHEME}://${DOMAIN}:${PORT},http://127.0.0.1:${PORT}
DJANGO_CORS_ORIGINS=${ORIGIN_SCHEME}://${DOMAIN},${ORIGIN_SCHEME}://${DOMAIN}:${PORT}
TIMETRAVEL_TRUST_PROXY=0
EOF

if [[ "$MODE" == "docker" ]]; then
  command -v docker >/dev/null 2>&1 || { echo "Docker is required for docker mode."; exit 1; }
  echo "[*] Building and starting timetravel container..."
  docker compose up -d --build
  echo "[*] Waiting for container database initialization..."
  sleep 4
  docker compose exec -T timetravel python manage.py init_admin \
    --username "$ADMIN_USER" \
    --password "$ADMIN_PASS" \
    --port "$PORT"
elif [[ "$MODE" == "host" ]]; then
  echo "[*] Installing host dependencies..."
  if command -v apt-get >/dev/null 2>&1; then
    sudo apt-get update -y
    sudo apt-get install -y python3-venv python3-pip nodejs npm tcpdump libcap2-bin
  fi

  python3 -m venv .venv
  .venv/bin/pip install --upgrade pip
  .venv/bin/pip install -r requirements.txt

  echo "[*] Building frontend bundle..."
  (cd frontend && npm ci && npm run build)

  echo "[*] Running migrations & initializing paranoia admin..."
  set -a; source .env; set +a
  .venv/bin/python manage.py makemigrations api --noinput
  .venv/bin/python manage.py migrate --noinput
  .venv/bin/python manage.py collectstatic --noinput
  .venv/bin/python manage.py init_admin --username "$ADMIN_USER" --password "$ADMIN_PASS" --port "$PORT"

  if command -v tcpdump >/dev/null 2>&1 && command -v setcap >/dev/null 2>&1; then
    sudo setcap cap_net_raw,cap_net_admin=eip "$(command -v tcpdump)" || true
  fi

  WORKDIR="$(pwd)"
  SERVICE_FILE="/etc/systemd/system/timetravel.service"
  echo "[*] Creating systemd service at ${SERVICE_FILE}..."
  sudo tee "$SERVICE_FILE" >/dev/null <<UNIT
[Unit]
Description=timetravel Paranoia Network Inspector
After=network.target

[Service]
Type=simple
WorkingDirectory=${WORKDIR}
EnvironmentFile=${WORKDIR}/.env
ExecStart=${WORKDIR}/.venv/bin/gunicorn backend.wsgi:application --bind 0.0.0.0:${PORT} --workers 2 --threads 4 --timeout 120
Restart=always
AmbientCapabilities=CAP_NET_RAW CAP_NET_ADMIN

[Install]
WantedBy=multi-user.target
UNIT
  sudo systemctl daemon-reload
  sudo systemctl enable --now timetravel
else
  echo "Unknown mode: $MODE (use docker or host)"
  exit 1
fi

echo ""
echo "============================================================"
echo "  timetravel is live!"
echo "  URL:      ${ORIGIN_SCHEME}://${DOMAIN}:${PORT}"
echo "  Username: ${ADMIN_USER}"
echo "  Password: ${ADMIN_PASS}"
echo "  Paranoia: ALL 12 security controls are ON by default."
echo "============================================================"
