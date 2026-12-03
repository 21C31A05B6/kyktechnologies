#!/usr/bin/env bash
set -euo pipefail

APP_DIR="/var/www/kyktechnologies"
REPO_URL="https://github.com/21C31A05B6/kyktechnologies.git"
DOMAIN="kykinformatics.com"

echo "==> Installing system packages..."
apt-get update -y
apt-get install -y git python3 python3-venv python3-pip nginx certbot python3-certbot-nginx

echo "==> Cloning or updating repository in ${APP_DIR}..."
if [ -d "${APP_DIR}/.git" ]; then
  cd "${APP_DIR}"
  git fetch origin main
  git reset --hard origin/main
else
  mkdir -p "$(dirname "${APP_DIR}")"
  git clone --branch main "${REPO_URL}" "${APP_DIR}"
fi

echo "==> Setting up Python virtual environment..."
python3 -m venv "${APP_DIR}/venv"
"${APP_DIR}/venv/bin/pip" install --upgrade pip
"${APP_DIR}/venv/bin/pip" install -r "${APP_DIR}/kyk-technologies/requirements.txt"

ENV_FILE="${APP_DIR}/kyk-technologies/.env"
if [ ! -f "${ENV_FILE}" ]; then
  echo "==> Creating ${ENV_FILE} from .env.example (edit DATABASE_URL & SECRET_KEY before going live)..."
  cp "${APP_DIR}/kyk-technologies/.env.example" "${ENV_FILE}"
  chmod 600 "${ENV_FILE}"
fi

mkdir -p "${APP_DIR}/kyk-technologies/uploads/chat" "${APP_DIR}/kyk-technologies/uploads/private"

echo "==> Installing systemd service..."
cp "${APP_DIR}/deploy/hostinger/kyk.service" /etc/systemd/system/kyk.service
systemctl daemon-reload
systemctl enable kyk.service
systemctl restart kyk.service

echo "==> Configuring Nginx reverse proxy + WebSockets..."
cp "${APP_DIR}/deploy/hostinger/nginx-kykinformatics.conf" /etc/nginx/sites-available/kykinformatics
rm -f /etc/nginx/sites-enabled/default
ln -sf /etc/nginx/sites-available/kykinformatics /etc/nginx/sites-enabled/kykinformatics
nginx -t
systemctl restart nginx

if command -v ufw >/dev/null 2>&1; then
  ufw allow 22/tcp || true
  ufw allow 80/tcp || true
  ufw allow 443/tcp || true
fi

echo ""
echo "✅ App deployed! Test locally on VPS: curl -fsS http://127.0.0.1:3000/api/health/database"
echo "👉 Next: point DNS A records for @ and www of ${DOMAIN} to 189.72.191.239, then run:"
echo "   certbot --nginx -d ${DOMAIN} -d www.${DOMAIN}"
