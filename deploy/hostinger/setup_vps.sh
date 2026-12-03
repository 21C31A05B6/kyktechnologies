#!/usr/bin/env bash
set -euo pipefail

APP_DIR="/var/www/kyktechnologies"
REPO_URL="https://github.com/21C31A05B6/kyktechnologies.git"
DOMAIN="kykinformatics.com"

echo "==> Detecting OS package manager..."
if command -v apt-get >/dev/null 2>&1; then
  PKG_MGR="apt"
  apt-get update -y
  apt-get install -y git python3 python3-venv python3-pip nginx curl tar
  apt-get install -y certbot python3-certbot-nginx || true
elif command -v dnf >/dev/null 2>&1; then
  PKG_MGR="dnf"
  dnf install -y epel-release || true
  dnf install -y git python3 python3-pip gcc python3-devel libpq-devel nginx curl tar || \
    dnf install -y git python3 python3-pip gcc python3-devel nginx curl tar
  dnf install -y certbot python3-certbot-nginx || true
else
  echo "Unsupported OS: neither apt-get nor dnf found."
  exit 1
fi

PY_BIN="python3"
if command -v python3.12 >/dev/null 2>&1; then
  PY_BIN="python3.12"
fi

if [ -f "${APP_DIR}/kyk-technologies/app.py" ]; then
  echo "==> Found project files in ${APP_DIR}."
elif [ -d "${APP_DIR}/.git" ]; then
  echo "==> Updating existing git checkout in ${APP_DIR}..."
  cd "${APP_DIR}"
  git pull origin main || true
else
  echo "==> Cloning ${REPO_URL} into ${APP_DIR}..."
  mkdir -p "$(dirname "${APP_DIR}")"
  git clone --branch main "${REPO_URL}" "${APP_DIR}"
fi

# Strip Windows CRLF endings from uploaded config/.env files
for f in \
  "${APP_DIR}/deploy/hostinger/setup_vps.sh" \
  "${APP_DIR}/deploy/hostinger/kyk.service" \
  "${APP_DIR}/deploy/hostinger/nginx-kykinformatics.conf" \
  "${APP_DIR}/kyk-technologies/.env"; do
  [ -f "$f" ] && sed -i 's/\r$//' "$f" || true
done

echo "==> Setting up Python virtual environment (${PY_BIN})..."
"${PY_BIN}" -m venv "${APP_DIR}/venv"
"${APP_DIR}/venv/bin/pip" install --upgrade pip
"${APP_DIR}/venv/bin/pip" install -r "${APP_DIR}/kyk-technologies/requirements.txt"

ENV_FILE="${APP_DIR}/kyk-technologies/.env"
if [ ! -f "${ENV_FILE}" ]; then
  echo "==> Creating ${ENV_FILE} from .env.example (remember to set DATABASE_URL & SECRET_KEY)..."
  cp "${APP_DIR}/kyk-technologies/.env.example" "${ENV_FILE}"
  chmod 600 "${ENV_FILE}"
fi

mkdir -p "${APP_DIR}/kyk-technologies/uploads/chat" "${APP_DIR}/kyk-technologies/uploads/private"

echo "==> Installing systemd service..."
if command -v chcon >/dev/null 2>&1; then
  chcon -R -t bin_t "${APP_DIR}/venv/bin" || true
fi
cp "${APP_DIR}/deploy/hostinger/kyk.service" /etc/systemd/system/kyk.service
systemctl daemon-reload
systemctl enable kyk.service
systemctl restart kyk.service

echo "==> Configuring Nginx reverse proxy + WebSockets..."
if [ "${PKG_MGR}" = "apt" ]; then
  cp "${APP_DIR}/deploy/hostinger/nginx-kykinformatics.conf" /etc/nginx/sites-available/kykinformatics
  rm -f /etc/nginx/sites-enabled/default
  ln -sf /etc/nginx/sites-available/kykinformatics /etc/nginx/sites-enabled/kykinformatics
else
  # AlmaLinux / RHEL: remove default_server conflict from /etc/nginx/nginx.conf
  if [ -f /etc/nginx/nginx.conf ]; then
    sed -i 's/default_server//g' /etc/nginx/nginx.conf || true
  fi
  cp "${APP_DIR}/deploy/hostinger/nginx-kykinformatics.conf" /etc/nginx/conf.d/kykinformatics.conf
  if command -v setsebool >/dev/null 2>&1; then
    setsebool -P httpd_can_network_connect 1 || true
  fi
fi

nginx -t
systemctl enable nginx
systemctl restart nginx

# Ensure certbot is available even on AlmaLinux 10 if EPEL package was absent
if ! command -v certbot >/dev/null 2>&1; then
  echo "==> Installing certbot via /opt/certbot..."
  "${PY_BIN}" -m venv /opt/certbot || true
  /opt/certbot/bin/pip install --upgrade pip certbot certbot-nginx || true
  ln -sf /opt/certbot/bin/certbot /usr/local/bin/certbot || true
fi

if command -v ufw >/dev/null 2>&1; then
  ufw allow 22/tcp || true
  ufw allow 80/tcp || true
  ufw allow 443/tcp || true
fi
if command -v firewall-cmd >/dev/null 2>&1 && systemctl is-active --quiet firewalld; then
  firewall-cmd --permanent --add-service=http || true
  firewall-cmd --permanent --add-service=https || true
  firewall-cmd --reload || true
fi

echo ""
echo "App deployed! Checking local backend health:"
sleep 2
curl -fsS http://127.0.0.1:3000/api/health/database || echo "Check logs: journalctl -u kyk.service -n 50 --no-pager"
echo ""
echo "Next: point DNS A records for @ and www of ${DOMAIN} to 189.72.191.239, then run:"
echo "  certbot --nginx -d ${DOMAIN} -d www.${DOMAIN}"
