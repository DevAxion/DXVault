#!/usr/bin/env bash
set -euo pipefail

# DXVault Linux Installer (dxvault-proxy / dxvault-agent systemd service + optional self-signed TLS)
# Usage:
#   sudo bash install-linux.sh --role agent --token "StrongToken123" --tls
#   sudo bash install-linux.sh --role proxy --token "StrongToken123" --tls

ROLE="agent"
INSTALL_DIR="/opt/dxvault"
PROXY_PORT="8443"
AGENT_PORT="8444"
TOKEN=""
USE_TLS="0"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --role) ROLE="$2"; shift 2 ;;
    --install-dir) INSTALL_DIR="$2"; shift 2 ;;
    --token) TOKEN="$2"; shift 2 ;;
    --proxy-port) PROXY_PORT="$2"; shift 2 ;;
    --agent-port) AGENT_PORT="$2"; shift 2 ;;
    --tls) USE_TLS="1"; shift ;;
    *) echo "Unknown arg: $1"; exit 2 ;;
  esac
done

if [[ $EUID -ne 0 ]]; then
  echo "Zəhmət olmasa root (sudo) olaraq işlədin."
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

if [[ -z "$TOKEN" ]]; then
  TOKEN="$(head -c 24 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c 24)"
  echo "Yaradılmış Bearer Token: $TOKEN"
fi

mkdir -p "$INSTALL_DIR/bin" "$INSTALL_DIR/certs"

TLS_FLAGS=""
SCHEME="http"
if [[ "$USE_TLS" == "1" ]]; then
  SCHEME="https"
  CERT="$INSTALL_DIR/certs/dxvault.crt"
  KEY="$INSTALL_DIR/certs/dxvault.key"
  if [[ ! -f "$CERT" || ! -f "$KEY" ]]; then
    openssl req -x509 -newkey rsa:2048 -nodes -days 1825 \
      -keyout "$KEY" -out "$CERT" \
      -subj "/CN=$(hostname -f 2>/dev/null || hostname)" >/dev/null 2>&1
    chmod 600 "$KEY"
  fi
  TLS_FLAGS="--tls-cert $CERT --tls-key $KEY"
fi

install_unit() {
  local name="$1"
  local bin_src="$2"
  local bin_dst="$INSTALL_DIR/bin/$name"
  local port="$3"

  cp "$bin_src" "$bin_dst"
  chmod +x "$bin_dst"

  cat > "/etc/systemd/system/${name}.service" <<EOF
[Unit]
Description=DXVault ${name} Service
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=${bin_dst} serve --listen :${port} --token ${TOKEN} ${TLS_FLAGS}
Restart=always
RestartSec=5
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
EOF

  systemctl daemon-reload
  systemctl enable --now "${name}.service"
  echo "[OK] ${name}.service aktivdir -> ${SCHEME}://$(hostname -I | awk '{print $1}'):${port}"
}

if [[ "$ROLE" == "proxy" || "$ROLE" == "all" ]]; then
  install_unit "dxvault-proxy" "$REPO_ROOT/proxy/bin/dxvault-proxy-linux" "$PROXY_PORT"
fi

if [[ "$ROLE" == "agent" || "$ROLE" == "all" ]]; then
  install_unit "dxvault-agent" "$REPO_ROOT/proxy/bin/dxvault-agent-linux" "$AGENT_PORT"
fi
