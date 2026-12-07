#!/usr/bin/env bash
set -euo pipefail

# DXVault Linux Installer (Server Control Plane, Remote Proxy, In-Guest Agent + systemd + optional TLS)
# Usage:
#   sudo bash install-linux.sh --role server --tls
#   sudo bash install-linux.sh --role all --token "StrongToken123" --tls
#   sudo bash install-linux.sh --role proxy --token "StrongToken123" --tls
#   sudo bash install-linux.sh --role agent --token "StrongToken123" --tls

ROLE="server"
INSTALL_DIR="/opt/dxvault"
DATA_DIR="/var/lib/dxvault/data"
REPO_DEFAULT_DIR="/var/lib/dxvault/repo"
SERVER_PORT="5050"
HTTPS_PORT="5443"
PROXY_PORT="8443"
AGENT_PORT="8444"
TOKEN=""
USE_TLS="0"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --role) ROLE="$2"; shift 2 ;;
    --install-dir) INSTALL_DIR="$2"; shift 2 ;;
    --data-dir) DATA_DIR="$2"; shift 2 ;;
    --server-port) SERVER_PORT="$2"; shift 2 ;;
    --https-port) HTTPS_PORT="$2"; shift 2 ;;
    --proxy-port) PROXY_PORT="$2"; shift 2 ;;
    --agent-port) AGENT_PORT="$2"; shift 2 ;;
    --token) TOKEN="$2"; shift 2 ;;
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

if [[ -z "$TOKEN" && ( "$ROLE" == "proxy" || "$ROLE" == "agent" || "$ROLE" == "all" ) ]]; then
  TOKEN="$(head -c 24 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c 24)"
  echo "Yaradılmış Bearer Token: $TOKEN"
fi

mkdir -p "$INSTALL_DIR/bin" "$INSTALL_DIR/certs" "$DATA_DIR" "$REPO_DEFAULT_DIR"

TLS_FLAGS=""
SERVER_TLS_ARGS=""
SCHEME="http"
CONSOLE_PORT="$SERVER_PORT"
if [[ "$USE_TLS" == "1" ]]; then
  SCHEME="https"
  CONSOLE_PORT="$HTTPS_PORT"
  CERT="$INSTALL_DIR/certs/dxvault.crt"
  KEY="$INSTALL_DIR/certs/dxvault.key"
  if [[ ! -f "$CERT" || ! -f "$KEY" ]]; then
    openssl req -x509 -newkey rsa:2048 -nodes -days 1825 \
      -keyout "$KEY" -out "$CERT" \
      -subj "/CN=$(hostname -f 2>/dev/null || hostname)" >/dev/null 2>&1
    chmod 600 "$KEY"
  fi
  TLS_FLAGS="--tls-cert $CERT --tls-key $KEY"
  SERVER_TLS_ARGS="--DXVault:TlsCertPath=$CERT --DXVault:TlsKeyPath=$KEY --DXVault:HttpsPort=$HTTPS_PORT"
fi

HOST_IP="$(hostname -I 2>/dev/null | awk '{print $1}')"
HOST_IP="${HOST_IP:-127.0.0.1}"

open_firewall_port() {
  local port="$1"
  local proto="${2:-tcp}"
  if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q "Status: active"; then
    ufw allow "${port}/${proto}" >/dev/null 2>&1 || true
  elif command -v firewall-cmd >/dev/null 2>&1 && systemctl is-active --quiet firewalld; then
    firewall-cmd --permanent --add-port="${port}/${proto}" >/dev/null 2>&1 || true
    firewall-cmd --reload >/dev/null 2>&1 || true
  fi
}

ensure_go_binary() {
  local bin_path="$1"
  local pkg="$2"
  local target_os="${3:-linux}"
  if command -v go >/dev/null 2>&1; then
    echo "Go binary yığılır ($target_os -> $bin_path)..."
    (cd "$REPO_ROOT/proxy" && CGO_ENABLED=0 GOOS="$target_os" GOARCH=amd64 go build -o "$bin_path" "$pkg")
  elif [[ ! -f "$bin_path" ]]; then
    echo "XƏTA: $bin_path tapılmadı və Go compiler quraşdırılmayıb."
    exit 1
  fi
}

atomic_copy_bin() {
  local src="$1"
  local dst="$2"
  local mode="${3:-0755}"
  local tmp="${dst}.tmp.$$"
  cp -f "$src" "$tmp"
  chmod "$mode" "$tmp"
  mv -f "$tmp" "$dst"
}

install_go_unit() {
  local name="$1"
  local bin_src="$2"
  local pkg="$3"
  local port="$4"
  local bin_dst="$INSTALL_DIR/bin/$name"

  ensure_go_binary "$bin_src" "$pkg"
  atomic_copy_bin "$bin_src" "$bin_dst" 0755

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

  open_firewall_port "$port"
  systemctl daemon-reload
  systemctl enable "${name}.service"
  systemctl restart "${name}.service"
  echo "[OK] ${name}.service aktivdir -> ${SCHEME}://${HOST_IP}:${port}"
}

if [[ "$ROLE" == "server" || "$ROLE" == "all" ]]; then
  if command -v apt-get >/dev/null 2>&1; then
    if ! command -v mount.cifs >/dev/null 2>&1 || ! command -v mount.nfs >/dev/null 2>&1 || ! command -v mkfs.xfs >/dev/null 2>&1; then
      echo "NAS/SAN (SMB/NFS/XFS) paketləri yoxlanılır (cifs-utils, nfs-common, xfsprogs)..."
      DEBIAN_FRONTEND=noninteractive apt-get update -qq || true
      DEBIAN_FRONTEND=noninteractive apt-get install -y -qq cifs-utils nfs-common xfsprogs || true
    fi
  fi

  PROXY_SRC="$REPO_ROOT/proxy/bin/dxvault-proxy-linux"
  PROXY_DST="$INSTALL_DIR/bin/dxvault-proxy"
  ensure_go_binary "$PROXY_SRC" "./cmd/dxvault-proxy" "linux"
  atomic_copy_bin "$PROXY_SRC" "$PROXY_DST" 0755

  # Remote Push-Deploy funksiyasının Web Konsoldan dərhal işləməsi üçün Linux və Windows agent binarilərini də hazırla
  AGENT_LIN_SRC="$REPO_ROOT/proxy/bin/dxvault-agent-linux"
  AGENT_WIN_SRC="$REPO_ROOT/proxy/bin/dxvault-agent.exe"
  ensure_go_binary "$AGENT_LIN_SRC" "./cmd/dxvault-agent" "linux"
  ensure_go_binary "$AGENT_WIN_SRC" "./cmd/dxvault-agent" "windows"
  atomic_copy_bin "$AGENT_LIN_SRC" "$INSTALL_DIR/bin/dxvault-agent" 0755
  atomic_copy_bin "$AGENT_WIN_SRC" "$INSTALL_DIR/bin/dxvault-agent.exe" 0644

  SRV_DIR="$INSTALL_DIR/server"
  mkdir -p "$SRV_DIR"
  if command -v dotnet >/dev/null 2>&1 && [[ -f "$REPO_ROOT/server/DXVault.Server.csproj" ]]; then
    echo "DXVault.Server (.NET 10) publish edilir -> $SRV_DIR ..."
    dotnet publish "$REPO_ROOT/server/DXVault.Server.csproj" -c Release -o "$SRV_DIR"
  elif [[ ! -f "$SRV_DIR/DXVault.Server.dll" ]]; then
    echo "XƏTA: dotnet SDK tapılmadı və $SRV_DIR/DXVault.Server.dll mövcud deyil (.NET 10 SDK quraşdırın)."
    exit 1
  fi

  DOTNET_BIN="$(command -v dotnet || echo /usr/bin/dotnet)"
  cat > "/etc/systemd/system/dxvault-server.service" <<EOF
[Unit]
Description=DXVault Backup Control Plane Server (.NET 10 + Web Console)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory=${SRV_DIR}
ExecStart=${DOTNET_BIN} ${SRV_DIR}/DXVault.Server.dll --urls http://0.0.0.0:${SERVER_PORT} --DXVault:DataDirectory=${DATA_DIR} --DXVault:ProxyBinaryPath=${PROXY_DST} ${SERVER_TLS_ARGS}
Restart=always
RestartSec=5
LimitNOFILE=65536
Environment=ASPNETCORE_ENVIRONMENT=Production
Environment=HOME=/root

[Install]
WantedBy=multi-user.target
EOF

  open_firewall_port "$SERVER_PORT" tcp
  if [[ "$USE_TLS" == "1" ]]; then
    open_firewall_port "$HTTPS_PORT" tcp
  fi
  # vPower NFSv3 (ESXi Instant Live Mount: Portmap 111, NFS 2049, Mountd 20048)
  open_firewall_port 111 tcp
  open_firewall_port 111 udp
  open_firewall_port 2049 tcp
  open_firewall_port 20048 tcp
  open_firewall_port 20048 udp
  systemctl daemon-reload
  systemctl enable dxvault-server.service
  systemctl restart dxvault-server.service
  echo "[OK] dxvault-server.service aktivdir -> ${SCHEME}://${HOST_IP}:${CONSOLE_PORT}"
fi

if [[ "$ROLE" == "proxy" || "$ROLE" == "all" ]]; then
  install_go_unit "dxvault-proxy" "$REPO_ROOT/proxy/bin/dxvault-proxy-linux" "./cmd/dxvault-proxy" "$PROXY_PORT"
fi

if [[ "$ROLE" == "agent" || "$ROLE" == "all" ]]; then
  install_go_unit "dxvault-agent" "$REPO_ROOT/proxy/bin/dxvault-agent-linux" "./cmd/dxvault-agent" "$AGENT_PORT"
fi
