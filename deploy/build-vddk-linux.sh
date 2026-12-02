#!/usr/bin/env bash
set -euo pipefail

# Builds dxvault-proxy-linux with native VMware VDDK (NBDSSL / HotAdd / SAN) support on Linux x64.
# Prerequisite: Download VMware Virtual Disk Development Kit (VMware-vix-disklib-*.x86_64.tar.gz)
# from Broadcom/VMware Developer Portal and unpack it or pass --sdk-tar /path/to/VMware-vix-disklib.tar.gz.

SDK_TAR=""
VDDK_DIR="/usr/lib/vmware-vix-disklib"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --sdk-tar) SDK_TAR="$2"; shift 2 ;;
    --vddk-dir) VDDK_DIR="$2"; shift 2 ;;
    *) echo "Unknown arg: $1"; exit 2 ;;
  esac
done

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

if [[ -n "$SDK_TAR" ]]; then
  echo "Unpacking VDDK SDK $SDK_TAR -> $VDDK_DIR ..."
  mkdir -p "$VDDK_DIR"
  tar -xzf "$SDK_TAR" -C "$VDDK_DIR" --strip-components=1
fi

if [[ ! -f "$VDDK_DIR/include/vixDiskLib.h" || ! -f "$VDDK_DIR/lib64/libvixDiskLib.so" ]]; then
  echo "XƏTA: VDDK SDK tapılmadı ($VDDK_DIR/include/vixDiskLib.h və lib64/libvixDiskLib.so)."
  echo "İstifadə: sudo bash build-vddk-linux.sh --sdk-tar /root/VMware-vix-disklib-8.0.x.tar.gz"
  exit 1
fi

mkdir -p /usr/include/vmware-vix-disklib
cp -f "$VDDK_DIR/include/"*.h /usr/include/vmware-vix-disklib/
echo "$VDDK_DIR/lib64" > /etc/ld.so.conf.d/vmware-vix-disklib.conf
ldconfig

export CGO_ENABLED=1
export CGO_CFLAGS="-I$VDDK_DIR/include"
export CGO_LDFLAGS="-L$VDDK_DIR/lib64 -lvixDiskLib -ldl"

cd "$REPO_ROOT/proxy"
echo "Compiling dxvault-proxy-linux (-tags vddk)..."
go build -tags vddk -o bin/dxvault-proxy-linux ./cmd/dxvault-proxy

echo "[OK] Built bin/dxvault-proxy-linux with native VDDK NBD/HotAdd!"
echo "Test etmək üçün: ./bin/dxvault-proxy-linux serve --listen :8443 --token <TOKEN>"
