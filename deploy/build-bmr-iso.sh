#!/usr/bin/env bash
set -euo pipefail

# Builds a bootable Linux Bare-Metal Recovery (BMR) ISO embedding dxvault-agent-linux.
# Prerequisites on build host: xorriso, grub-pc-bin, grub-efi-amd64-bin, debootstrap (Ubuntu/Debian).
# Usage: sudo bash build-bmr-iso.sh --out /root/dxvault-bmr-rescue.iso

OUT_ISO="/tmp/dxvault-bmr-rescue.iso"
WORK_DIR="/tmp/dxvault-bmr-iso-work"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --out) OUT_ISO="$2"; shift 2 ;;
    --work) WORK_DIR="$2"; shift 2 ;;
    *) echo "Unknown arg: $1"; exit 2 ;;
  esac
done

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
AGENT_BIN="$REPO_ROOT/proxy/bin/dxvault-agent-linux"

if [[ ! -f "$AGENT_BIN" ]]; then
  echo "XƏTA: $AGENT_BIN tapılmadı."
  exit 1
fi

for tool in debootstrap xorriso mksquashfs; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    echo "XƏTA: '$tool' quraşdırılmayıb. Ubuntu/Debian üzərində: apt install -y debootstrap squashfs-tools xorriso grub-pc-bin grub-efi-amd64-bin"
    exit 1
  fi
done

rm -rf "$WORK_DIR"
mkdir -p "$WORK_DIR/chroot" "$WORK_DIR/iso/live" "$WORK_DIR/iso/boot/grub"

echo "[1/4] Minimal Live Linux rootfs yaradılır..."
debootstrap --variant=minbase --include=linux-image-amd64,live-boot,systemd-sysv,openssh-client,curl,parted,lvm2,cifs-utils,nfs-common bookworm "$WORK_DIR/chroot" http://deb.debian.org/debian

cp "$AGENT_BIN" "$WORK_DIR/chroot/usr/local/bin/dxvault-agent"
chmod +x "$WORK_DIR/chroot/usr/local/bin/dxvault-agent"

cat > "$WORK_DIR/chroot/usr/local/bin/dxvault-bmr" <<'EOF'
#!/usr/bin/env bash
echo "=== DXVault Bare-Metal Recovery Shell ==="
echo "Nümunə bərpa əmri:"
echo "  dxvault-agent restore-raw --repo /mnt/repo --passphrase <PAROL> --backup-id <ID> --disk-index 0 --target /dev/sda1"
lsblk -o NAME,SIZE,TYPE,FSTYPE,MOUNTPOINT
EOF
chmod +x "$WORK_DIR/chroot/usr/local/bin/dxvault-bmr"

echo "[2/4] SquashFS və kernel hazırlanır..."
cp "$WORK_DIR/chroot/boot/vmlinuz-"* "$WORK_DIR/iso/live/vmlinuz"
cp "$WORK_DIR/chroot/boot/initrd.img-"* "$WORK_DIR/iso/live/initrd"
mksquashfs "$WORK_DIR/chroot" "$WORK_DIR/iso/live/filesystem.squashfs" -e boot

echo "[3/4] GRUB konfiqurasiyası yazılır..."
cat > "$WORK_DIR/iso/boot/grub/grub.cfg" <<'EOF'
set timeout=5
menuentry "DXVault Bare-Metal Recovery Live (64-bit)" {
    linux /live/vmlinuz boot=live components quiet
    initrd /live/initrd
}
EOF

echo "[4/4] ISO yaradılır -> $OUT_ISO ..."
grub-mkrescue -o "$OUT_ISO" "$WORK_DIR/iso"
echo "[OK] Bootable BMR ISO hazırdır: $OUT_ISO"
