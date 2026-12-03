# DXVault Linux Deployment (Control Plane Server + Proxy + Agent + Optional VDDK)

## 1. Tam Linux Server Quraşdırılması (`DXVault.Server` + `dxvault-proxy` + `systemd` + HTTPS)

Ubuntu 22.04/24.04 və ya Debian 12 üzərində **.NET 10 SDK/Runtime** quraşdırıldıqdan sonra bir əmrlə quraşdırın:

```bash
# Yalnız Control Plane Server (Web Konsol + Lokal Linux Proxy + HTTPS TLS 5443)
sudo bash deploy/install-linux.sh --role server --tls

# Və ya Server + Remote Proxy + Agent hamısı birlikdə:
sudo bash deploy/install-linux.sh --role all --tls
```

- Servis: `systemctl status dxvault-server`
- Verilənlər bazası & açarlar: `/var/lib/dxvault/data`
- Default Repo qovluğu: `/var/lib/dxvault/repo`
- Web Konsol: `https://<LINUX_SERVER_IP>:5443` (və ya `http://<LINUX_SERVER_IP>:5050`)

---

## 2. Linux Proxy Appliance (Daemon + Optional VDDK NBD/HotAdd)

### Standart Linux Build (VDDK-sız, HTTP-NFC + CBT Range + SSH)

```bash
cd proxy
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o bin/dxvault-proxy-linux ./cmd/dxvault-proxy
```

### VDDK NBD / HotAdd ilə Linux Build

1. VMware Developer portalından **VDDK (Virtual Disk Development Kit)** tarball-ını Linux proxy/serverə açın (məs. `/usr/lib/vmware-vix-disklib` və `/usr/include/vmware-vix-disklib`).
2. `deploy/build-vddk-linux.sh` skriptini işlədin və ya manual compile edin:

```bash
cd proxy
CGO_ENABLED=1 go build -tags vddk -o bin/dxvault-proxy-linux ./cmd/dxvault-proxy
```

### Daemon kimi işə salmaq (`systemd`)

```bash
sudo bash deploy/install-linux.sh --role proxy --token "StrongToken123" --tls
```

Sonra DXVault Web Konsolda **Proxy Serverlər -> + Proxy Əlavə Et** bölməsində `https://<LINUX_PROXY_IP>:8443` və token-i daxil edin.
