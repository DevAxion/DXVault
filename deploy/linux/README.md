# DXVault Linux Proxy Appliance (Daemon + Optional VDDK NBD/HotAdd)

## 1. Standart Linux Build (VDDK-sız, HTTP-NFC + CBT Range + SSH)

```bash
cd proxy
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o dxvault-proxy-linux ./cmd/dxvault-proxy
```

## 2. VDDK NBD / HotAdd ilə Linux Build

1. VMware Developer portalından **VDDK (Virtual Disk Development Kit)** tarball-ını Linux proxy VM-ə açın (məs. `/usr/lib/vmware-vix-disklib` və `/usr/include/vmware-vix-disklib`).
2. `vddk` build tag ilə compile edin:

```bash
cd proxy
CGO_ENABLED=1 go build -tags vddk -o dxvault-proxy-linux ./cmd/dxvault-proxy
```

## 3. Daemon kimi işə salmaq (`systemd`)

```bash
sudo cp dxvault-proxy-linux /usr/local/bin/dxvault-proxy
sudo cp deploy/linux/dxvault-proxy.service /etc/systemd/system/
# /etc/systemd/system/dxvault-proxy.service içində DXVAULT_PROXY_TOKEN dəyişin
sudo systemctl daemon-reload
sudo systemctl enable --now dxvault-proxy
```

Sonra DXVault Web Konsolda **Proxy Serverlər -> + Proxy Əlavə Et** bölməsində `http://<LINUX_PROXY_IP>:8443` və token-i daxil edin.
