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

## 3. Production yoxlama siyahısı

### HTTPS
`install-linux.sh --role server --tls` self-signed sertifikat yaradır (`/opt/dxvault/certs/dxvault.crt|key`).
Domen / korporativ CA sertifikatı üçün həmin iki faylı öz sertifikatınızla əvəz edin (PEM, açar şifrəsiz, `chmod 600 dxvault.key`) və:

```bash
systemctl restart dxvault-server
```

### Servis
Server `dxvault-server.service` kimi işləyir (`Restart=always`). Yoxlama: `systemctl status dxvault-server`, log: `journalctl -u dxvault-server -f`.
Proxy root kimi işləməlidir — SAN/iSCSI mount və `chattr +i` (WORM) üçün lazımdır.

### Konfiqurasiya bazasının backup-ı (avtomatik)
Server hər gün `<data-dir>/db-backups/YYYYMMDD/` qovluğuna yazır:
* `dxvault.db` — SQLite bazasının ardıcıl surəti (`VACUUM INTO`);
* `keys/` — Data-Protection açarları. **Bunlarsız bazadakı ESXi/NAS/repo şifrələri açılmır**, ona görə həmişə birlikdə saxlayın.

Son 7 gün saxlanılır. Bu qovluğu serverdən kənara (başqa NAS / S3) kopyalayın. Əl ilə dərhal backup: Admin kimi `POST /api/system/db-backup`.

Bərpa:
```bash
systemctl stop dxvault-server
cp <backup>/dxvault.db  <data-dir>/dxvault.db
cp <backup>/keys/*.xml  <data-dir>/keys/
systemctl start dxvault-server
```

### Immutability (WORM)
Backup "Immutable kilidlə" edildikdə Linux-da manifest və pack fayllarına kernel `immutable` bayrağı (`chattr +i`) qoyulur:
fayl root tərəfindən belə silinə / dəyişdirilə bilməz. Tələblər: proxy root kimi işləyir, repo ext4 / XFS / btrfs üzərindədir
(NFS/SMB-də dəstəklənmir — orada yalnız read-only bayrağı qalır). Kilid müddəti bitəndə retention / GC bayrağı özü götürür.
Yoxlama: `lsattr <repo>/packs/*.dxp | grep -- '-i-'`.

### Disk dolma xəbərdarlığı
Hər 15 dəqiqədən bir repo diskləri yoxlanır: **80%** → WARN, **90%** → CRITICAL (gündə bir dəfə). Hadisə Təhlükəsizlik jurnalına yazılır
və mail ayarlarında "Təhlükəsizlik bildirişləri" aktivdirsə email göndərilir.

### Repo bütövlüyü
Repository-lər → **Yoxla**: tam rejim bütün chunk-ları oxuyub deşifrə edir və SHA-256 yoxlayır; sürətli rejim yalnız manifest, zəncir və indeksi yoxlayır.
Ayda bir dəfə tam yoxlama tövsiyə olunur. CLI: `dxvault-proxy verify --repo <dir>` (problem olduqda exit kodu 3).

### iSCSI
Ubuntu: `apt install open-iscsi && systemctl enable --now iscsid`. IQN: `/etc/iscsi/initiatorname.iscsi`.
