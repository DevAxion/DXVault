# DXVault — VM Backup & Deduplication Platforması (Design)

## 1. Ümumi Arxitektura

DXVault **Control Plane** və **Data Mover** ayrımı üzərində qurulur:

- **Control Plane (`server/` — .NET 10 + Web Konsol):**
  - **Multi-Target Hypervisor Registry:** Limitsiz sayda `vCenter` və standalone `ESXi` host əlavə etmə, test etmə, şifrəli credential saxlanması (`AES-256-GCM` / DataProtection), avtomatik lisenziya/API read-only aşkarlanması.
  - **Vahid Inventory & Job İdarəetməsi:** Bütün qoşulmuş vCenter/ESXi-lərdən VM-lərin vahid cədvəldə/ağacda göstərilməsi, Job/Schedule, backup kataloqu (SQLite/PostgreSQL), retention siyasəti, RBAC və Web UI.
  - Proxy-lərlə gRPC / HTTPS (mTLS) üzərindən əlaqə saxlayır; proxy stateless işləyir — hər sorğu/tapşırıqda hansı target-ə qoşulacağını Control Plane-dən alır. Ağır disk I/O və şifrələmə serverə yüklənmir.
- **Data Mover (`proxy/` — Go):**
  - Hypervisor-a qoşulur, snapshot alır, diskləri oxuyur, FastCDC ilə chunk-layır, `zstd` ilə sıxır, `AES-256-GCM` ilə şifrələyir və repository-yə yazır.
  - Linux appliance və ya Windows service kimi işləyir.
- **Repository (`repo/` formatı):**
  - Immutable, content-addressed, dedup + compressed + encrypted obyekt saxlancı (lokal FS, SMB/NFS, gələcəkdə S3).

```text
[.NET 10 Control Plane + Web UI]
          │  (gRPC / REST jobs & metadata)
          ▼
     [Go Proxy (Data Mover)]
      ├── VADP Driver (govmomi + VDDK NBD / HttpNfcLease)  -> Lisenziyalı ESXi/vCenter
      ├── SSH Driver (vim-cmd + HTTPS datastore + zero-skip) -> Lisenziyasız ESXi
      └── Agent Driver (gələcəkdə in-guest VSS/LVM agent)
          │
          ▼
   [DXVault Repository: FastCDC -> Zstd -> AES-256-GCM]
```

---

## 2. Driver İnterfeysi (Go)

Bütün hypervisor/agent mənbələri vahid Go interfeysi arxasında işləyir:

```go
type DriverCapabilities struct {
    SupportsAPIWrite bool // VADP / snapshot / CBT API mövcuddurmu (lisenziya yoxlaması)
    SupportsCBT      bool // Changed Block Tracking dəstəyi
    TransportModes   []string // məs: ["nbd", "http-nfc"], ["ssh+https"]
}

type HypervisorDriver interface {
    Name() string
    Connect(ctx context.Context, cfg ConnectionConfig) error
    Close(ctx context.Context) error
    Capabilities(ctx context.Context) (DriverCapabilities, error)
    ListVMs(ctx context.Context) ([]VMInfo, error)

    CreateSnapshot(ctx context.Context, vmID, name string, quiesce bool) (SnapshotRef, error)
    DeleteSnapshot(ctx context.Context, vmID string, snap SnapshotRef) error
    GetChangedAreas(ctx context.Context, vmID, diskKey, changeID string) ([]DiskExtent, error) // CBT
    OpenDisk(ctx context.Context, vmID, diskKey string, snap SnapshotRef) (io.ReadCloser, error)
}
```

### Driver seçimi və lisenziya davranışı
1. **Lisenziyalı ESXi / vCenter (`vadp` driver):**
   - `govmomi` ilə `About`, `LicenseManager` və `Capability` yoxlanılır.
   - API write icazəsi varsa: Snapshot + CBT (`QueryChangedDiskAreas`) + VDDK NBD (Linux proxy) və ya `HttpNfcLease` fallback.
2. **Lisenziyasız / Free ESXi (`ssh` driver):**
   - vSphere API adətən read-only olur (`Restricted` / Free license). Inventory `govmomi` ilə oxunur, lakin backup zamanı `ssh` driver-ə keçilir:
   - `vim-cmd vmsvc/snapshot.create` ilə snapshot, ESXi `/folder/...` HTTPS (və ya SFTP) üzərindən paralel range oxuma + sıfır blokların atlanması. CBT yoxdur (tam və ya hash-əsaslı dedup incremental).
3. **In-Guest Agent (`agent` driver — sonra):**
   - Windows VSS / Linux LVM/dm-snapshot ilə OS daxilindən blok oxuma.

---

## 3. Repository Formatı

Hər repository öz `repo.json` konfiqurasiyası və unikal `repo_id`-sinə malikdir:

```text
<repo_root>/
├── repo.json                 # Format versiyası, CDC/Zstd parametrləri, Argon2id KDF salt + bükülmüş Master Key
├── index/
│   └── chunks.idx            # ChunkHash (32B) -> {PackID, Offset, CompLen, RawLen}
├── packs/
│   └── <pack_id>.dxp         # Birləşdirilmiş şifrəli chunk-lar (hər pack ~64-128 MB)
└── manifests/
    └── <vm_id>/<job_id>/<timestamp>.manifest.enc  # VM metadata, disk xəritəsi, chunk siyahısı (AES-GCM)
```

### Yazma Pipeline-ı
1. **Chunking:** FastCDC (min: `256 KiB`, avg: `1 MiB`, max: `4 MiB`).
2. **Hash & Dedup:** `BLAKE3` (və ya `SHA-256`) chunk ID; `chunks.idx`-də varsa yazılmır (global dedup).
3. **Sıxılma:** `zstd` (default level 3). Sıxılmış ölçü `>= raw` olarsa raw bayrağı ilə saxlanır.
4. **Şifrələmə:** `AES-256-GCM` (hər chunk üçün unikal 12B nonce, AAD = `repo_id || chunk_hash`).
5. **Atomiklik:** Pack və manifest əvvəlcə `.tmp` yazılır, `fsync` + atomic `rename` edilir.
6. **Retention (GFS):** Daily / Weekly / Monthly saxlama; silinən manifestlərdən sonra mark-and-sweep GC istifadəsiz pack-ları təmizləyir (repack).

---

## 4. İnkişaf Mərhələləri

- **Mərhələ 1 — Go Proxy Inventory & Connectivity (Cari):**
  - `govmomi` ilə vCenter/ESXi bağlantısı.
  - VM inventory: ad, MoRef ID, disklər (ad, datastore, thin/thick, ölçü), power state, CBT statusu (`changeTrackingEnabled`), host lisenziya/API read-only statusu.
- **Mərhələ 2 — Repository Engine + Full Backup (`HttpNfcLease` / `VDDK`):**
  - `repo` paketi (FastCDC + Zstd + AES-256-GCM + Manifest).
  - VADP snapshot + full disk oxuma + repo-ya yazma + restore test.
- **Mərhələ 3 — CBT Incremental & VDDK NBD:**
  - `QueryChangedDiskAreas` ilə incremental backup, Linux proxy-də VDDK NBD inteqrasiyası.
- **Mərhələ 4 — Free ESXi SSH Driver:**
  - `vim-cmd` snapshot + HTTPS datastore paralel oxuma + zero-block skip.
- **Mərhələ 5 — .NET 10 Control Plane & Web Konsol:**
  - Multi-target vCenter/ESXi qeydiyyatı (limitsiz sayda host/vCenter əlavə etmə, bağlantı testi, credential vault, vahid VM inventory sync).
  - Scheduler, job history, retention/GC, multi-proxy (site/VLAN əsaslı) idarəetmə, Blazor / Web UI.
- **Mərhələ 6 — In-Guest Agent:**
  - Windows/Linux agent, application-aware VSS.
