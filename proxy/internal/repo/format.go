package repo

import "time"

const (
	RepoFormatVersion = 1
	DefaultPackTarget = 64 * 1024 * 1024 // 64 MiB per pack file
)

// RepoConfig is stored unencrypted in repo.json; the master key is wrapped with Argon2id + AES-256-GCM.
type RepoConfig struct {
	Version          int       `json:"version"`
	RepoID           string    `json:"repo_id"`
	CreatedUTC       time.Time `json:"created_utc"`
	MinChunkBytes    int       `json:"min_chunk_bytes"`
	AvgChunkBytes    int       `json:"avg_chunk_bytes"`
	MaxChunkBytes    int       `json:"max_chunk_bytes"`
	PackTargetBytes  int64     `json:"pack_target_bytes"`
	KDF              string    `json:"kdf"`
	KDFSaltHex       string    `json:"kdf_salt_hex"`
	KDFTime          uint32    `json:"kdf_time"`
	KDFMemoryKiB     uint32    `json:"kdf_memory_kib"`
	KDFThreads       uint8     `json:"kdf_threads"`
	WrappedKeyNonce  string    `json:"wrapped_key_nonce_hex"`
	WrappedMasterKey string    `json:"wrapped_master_key_hex"`
}

// ChunkIndexEntry maps a chunk SHA-256 hash to its physical location in a pack file.
type ChunkIndexEntry struct {
	Hash       string `json:"hash"`
	PackID     string `json:"pack_id"`
	Offset     int64  `json:"offset"`
	StoredLen  int    `json:"stored_len"`
	RawLen     int    `json:"raw_len"`
	Compressed bool   `json:"compressed"`
}

// ManifestChunkRef references a chunk in sequential disk order.
type ManifestChunkRef struct {
	Hash   string `json:"hash"`
	RawLen int    `json:"raw_len"`
}

// ManifestExtent stores a contiguous byte range and its deduplicated chunks for CBT raw backups.
type ManifestExtent struct {
	Offset int64              `json:"offset"`
	Length int64              `json:"length"`
	Chunks []ManifestChunkRef `json:"chunks"`
}

// ManifestDisk describes one backed-up virtual disk and its ordered chunks or extents.
type ManifestDisk struct {
	Key           int32              `json:"key"`
	Label         string             `json:"label"`
	FileName      string             `json:"file_name"`
	CapacityBytes int64              `json:"capacity_bytes"`
	StreamBytes   int64              `json:"stream_bytes"`
	StreamSHA256  string             `json:"stream_sha256,omitempty"`
	ChangeID      string             `json:"change_id,omitempty"`
	Chunks        []ManifestChunkRef `json:"chunks,omitempty"`
	Extents       []ManifestExtent   `json:"extents,omitempty"`
}

// BackupManifest is encrypted with the repository master key and stored per backup.
type BackupManifest struct {
	BackupID       string         `json:"backup_id"`
	CreatedUTC     time.Time      `json:"created_utc"`
	LockedUntilUTC *time.Time     `json:"locked_until_utc,omitempty"`
	EntropyScore   float64        `json:"entropy_score,omitempty"`
	CompressRatio  float64        `json:"compress_ratio,omitempty"`
	EntropyAlert   bool           `json:"entropy_alert,omitempty"`
	AnomalyReason  string         `json:"anomaly_reason,omitempty"`
	BackupType     string         `json:"backup_type,omitempty"`
	ParentBackupID string         `json:"parent_backup_id,omitempty"`
	DiskFormat     string         `json:"disk_format,omitempty"`
	TargetEndpoint string         `json:"target_endpoint"`
	VMName         string         `json:"vm_name"`
	VMMoRef        string         `json:"vm_moref"`
	GuestID        string         `json:"guest_id,omitempty"`
	Firmware       string         `json:"firmware,omitempty"`
	Controller     string         `json:"controller,omitempty"`
	SnapshotName   string         `json:"snapshot_name"`
	Disks          []ManifestDisk `json:"disks"`
	// Files is the full file catalog of a "fileshare" backup (every file, unchanged ones reuse earlier chunk refs).
	Files     []ManifestFile  `json:"files,omitempty"`
	FileShare *FileShareStats `json:"fileshare,omitempty"`
}

// BackupStats summarizes deduplication, compression, entropy, and throughput for a backup run.
type BackupStats struct {
	BackupID      string  `json:"backup_id"`
	RawBytes      int64   `json:"raw_bytes"`
	StoredBytes   int64   `json:"stored_bytes"`
	TotalChunks   int     `json:"total_chunks"`
	UniqueChunks  int     `json:"unique_chunks"`
	DedupedChunks int     `json:"deduped_chunks"`
	EntropyScore  float64 `json:"entropy_score"`
	CompressRatio float64 `json:"compress_ratio"`
	EntropyAlert  bool    `json:"entropy_alert"`
	AnomalyReason string  `json:"anomaly_reason,omitempty"`
}
