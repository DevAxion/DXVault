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

// ManifestDisk describes one backed-up virtual disk and its ordered chunks.
type ManifestDisk struct {
	Key           int32              `json:"key"`
	Label         string             `json:"label"`
	FileName      string             `json:"file_name"`
	CapacityBytes int64              `json:"capacity_bytes"`
	StreamBytes   int64              `json:"stream_bytes"`
	StreamSHA256  string             `json:"stream_sha256"`
	Chunks        []ManifestChunkRef `json:"chunks"`
}

// BackupManifest is encrypted with the repository master key and stored per backup.
type BackupManifest struct {
	BackupID       string         `json:"backup_id"`
	CreatedUTC     time.Time      `json:"created_utc"`
	TargetEndpoint string         `json:"target_endpoint"`
	VMName         string         `json:"vm_name"`
	VMMoRef        string         `json:"vm_moref"`
	SnapshotName   string         `json:"snapshot_name"`
	Disks          []ManifestDisk `json:"disks"`
}

// BackupStats summarizes deduplication, compression, and throughput for a backup run.
type BackupStats struct {
	BackupID      string `json:"backup_id"`
	RawBytes      int64  `json:"raw_bytes"`
	StoredBytes   int64  `json:"stored_bytes"`
	TotalChunks   int    `json:"total_chunks"`
	UniqueChunks  int    `json:"unique_chunks"`
	DedupedChunks int    `json:"deduped_chunks"`
}
