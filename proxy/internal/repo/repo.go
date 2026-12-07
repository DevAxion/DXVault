package repo

import (
	"bufio"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/klauspost/compress/zstd"
	"golang.org/x/crypto/argon2"
)

// Repo provides encrypted, compressed, deduplicated backup storage and restore.
type Repo struct {
	root      string
	cfg       RepoConfig
	masterKey []byte
	aead      cipher.AEAD
	chunker   *Chunker
	encoder   *zstd.Encoder
	decoder   *zstd.Decoder

	mu    sync.Mutex
	index map[string]ChunkIndexEntry
}

// Init creates a new repository directory structure and wraps a random 256-bit master key.
func Init(root, passphrase string) (*Repo, error) {
	if strings.TrimSpace(passphrase) == "" {
		return nil, errors.New("repository passphrase is required")
	}
	cfgPath := filepath.Join(root, "repo.json")
	if _, err := os.Stat(cfgPath); err == nil {
		return nil, fmt.Errorf("repository already exists at %s", root)
	}

	for _, sub := range []string{"index", "packs", "manifests"} {
		if err := os.MkdirAll(filepath.Join(root, sub), 0o750); err != nil {
			return nil, fmt.Errorf("create repo directory %s: %w", sub, err)
		}
	}

	repoIDBytes := randomBytes(16)
	salt := randomBytes(16)
	masterKey := randomBytes(32)
	repoID := hex.EncodeToString(repoIDBytes)

	const (
		kdfTime   = uint32(2)
		kdfMemKiB = uint32(64 * 1024)
		kdfThread = uint8(2)
	)
	kek := argon2.IDKey([]byte(passphrase), salt, kdfTime, kdfMemKiB, kdfThread, 32)
	kekAEAD, err := newGCM(kek)
	if err != nil {
		return nil, err
	}
	nonce := randomBytes(kekAEAD.NonceSize())
	wrapped := kekAEAD.Seal(nil, nonce, masterKey, []byte(repoID))

	cfg := RepoConfig{
		Version:          RepoFormatVersion,
		RepoID:           repoID,
		CreatedUTC:       time.Now().UTC(),
		MinChunkBytes:    DefaultMinChunk,
		AvgChunkBytes:    DefaultAvgChunk,
		MaxChunkBytes:    DefaultMaxChunk,
		PackTargetBytes:  DefaultPackTarget,
		KDF:              "argon2id",
		KDFSaltHex:       hex.EncodeToString(salt),
		KDFTime:          kdfTime,
		KDFMemoryKiB:     kdfMemKiB,
		KDFThreads:       kdfThread,
		WrappedKeyNonce:  hex.EncodeToString(nonce),
		WrappedMasterKey: hex.EncodeToString(wrapped),
	}

	rawCfg, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return nil, err
	}
	if err := atomicWriteFile(cfgPath, rawCfg, 0o600); err != nil {
		return nil, err
	}

	// Touch empty chunks.idx cleanly.
	idxPath := filepath.Join(root, "index", "chunks.idx")
	if err := atomicWriteFile(idxPath, nil, 0o640); err != nil {
		return nil, err
	}

	return Open(root, passphrase)
}

// Open unlocks an existing repository and loads its chunk index into memory.
func Open(root, passphrase string) (*Repo, error) {
	if strings.TrimSpace(passphrase) == "" {
		return nil, errors.New("repository passphrase is required")
	}

	rawCfg, err := os.ReadFile(filepath.Join(root, "repo.json"))
	if err != nil {
		return nil, fmt.Errorf("read repo.json: %w", err)
	}
	var cfg RepoConfig
	if err := json.Unmarshal(rawCfg, &cfg); err != nil {
		return nil, fmt.Errorf("parse repo.json: %w", err)
	}
	if cfg.Version != RepoFormatVersion {
		return nil, fmt.Errorf("unsupported repo version %d", cfg.Version)
	}

	salt, err := hex.DecodeString(cfg.KDFSaltHex)
	if err != nil {
		return nil, fmt.Errorf("decode KDF salt: %w", err)
	}
	nonce, err := hex.DecodeString(cfg.WrappedKeyNonce)
	if err != nil {
		return nil, fmt.Errorf("decode key nonce: %w", err)
	}
	wrapped, err := hex.DecodeString(cfg.WrappedMasterKey)
	if err != nil {
		return nil, fmt.Errorf("decode wrapped key: %w", err)
	}

	kek := argon2.IDKey([]byte(passphrase), salt, cfg.KDFTime, cfg.KDFMemoryKiB, cfg.KDFThreads, 32)
	kekAEAD, err := newGCM(kek)
	if err != nil {
		return nil, err
	}
	masterKey, err := kekAEAD.Open(nil, nonce, wrapped, []byte(cfg.RepoID))
	if err != nil {
		return nil, errors.New("invalid repository passphrase or corrupted repo.json")
	}

	aead, err := newGCM(masterKey)
	if err != nil {
		return nil, err
	}
	enc, err := zstd.NewWriter(nil, zstd.WithEncoderLevel(zstd.SpeedDefault))
	if err != nil {
		return nil, err
	}
	dec, err := zstd.NewReader(nil)
	if err != nil {
		enc.Close()
		return nil, err
	}

	r := &Repo{
		root:      root,
		cfg:       cfg,
		masterKey: masterKey,
		aead:      aead,
		chunker:   NewChunker(cfg.MinChunkBytes, cfg.AvgChunkBytes, cfg.MaxChunkBytes),
		encoder:   enc,
		decoder:   dec,
		index:     make(map[string]ChunkIndexEntry),
	}
	if err := r.loadIndex(); err != nil {
		r.Close()
		return nil, err
	}
	return r, nil
}

// Root returns the repository root directory path.
func (r *Repo) Root() string {
	return r.root
}

// Close releases zstd encoder/decoder resources.
func (r *Repo) Close() error {
	if r.encoder != nil {
		_ = r.encoder.Close()
	}
	if r.decoder != nil {
		r.decoder.Close()
	}
	return nil
}

func (r *Repo) loadIndex() error {
	idxPath := filepath.Join(r.root, "index", "chunks.idx")
	f, err := os.Open(idxPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("open chunks.idx: %w", err)
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var entry ChunkIndexEntry
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			return fmt.Errorf("corrupt index line: %w", err)
		}
		r.index[entry.Hash] = entry
	}
	return sc.Err()
}

// BackupSession streams one or more disks into encrypted pack files and writes a manifest on Commit.
type BackupSession struct {
	repo           *Repo
	manifest       BackupManifest
	stats          BackupStats
	packID         string
	packTmp        string
	packFile       *os.File
	packOffset     int64
	pendingIdx     []ChunkIndexEntry
	rawUniqueBytes int64
	entropySum     float64
	closed         bool
}

// BeginBackup starts a new backup session for a VM.
func (r *Repo) BeginBackup(vmName, vmMoRef, endpoint, snapshotName string) (*BackupSession, error) {
	now := time.Now().UTC()
	backupID := now.Format("20060102T150405Z") + "-" + hex.EncodeToString(randomBytes(4))
	return &BackupSession{
		repo: r,
		manifest: BackupManifest{
			BackupID:       backupID,
			CreatedUTC:     now,
			BackupType:     "full",
			DiskFormat:     "stream-vmdk",
			TargetEndpoint: endpoint,
			VMName:         vmName,
			VMMoRef:        vmMoRef,
			SnapshotName:   snapshotName,
		},
		stats: BackupStats{BackupID: backupID},
	}, nil
}

// SetChainMetadata configures backup_type ("full"|"incremental"), parent_backup_id, and disk_format ("stream-vmdk"|"raw-cbt").
func (s *BackupSession) SetChainMetadata(backupType, parentBackupID, diskFormat string) {
	if backupType != "" {
		s.manifest.BackupType = backupType
	}
	s.manifest.ParentBackupID = parentBackupID
	if diskFormat != "" {
		s.manifest.DiskFormat = diskFormat
	}
}

// SetVMHardwareMetadata records original hypervisor guestId, firmware ("bios"|"efi"), and primary disk controller.
func (s *BackupSession) SetVMHardwareMetadata(guestID, firmware, controller string) {
	if guestID != "" {
		s.manifest.GuestID = guestID
	}
	if firmware != "" {
		s.manifest.Firmware = firmware
	}
	if controller != "" {
		s.manifest.Controller = controller
	}
}

// WriteExtent ingests a single CBT byte range at offset, deduplicating and encrypting its chunks.
func (s *BackupSession) WriteExtent(disk *ManifestDisk, offset int64, src io.Reader) (int64, error) {
	if s.closed {
		return 0, errors.New("backup session is already closed")
	}

	var extentBytes int64
	var chunkRefs []ManifestChunkRef

	err := s.repo.chunker.Split(src, func(chunk []byte) error {
		extentBytes += int64(len(chunk))
		ref, err := s.ingestChunk(chunk)
		if err != nil {
			return err
		}
		chunkRefs = append(chunkRefs, ref)
		return nil
	})
	if err != nil {
		return extentBytes, err
	}

	disk.StreamBytes += extentBytes
	if extentBytes > 0 {
		disk.Extents = append(disk.Extents, ManifestExtent{
			Offset: offset,
			Length: extentBytes,
			Chunks: chunkRefs,
		})
	}
	return extentBytes, nil
}

// AddDiskRecord appends a completed raw-cbt ManifestDisk to the session manifest.
func (s *BackupSession) AddDiskRecord(disk ManifestDisk) {
	s.manifest.Disks = append(s.manifest.Disks, disk)
}

func (s *BackupSession) ingestChunk(chunk []byte) (ManifestChunkRef, error) {
	sum := sha256.Sum256(chunk)
	hashHex := hex.EncodeToString(sum[:])

	s.stats.RawBytes += int64(len(chunk))
	s.stats.TotalChunks++

	s.repo.mu.Lock()
	_, exists := s.repo.index[hashHex]
	s.repo.mu.Unlock()
	if !exists {
		for _, p := range s.pendingIdx {
			if p.Hash == hashHex {
				exists = true
				break
			}
		}
	}

	if exists {
		s.stats.DedupedChunks++
	} else {
		// Sample up to 64 KiB for fast Shannon entropy estimation.
		sample := chunk
		if len(sample) > 64*1024 {
			sample = sample[:64*1024]
		}
		s.entropySum += shannonEntropy(sample)
		s.rawUniqueBytes += int64(len(chunk))

		if err := s.writeNewChunk(hashHex, chunk); err != nil {
			return ManifestChunkRef{}, err
		}
		s.stats.UniqueChunks++
	}

	return ManifestChunkRef{
		Hash:   hashHex,
		RawLen: len(chunk),
	}, nil
}

// WriteDisk ingests a disk stream, chunks with FastCDC, deduplicates, compresses, encrypts, and packs.
func (s *BackupSession) WriteDisk(key int32, label, fileName string, capacityBytes int64, src io.Reader) (ManifestDisk, error) {
	if s.closed {
		return ManifestDisk{}, errors.New("backup session is already closed")
	}

	streamHash := sha256.New()
	var streamBytes int64
	var chunkRefs []ManifestChunkRef

	tee := io.TeeReader(src, streamHash)
	err := s.repo.chunker.Split(tee, func(chunk []byte) error {
		streamBytes += int64(len(chunk))
		ref, err := s.ingestChunk(chunk)
		if err != nil {
			return err
		}
		chunkRefs = append(chunkRefs, ref)
		return nil
	})
	if err != nil {
		return ManifestDisk{}, err
	}

	disk := ManifestDisk{
		Key:           key,
		Label:         label,
		FileName:      fileName,
		CapacityBytes: capacityBytes,
		StreamBytes:   streamBytes,
		StreamSHA256:  hex.EncodeToString(streamHash.Sum(nil)),
		Chunks:        chunkRefs,
	}
	s.manifest.Disks = append(s.manifest.Disks, disk)
	return disk, nil
}

func (s *BackupSession) writeNewChunk(hashHex string, raw []byte) error {
	if s.packFile == nil || s.packOffset >= s.repo.cfg.PackTargetBytes {
		if err := s.rotatePack(); err != nil {
			return err
		}
	}

	payload := raw
	compressed := false
	comp := s.repo.encoder.EncodeAll(raw, nil)
	if len(comp) < len(raw) {
		payload = comp
		compressed = true
	}

	nonce := randomBytes(s.repo.aead.NonceSize())
	aad := []byte(s.repo.cfg.RepoID + ":" + hashHex)
	sealed := s.repo.aead.Seal(nil, nonce, payload, aad)

	// Pack record layout: [nonce (12B)][ciphertext+tag]
	offset := s.packOffset
	if _, err := s.packFile.Write(nonce); err != nil {
		return err
	}
	if _, err := s.packFile.Write(sealed); err != nil {
		return err
	}

	recordLen := int64(len(nonce) + len(sealed))
	s.packOffset += recordLen
	s.stats.StoredBytes += recordLen

	s.pendingIdx = append(s.pendingIdx, ChunkIndexEntry{
		Hash:       hashHex,
		PackID:     s.packID,
		Offset:     offset,
		StoredLen:  len(sealed),
		RawLen:     len(raw),
		Compressed: compressed,
	})
	return nil
}

func (s *BackupSession) rotatePack() error {
	if err := s.flushCurrentPack(); err != nil {
		return err
	}
	s.packID = hex.EncodeToString(randomBytes(16))
	s.packTmp = filepath.Join(s.repo.root, "packs", s.packID+".dxp.tmp")
	f, err := os.OpenFile(s.packTmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o640)
	if err != nil {
		return fmt.Errorf("create pack file: %w", err)
	}
	s.packFile = f
	s.packOffset = 0
	return nil
}

func (s *BackupSession) flushCurrentPack() error {
	if s.packFile == nil {
		return nil
	}
	if err := s.packFile.Sync(); err != nil {
		_ = s.packFile.Close()
		return err
	}
	if err := s.packFile.Close(); err != nil {
		return err
	}
	finalPack := filepath.Join(s.repo.root, "packs", s.packID+".dxp")
	if err := os.Rename(s.packTmp, finalPack); err != nil {
		return err
	}
	s.packFile = nil
	s.packTmp = ""
	return nil
}

// Commit finalizes all pack files, appends new chunk index entries, and writes the encrypted manifest.
func (s *BackupSession) Commit() (BackupManifest, BackupStats, error) {
	if s.closed {
		return BackupManifest{}, BackupStats{}, errors.New("backup session already closed")
	}
	defer func() { s.closed = true }()

	if err := s.flushCurrentPack(); err != nil {
		return BackupManifest{}, BackupStats{}, err
	}

	unlockFile, err := s.repo.acquireFileLock()
	if err != nil {
		return BackupManifest{}, BackupStats{}, err
	}
	defer unlockFile()

	if len(s.pendingIdx) > 0 {
		s.repo.mu.Lock()
		_ = s.repo.loadIndex()
		idxPath := filepath.Join(s.repo.root, "index", "chunks.idx")
		f, err := os.OpenFile(idxPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o640)
		if err != nil {
			s.repo.mu.Unlock()
			return BackupManifest{}, BackupStats{}, err
		}
		for _, entry := range s.pendingIdx {
			line, _ := json.Marshal(entry)
			if _, err := f.Write(append(line, '\n')); err != nil {
				_ = f.Close()
				s.repo.mu.Unlock()
				return BackupManifest{}, BackupStats{}, err
			}
			s.repo.index[entry.Hash] = entry
		}
		if err := f.Sync(); err != nil {
			_ = f.Close()
			s.repo.mu.Unlock()
			return BackupManifest{}, BackupStats{}, err
		}
		_ = f.Close()
		s.repo.mu.Unlock()
	}

	avgEnt, compRatio, entAlert, entReason := evaluateRansomwareRisk(
		s.rawUniqueBytes, s.stats.StoredBytes, s.stats.UniqueChunks, s.entropySum,
	)
	s.stats.EntropyScore = avgEnt
	s.stats.CompressRatio = compRatio
	s.stats.EntropyAlert = entAlert
	s.stats.AnomalyReason = entReason
	s.manifest.EntropyScore = avgEnt
	s.manifest.CompressRatio = compRatio
	s.manifest.EntropyAlert = entAlert
	s.manifest.AnomalyReason = entReason

	rawManifest, err := json.MarshalIndent(s.manifest, "", "  ")
	if err != nil {
		return BackupManifest{}, BackupStats{}, err
	}
	nonce := randomBytes(s.repo.aead.NonceSize())
	aad := []byte(s.repo.cfg.RepoID + ":manifest:" + s.manifest.BackupID)
	sealed := s.repo.aead.Seal(nil, nonce, rawManifest, aad)
	blob := append(nonce, sealed...)

	vmDir := filepath.Join(s.repo.root, "manifests", sanitizePathPart(s.manifest.VMMoRef))
	if err := os.MkdirAll(vmDir, 0o750); err != nil {
		return BackupManifest{}, BackupStats{}, err
	}
	manPath := filepath.Join(vmDir, s.manifest.BackupID+".manifest.enc")
	if err := atomicWriteFile(manPath, blob, 0o640); err != nil {
		return BackupManifest{}, BackupStats{}, err
	}

	return s.manifest, s.stats, nil
}

// Abort cleans up any temporary uncommitted pack file.
func (s *BackupSession) Abort() {
	if s.closed {
		return
	}
	s.closed = true
	if s.packFile != nil {
		_ = s.packFile.Close()
		s.packFile = nil
	}
	if s.packTmp != "" {
		_ = os.Remove(s.packTmp)
	}
}

// ListBackups decrypts and lists all backup manifests stored in the repository.
func (r *Repo) ListBackups() ([]BackupManifest, error) {
	manRoot := filepath.Join(r.root, "manifests")
	var out []BackupManifest

	err := filepath.WalkDir(manRoot, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(d.Name(), ".manifest.enc") {
			return err
		}
		backupID := strings.TrimSuffix(d.Name(), ".manifest.enc")
		m, err := r.readManifestFile(p, backupID)
		if err != nil {
			return err
		}
		out = append(out, m)
		return nil
	})
	if err != nil {
		return nil, err
	}

	sort.Slice(out, func(i, j int) bool {
		return out[i].CreatedUTC.After(out[j].CreatedUTC)
	})
	return out, nil
}

// FindBackup locates and decrypts a backup manifest by BackupID.
func (r *Repo) FindBackup(backupID string) (BackupManifest, error) {
	manRoot := filepath.Join(r.root, "manifests")
	targetName := backupID + ".manifest.enc"
	var found string

	_ = filepath.WalkDir(manRoot, func(p string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() && d.Name() == targetName {
			found = p
			return filepath.SkipAll
		}
		return nil
	})

	if found == "" {
		return BackupManifest{}, fmt.Errorf("backup %q not found", backupID)
	}
	return r.readManifestFile(found, backupID)
}

// FindLatestCBTBackup finds the newest raw-cbt backup for a VM so the next run can be incremental.
func (r *Repo) FindLatestCBTBackup(vmMoRef string) (*BackupManifest, error) {
	all, err := r.ListBackups()
	if err != nil {
		return nil, err
	}
	for i := range all {
		m := &all[i]
		if m.VMMoRef == vmMoRef && m.DiskFormat == "raw-cbt" && len(m.Disks) > 0 {
			return m, nil
		}
	}
	return nil, nil
}

// ResolveChain returns the ordered manifest chain from base full backup to target backupID.
func (r *Repo) ResolveChain(backupID string) ([]BackupManifest, error) {
	var rev []BackupManifest
	seen := make(map[string]bool)
	curID := backupID

	for curID != "" {
		if seen[curID] {
			return nil, fmt.Errorf("cycle detected in backup chain at %s", curID)
		}
		seen[curID] = true

		m, err := r.FindBackup(curID)
		if err != nil {
			return nil, err
		}
		rev = append(rev, m)
		curID = m.ParentBackupID
	}

	// Reverse so index 0 is the base full backup.
	for i, j := 0, len(rev)-1; i < j; i, j = i+1, j-1 {
		rev[i], rev[j] = rev[j], rev[i]
	}
	return rev, nil
}

// RestoreDiskToFile restores either a stream-vmdk backup or a raw-cbt incremental chain into outPath.
func (r *Repo) RestoreDiskToFile(backupID string, diskIdx int, outPath string) (ManifestDisk, error) {
	m, err := r.FindBackup(backupID)
	if err != nil {
		return ManifestDisk{}, err
	}
	if diskIdx < 0 || diskIdx >= len(m.Disks) {
		return ManifestDisk{}, fmt.Errorf("disk index %d out of range (0..%d)", diskIdx, len(m.Disks)-1)
	}

	f, err := os.OpenFile(outPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o640)
	if err != nil {
		return ManifestDisk{}, err
	}
	defer f.Close()

	if m.DiskFormat != "raw-cbt" {
		disk, err := r.RestoreDisk(backupID, diskIdx, f)
		if err != nil {
			return ManifestDisk{}, err
		}
		return disk, f.Sync()
	}

	chain, err := r.ResolveChain(backupID)
	if err != nil {
		return ManifestDisk{}, err
	}

	targetDisk := m.Disks[diskIdx]
	if targetDisk.CapacityBytes > 0 {
		if err := f.Truncate(targetDisk.CapacityBytes); err != nil {
			return ManifestDisk{}, fmt.Errorf("pre-size restored raw disk: %w", err)
		}
	}

	openPacks := make(map[string]*os.File)
	defer func() {
		for _, pf := range openPacks {
			_ = pf.Close()
		}
	}()

	for _, step := range chain {
		if diskIdx >= len(step.Disks) {
			return ManifestDisk{}, fmt.Errorf("backup %s missing disk index %d in chain", step.BackupID, diskIdx)
		}
		d := step.Disks[diskIdx]
		for _, ext := range d.Extents {
			if _, err := f.Seek(ext.Offset, io.SeekStart); err != nil {
				return ManifestDisk{}, fmt.Errorf("seek to offset %d: %w", ext.Offset, err)
			}
			for _, ref := range ext.Chunks {
				plain, err := r.readAndVerifyChunk(openPacks, ref)
				if err != nil {
					return ManifestDisk{}, err
				}
				if _, err := f.Write(plain); err != nil {
					return ManifestDisk{}, err
				}
			}
		}
	}

	if err := f.Sync(); err != nil {
		return ManifestDisk{}, err
	}
	return targetDisk, nil
}

// RestoreDisk reads, decrypts, decompresses, and SHA-256 verifies a stream-vmdk disk from a backup.
func (r *Repo) RestoreDisk(backupID string, diskIdx int, dst io.Writer) (ManifestDisk, error) {
	m, err := r.FindBackup(backupID)
	if err != nil {
		return ManifestDisk{}, err
	}
	if diskIdx < 0 || diskIdx >= len(m.Disks) {
		return ManifestDisk{}, fmt.Errorf("disk index %d out of range (0..%d)", diskIdx, len(m.Disks)-1)
	}
	if m.DiskFormat == "raw-cbt" {
		return ManifestDisk{}, errors.New("raw-cbt backups require RestoreDiskToFile for random-offset chain replay")
	}

	disk := m.Disks[diskIdx]
	streamHash := sha256.New()
	openPacks := make(map[string]*os.File)
	defer func() {
		for _, f := range openPacks {
			_ = f.Close()
		}
	}()

	for _, ref := range disk.Chunks {
		plain, err := r.readAndVerifyChunk(openPacks, ref)
		if err != nil {
			return ManifestDisk{}, err
		}
		if _, err := streamHash.Write(plain); err != nil {
			return ManifestDisk{}, err
		}
		if _, err := dst.Write(plain); err != nil {
			return ManifestDisk{}, err
		}
	}

	gotStreamHash := hex.EncodeToString(streamHash.Sum(nil))
	if gotStreamHash != disk.StreamSHA256 {
		return ManifestDisk{}, fmt.Errorf("restored disk stream SHA-256 mismatch: got %s want %s", gotStreamHash, disk.StreamSHA256)
	}
	return disk, nil
}

func (r *Repo) readAndVerifyChunk(openPacks map[string]*os.File, ref ManifestChunkRef) ([]byte, error) {
	r.mu.Lock()
	entry, ok := r.index[ref.Hash]
	r.mu.Unlock()
	if !ok {
		return nil, fmt.Errorf("missing chunk %s in index", ref.Hash)
	}

	pf, ok := openPacks[entry.PackID]
	if !ok {
		packPath := filepath.Join(r.root, "packs", entry.PackID+".dxp")
		var err error
		pf, err = os.Open(packPath)
		if err != nil {
			return nil, fmt.Errorf("open pack %s: %w", entry.PackID, err)
		}
		openPacks[entry.PackID] = pf
	}

	nonceSize := r.aead.NonceSize()
	buf := make([]byte, nonceSize+entry.StoredLen)
	if _, err := pf.ReadAt(buf, entry.Offset); err != nil {
		return nil, fmt.Errorf("read chunk %s from pack %s: %w", ref.Hash, entry.PackID, err)
	}

	aad := []byte(r.cfg.RepoID + ":" + ref.Hash)
	payload, err := r.aead.Open(nil, buf[:nonceSize], buf[nonceSize:], aad)
	if err != nil {
		return nil, fmt.Errorf("decrypt chunk %s: %w", ref.Hash, err)
	}

	plain := payload
	if entry.Compressed {
		plain, err = r.decoder.DecodeAll(payload, nil)
		if err != nil {
			return nil, fmt.Errorf("decompress chunk %s: %w", ref.Hash, err)
		}
	}

	sum := sha256.Sum256(plain)
	if hex.EncodeToString(sum[:]) != ref.Hash {
		return nil, fmt.Errorf("chunk hash mismatch for %s", ref.Hash)
	}
	return plain, nil
}

func (r *Repo) readManifestFile(path, backupID string) (BackupManifest, error) {
	blob, err := os.ReadFile(path)
	if err != nil {
		return BackupManifest{}, err
	}
	nonceSize := r.aead.NonceSize()
	if len(blob) <= nonceSize {
		return BackupManifest{}, fmt.Errorf("corrupt manifest %s", path)
	}
	aad := []byte(r.cfg.RepoID + ":manifest:" + backupID)
	plain, err := r.aead.Open(nil, blob[:nonceSize], blob[nonceSize:], aad)
	if err != nil {
		return BackupManifest{}, fmt.Errorf("decrypt manifest %s: %w", backupID, err)
	}
	var m BackupManifest
	if err := json.Unmarshal(plain, &m); err != nil {
		return BackupManifest{}, err
	}
	return m, nil
}

func newGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func randomBytes(n int) []byte {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return b
}

func atomicWriteFile(path string, data []byte, perm os.FileMode) error {
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, perm)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, path)
}

func sanitizePathPart(s string) string {
	s = strings.TrimSpace(s)
	s = strings.ReplaceAll(s, "/", "_")
	s = strings.ReplaceAll(s, "\\", "_")
	s = strings.ReplaceAll(s, ":", "_")
	if s == "" {
		return "unknown"
	}
	return s
}
