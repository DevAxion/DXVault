package repo

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"time"
)

// ErrBackupLocked is returned when attempting to delete an immutable backup before its retention lock expires.
var ErrBackupLocked = errors.New("backup is immutable/locked against deletion")

// shannonEntropy computes Shannon entropy in bits/byte (0.0 .. 8.0) over a byte sample.
func shannonEntropy(data []byte) float64 {
	if len(data) == 0 {
		return 0
	}
	var counts [256]int
	for _, b := range data {
		counts[b]++
	}
	total := float64(len(data))
	var ent float64
	for _, c := range counts {
		if c == 0 {
			continue
		}
		p := float64(c) / total
		ent -= p * math.Log2(p)
	}
	return ent
}

// evaluateRansomwareRisk checks new-chunk entropy and compression ratio for ransomware encryption patterns.
// Thresholds: >= 2 MiB of new unique data, average entropy >= 7.90 bits/byte, compression ratio <= 1.03.
func evaluateRansomwareRisk(rawUniqueBytes, storedBytes int64, uniqueChunks int, entropySum float64) (avgEntropy, compRatio float64, alert bool, reason string) {
	if uniqueChunks > 0 {
		avgEntropy = entropySum / float64(uniqueChunks)
	}
	if storedBytes > 0 && rawUniqueBytes > 0 {
		compRatio = float64(rawUniqueBytes) / float64(storedBytes)
	}
	if rawUniqueBytes >= 2*1024*1024 && uniqueChunks >= 1 && avgEntropy >= 7.90 && compRatio > 0 && compRatio <= 1.03 {
		alert = true
		reason = fmt.Sprintf(
			"Yüksək entropiya (%.3f bit/byte) və sıxılmayan yeni bloklar (ratio %.2fx) — mümkün ransomware şifrələnməsi!",
			avgEntropy, compRatio,
		)
	}
	return avgEntropy, compRatio, alert, reason
}

// LockBackup sets an immutable retention lock on a backup manifest and marks its file & referenced packs read-only.
func (r *Repo) LockBackup(backupID string, lockUntilUTC time.Time) (BackupManifest, error) {
	unlockFile, err := r.acquireFileLock()
	if err != nil {
		return BackupManifest{}, err
	}
	defer unlockFile()

	r.mu.Lock()
	defer r.mu.Unlock()

	m, err := r.FindBackup(backupID)
	if err != nil {
		return BackupManifest{}, err
	}
	utc := lockUntilUTC.UTC()
	m.LockedUntilUTC = &utc

	manPath := filepath.Join(r.root, "manifests", sanitizePathPart(m.VMMoRef), m.BackupID+".manifest.enc")
	// Temporarily restore write permission to update encrypted manifest before re-locking.
	_ = os.Chmod(manPath, 0o640)

	rawManifest, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return BackupManifest{}, err
	}
	nonce := randomBytes(r.aead.NonceSize())
	aad := []byte(r.cfg.RepoID + ":manifest:" + m.BackupID)
	sealed := r.aead.Seal(nil, nonce, rawManifest, aad)
	if err := atomicWriteFile(manPath, append(nonce, sealed...), 0o444); err != nil {
		return BackupManifest{}, err
	}
	_ = os.Chmod(manPath, 0o444)

	// Mark referenced pack files read-only as an extra OS-level WORM guard.
	seenPacks := make(map[string]bool)
	markPackRO := func(hash string) {
		if entry, ok := r.index[hash]; ok && !seenPacks[entry.PackID] {
			seenPacks[entry.PackID] = true
			_ = os.Chmod(filepath.Join(r.root, "packs", entry.PackID+".dxp"), 0o444)
		}
	}
	for _, d := range m.Disks {
		for _, c := range d.Chunks {
			markPackRO(c.Hash)
		}
		for _, ext := range d.Extents {
			for _, c := range ext.Chunks {
				markPackRO(c.Hash)
			}
		}
	}
	return m, nil
}

func isBackupLocked(m BackupManifest, now time.Time) bool {
	return m.LockedUntilUTC != nil && m.LockedUntilUTC.After(now)
}
