package repo

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"time"
)

// RetentionPolicy defines GFS (Grandfather-Father-Son) retention counts per VM.
type RetentionPolicy struct {
	KeepLast    int `json:"keep_last"`
	KeepDaily   int `json:"keep_daily"`
	KeepWeekly  int `json:"keep_weekly"`
	KeepMonthly int `json:"keep_monthly"`
	KeepYearly  int `json:"keep_yearly,omitempty"`
	// KeepWithinDays keeps EVERY backup taken within N days of the newest
	// backup (e.g. all hourly points for 60 days), on top of the GFS buckets.
	KeepWithinDays int `json:"keep_within_days,omitempty"`
}

// RetentionResult summarizes expired manifests deleted and optional GC stats.
type RetentionResult struct {
	KeptBackupIDs    []string `json:"kept_backup_ids"`
	DeletedBackupIDs []string `json:"deleted_backup_ids"`
	SkippedProtected []string `json:"skipped_protected_ancestors,omitempty"`
	GC               *GCStats `json:"gc,omitempty"`
}

// GCStats summarizes garbage collection and pack compaction results.
type GCStats struct {
	ManifestsScanned  int   `json:"manifests_scanned"`
	LiveChunks        int   `json:"live_chunks"`
	DeadChunksRemoved int   `json:"dead_chunks_removed"`
	PacksDeleted      int   `json:"packs_deleted"`
	PacksRepacked     int   `json:"packs_repacked"`
	BytesReclaimed    int64 `json:"bytes_reclaimed"`
}

// DeleteBackup removes a backup manifest if no other backup depends on it via ParentBackupID.
func (r *Repo) DeleteBackup(backupID string) error {
	unlockFile, err := r.acquireFileLock()
	if err != nil {
		return err
	}
	defer unlockFile()

	r.mu.Lock()
	defer r.mu.Unlock()

	all, err := r.ListBackups()
	if err != nil {
		return err
	}

	var target *BackupManifest
	for i := range all {
		if all[i].BackupID == backupID {
			target = &all[i]
		} else if all[i].ParentBackupID == backupID {
			return fmt.Errorf("cannot delete backup %s: incremental backup %s depends on it", backupID, all[i].BackupID)
		}
	}
	if target == nil {
		return fmt.Errorf("backup %q not found", backupID)
	}
	if isBackupLocked(*target, time.Now().UTC()) {
		return fmt.Errorf("%w until %s", ErrBackupLocked, target.LockedUntilUTC.Format(time.RFC3339))
	}

	manPath := filepath.Join(r.root, "manifests", sanitizePathPart(target.VMMoRef), target.BackupID+".manifest.enc")
	_ = setImmutable(manPath, false)
	_ = os.Chmod(manPath, 0o640)
	if err := os.Remove(manPath); err != nil {
		return fmt.Errorf("remove manifest %s: %w", manPath, err)
	}
	return nil
}

// ApplyRetention deletes expired backup manifests according to policy while preserving incremental chains.
// If vmMoRef is empty, retention is evaluated per VM across all VMs in the repository.
func (r *Repo) ApplyRetention(policy RetentionPolicy, vmMoRef string, runGC bool) (RetentionResult, error) {
	if policy.KeepLast <= 0 && policy.KeepDaily <= 0 && policy.KeepWeekly <= 0 && policy.KeepMonthly <= 0 && policy.KeepYearly <= 0 && policy.KeepWithinDays <= 0 {
		policy.KeepLast = 1
	}

	unlockFile, err := r.acquireFileLock()
	if err != nil {
		return RetentionResult{}, err
	}
	defer unlockFile()

	r.mu.Lock()
	all, err := r.ListBackups()
	if err != nil {
		r.mu.Unlock()
		return RetentionResult{}, err
	}

	byID := make(map[string]BackupManifest, len(all))
	byVM := make(map[string][]BackupManifest)
	for _, m := range all {
		byID[m.BackupID] = m
		if vmMoRef == "" || m.VMMoRef == vmMoRef {
			byVM[m.VMMoRef] = append(byVM[m.VMMoRef], m)
		}
	}

	now := time.Now().UTC()
	keepSet := make(map[string]bool)
	for _, m := range all {
		if isBackupLocked(m, now) {
			keepSet[m.BackupID] = true
		}
	}
	for _, vmBackups := range byVM {
		for _, id := range selectGFSKeptIDs(vmBackups, policy) {
			keepSet[id] = true
		}
	}

	// Protect any ancestor in ParentBackupID chain of a kept backup!
	protectedAncestors := make(map[string]bool)
	for id := range keepSet {
		cur := byID[id].ParentBackupID
		seen := map[string]bool{id: true}
		for cur != "" && !seen[cur] {
			seen[cur] = true
			if !keepSet[cur] {
				protectedAncestors[cur] = true
			}
			keepSet[cur] = true
			cur = byID[cur].ParentBackupID
		}
	}

	var res RetentionResult
	for _, vmBackups := range byVM {
		for _, m := range vmBackups {
			if keepSet[m.BackupID] {
				if protectedAncestors[m.BackupID] {
					res.SkippedProtected = append(res.SkippedProtected, m.BackupID)
				} else {
					res.KeptBackupIDs = append(res.KeptBackupIDs, m.BackupID)
				}
				continue
			}

			manPath := filepath.Join(r.root, "manifests", sanitizePathPart(m.VMMoRef), m.BackupID+".manifest.enc")
			_ = setImmutable(manPath, false)
			_ = os.Chmod(manPath, 0o640)
			if err := os.Remove(manPath); err != nil {
				r.mu.Unlock()
				return res, fmt.Errorf("remove expired manifest %s: %w", m.BackupID, err)
			}
			res.DeletedBackupIDs = append(res.DeletedBackupIDs, m.BackupID)
		}
	}
	r.mu.Unlock()

	if runGC {
		gcStats, err := r.gcLocked()
		if err != nil {
			return res, err
		}
		res.GC = &gcStats
	}
	return res, nil
}

// GC removes unreferenced chunks, compacts partially-used pack files, and rewrites chunks.idx atomically.
func (r *Repo) GC() (GCStats, error) {
	unlockFile, err := r.acquireFileLock()
	if err != nil {
		return GCStats{}, err
	}
	defer unlockFile()
	return r.gcLocked()
}

func (r *Repo) gcLocked() (GCStats, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	_ = r.loadIndex()

	var stats GCStats
	manifests, err := r.ListBackups()
	if err != nil {
		return stats, err
	}
	stats.ManifestsScanned = len(manifests)

	now := time.Now().UTC()
	liveHashes := make(map[string]bool)
	lockedHashes := make(map[string]bool)
	for _, m := range manifests {
		locked := isBackupLocked(m, now)
		forEachChunkRef(m, func(ref ManifestChunkRef) {
			liveHashes[ref.Hash] = true
			if locked {
				lockedHashes[ref.Hash] = true
			}
		})
	}

	// Partition index entries by packID and detect packs with dead chunks.
	packLiveEntries := make(map[string][]ChunkIndexEntry)
	packHasDead := make(map[string]bool)
	newIndex := make(map[string]ChunkIndexEntry)

	lockedPacks := make(map[string]bool)
	for hash := range lockedHashes {
		if e, ok := r.index[hash]; ok {
			lockedPacks[e.PackID] = true
		}
	}

	for hash, entry := range r.index {
		if liveHashes[hash] {
			packLiveEntries[entry.PackID] = append(packLiveEntries[entry.PackID], entry)
			newIndex[hash] = entry
		} else {
			packHasDead[entry.PackID] = true
			stats.DeadChunksRemoved++
		}
	}
	stats.LiveChunks = len(newIndex)

	// Inspect all physical pack files in packs/.
	packsDir := filepath.Join(r.root, "packs")
	entries, err := os.ReadDir(packsDir)
	if err != nil && !os.IsNotExist(err) {
		return stats, err
	}

	var packsToDelete []string
	for _, de := range entries {
		if de.IsDir() {
			continue
		}
		name := de.Name()
		if filepath.Ext(name) != ".dxp" {
			continue
		}
		packID := name[:len(name)-4]
		packPath := filepath.Join(packsDir, name)
		fi, err := de.Info()
		if err != nil {
			return stats, err
		}

		liveList := packLiveEntries[packID]
		if len(liveList) == 0 {
			packsToDelete = append(packsToDelete, packPath)
			stats.PacksDeleted++
			stats.BytesReclaimed += fi.Size()
			continue
		}

		if packHasDead[packID] && lockedPacks[packID] {
			// Pack still backs an immutable backup: never rewrite or delete it.
			continue
		}

		if packHasDead[packID] {
			_ = setImmutable(packPath, false) // lock expired: lift stale WORM flag
			repackedSize, err := r.repackLiveChunks(packPath, liveList, newIndex)
			if err != nil {
				return stats, err
			}
			packsToDelete = append(packsToDelete, packPath)
			stats.PacksRepacked++
			if fi.Size() > repackedSize {
				stats.BytesReclaimed += fi.Size() - repackedSize
			}
		}
	}

	// Atomically write the compacted chunks.idx BEFORE deleting obsolete pack files.
	idxPath := filepath.Join(r.root, "index", "chunks.idx")
	if err := writeIndexAtomic(idxPath, newIndex); err != nil {
		return stats, err
	}
	r.index = newIndex

	for _, p := range packsToDelete {
		_ = setImmutable(p, false)
		_ = os.Chmod(p, 0o640)
		_ = os.Remove(p)
	}
	return stats, nil
}

func (r *Repo) repackLiveChunks(oldPackPath string, liveList []ChunkIndexEntry, newIndex map[string]ChunkIndexEntry) (int64, error) {
	sort.Slice(liveList, func(i, j int) bool {
		return liveList[i].Offset < liveList[j].Offset
	})

	oldFile, err := os.Open(oldPackPath)
	if err != nil {
		return 0, fmt.Errorf("open pack for repack %s: %w", oldPackPath, err)
	}
	defer oldFile.Close()

	newPackID := fmt.Sprintf("%x", randomBytes(16))
	newTmp := filepath.Join(r.root, "packs", newPackID+".dxp.tmp")
	newFile, err := os.OpenFile(newTmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o640)
	if err != nil {
		return 0, err
	}

	nonceSize := r.aead.NonceSize()
	var offset int64
	for _, entry := range liveList {
		recLen := nonceSize + entry.StoredLen
		buf := make([]byte, recLen)
		if _, err := oldFile.ReadAt(buf, entry.Offset); err != nil && err != io.EOF {
			_ = newFile.Close()
			_ = os.Remove(newTmp)
			return 0, err
		}
		if _, err := newFile.Write(buf); err != nil {
			_ = newFile.Close()
			_ = os.Remove(newTmp)
			return 0, err
		}
		entry.PackID = newPackID
		entry.Offset = offset
		newIndex[entry.Hash] = entry
		offset += int64(recLen)
	}

	if err := newFile.Sync(); err != nil {
		_ = newFile.Close()
		_ = os.Remove(newTmp)
		return 0, err
	}
	if err := newFile.Close(); err != nil {
		_ = os.Remove(newTmp)
		return 0, err
	}

	finalNew := filepath.Join(r.root, "packs", newPackID+".dxp")
	if err := os.Rename(newTmp, finalNew); err != nil {
		_ = os.Remove(newTmp)
		return 0, err
	}
	return offset, nil
}

func writeIndexAtomic(idxPath string, idx map[string]ChunkIndexEntry) error {
	keys := make([]string, 0, len(idx))
	for k := range idx {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	tmp := idxPath + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o640)
	if err != nil {
		return err
	}
	for _, k := range keys {
		line, _ := json.Marshal(idx[k])
		if _, err := f.Write(append(line, '\n')); err != nil {
			_ = f.Close()
			_ = os.Remove(tmp)
			return err
		}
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
	return os.Rename(tmp, idxPath)
}

func selectGFSKeptIDs(backups []BackupManifest, policy RetentionPolicy) []string {
	sorted := append([]BackupManifest(nil), backups...)
	sort.Slice(sorted, func(i, j int) bool {
		return sorted[i].CreatedUTC.After(sorted[j].CreatedUTC)
	})

	kept := make(map[string]bool)
	for i := 0; i < len(sorted) && i < policy.KeepLast; i++ {
		kept[sorted[i].BackupID] = true
	}

	if policy.KeepWithinDays > 0 && len(sorted) > 0 {
		cutoff := sorted[0].CreatedUTC.Add(-time.Duration(policy.KeepWithinDays) * 24 * time.Hour)
		for _, b := range sorted {
			if !b.CreatedUTC.Before(cutoff) {
				kept[b.BackupID] = true
			}
		}
	}

	dailyBuckets := make(map[string]bool)
	weeklyBuckets := make(map[string]bool)
	monthlyBuckets := make(map[string]bool)
	yearlyBuckets := make(map[string]bool)

	for _, b := range sorted {
		t := b.CreatedUTC.Local()
		dayKey := t.Format("2006-01-02")
		if len(dailyBuckets) < policy.KeepDaily && !dailyBuckets[dayKey] {
			dailyBuckets[dayKey] = true
			kept[b.BackupID] = true
		}

		yr, wk := t.ISOWeek()
		weekKey := fmt.Sprintf("%04d-W%02d", yr, wk)
		if len(weeklyBuckets) < policy.KeepWeekly && !weeklyBuckets[weekKey] {
			weeklyBuckets[weekKey] = true
			kept[b.BackupID] = true
		}

		monthKey := t.Format("2006-01")
		if len(monthlyBuckets) < policy.KeepMonthly && !monthlyBuckets[monthKey] {
			monthlyBuckets[monthKey] = true
			kept[b.BackupID] = true
		}

		yearKey := t.Format("2006")
		if len(yearlyBuckets) < policy.KeepYearly && !yearlyBuckets[yearKey] {
			yearlyBuckets[yearKey] = true
			kept[b.BackupID] = true
		}
	}

	out := make([]string, 0, len(kept))
	for id := range kept {
		out = append(out, id)
	}
	return out
}

// DeleteFailure explains why one backup of a batch could not be deleted.
type DeleteFailure struct {
	BackupID string `json:"backup_id"`
	Error    string `json:"error"`
}

// DeleteBackups deletes several backups in one pass. Children are removed before their parents, so a whole
// incremental chain can be selected at once; a backup whose dependants are NOT selected is kept and reported.
func (r *Repo) DeleteBackups(ids []string) (deleted []string, failed []DeleteFailure, err error) {
	all, err := r.ListBackups()
	if err != nil {
		return nil, nil, err
	}
	byID := make(map[string]BackupManifest, len(all))
	for _, m := range all {
		byID[m.BackupID] = m
	}
	var order []BackupManifest
	seen := map[string]bool{}
	for _, id := range ids {
		if seen[id] {
			continue
		}
		seen[id] = true
		if m, ok := byID[id]; ok {
			order = append(order, m)
		} else {
			failed = append(failed, DeleteFailure{id, "tapılmadı"})
		}
	}
	// Newest first: incrementals are always newer than their parents.
	sort.Slice(order, func(i, j int) bool { return order[i].CreatedUTC.After(order[j].CreatedUTC) })
	for _, m := range order {
		if e := r.DeleteBackup(m.BackupID); e != nil {
			failed = append(failed, DeleteFailure{m.BackupID, e.Error()})
			continue
		}
		deleted = append(deleted, m.BackupID)
	}
	return deleted, failed, nil
}
