package repo

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// VerifyResult summarizes a repository integrity check.
type VerifyResult struct {
	OK              bool     `json:"ok"`
	Mode            string   `json:"mode"` // "full" (reads + decrypts every chunk) or "quick" (index/manifests only)
	Manifests       int      `json:"manifests"`
	ManifestErrors  int      `json:"manifest_errors"`
	BrokenChains    int      `json:"broken_chains"`
	UniqueChunks    int      `json:"unique_chunks"`
	ChunksChecked   int      `json:"chunks_checked"`
	MissingChunks   int      `json:"missing_chunks"`
	CorruptChunks   int      `json:"corrupt_chunks"`
	BytesVerified   int64    `json:"bytes_verified"`
	DurationSeconds float64  `json:"duration_seconds"`
	ImmutableFiles  int      `json:"immutable_files"`
	Errors          []string `json:"errors,omitempty"`
}

const maxVerifyErrors = 50

// Verify checks that every manifest decrypts, every incremental parent exists, every
// referenced chunk is in the index and (full mode) that each chunk decrypts, decompresses
// and matches its SHA-256. progress is called with (done, total) chunks; it may be nil.
func (r *Repo) Verify(full bool, progress func(done, total int)) (VerifyResult, error) {
	start := time.Now()
	res := VerifyResult{Mode: "quick"}
	if full {
		res.Mode = "full"
	}
	addErr := func(format string, a ...any) {
		if len(res.Errors) < maxVerifyErrors {
			res.Errors = append(res.Errors, fmt.Sprintf(format, a...))
		}
	}

	r.mu.Lock()
	_ = r.loadIndex()
	r.mu.Unlock()

	// 1. Manifests (tolerant walk: one bad manifest must not hide the others).
	var manifests []BackupManifest
	manRoot := filepath.Join(r.root, "manifests")
	_ = filepath.WalkDir(manRoot, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(d.Name(), ".manifest.enc") {
			return nil
		}
		id := strings.TrimSuffix(d.Name(), ".manifest.enc")
		m, mErr := r.readManifestFile(p, id)
		if mErr != nil {
			res.ManifestErrors++
			addErr("manifest %s: %v", id, mErr)
			return nil
		}
		if isImmutable(p) {
			res.ImmutableFiles++
		}
		manifests = append(manifests, m)
		return nil
	})
	res.Manifests = len(manifests)

	// 2. Incremental chains.
	ids := make(map[string]bool, len(manifests))
	for _, m := range manifests {
		ids[m.BackupID] = true
	}
	for _, m := range manifests {
		if m.ParentBackupID != "" && !ids[m.ParentBackupID] {
			res.BrokenChains++
			addErr("backup %s (%s): parent %s is missing", m.BackupID, m.VMName, m.ParentBackupID)
		}
	}

	// 3. Chunks — each unique chunk is checked once.
	type owner struct{ backup, vm string }
	refs := make(map[string]ManifestChunkRef)
	owners := make(map[string]owner)
	add := func(m BackupManifest, ref ManifestChunkRef) {
		if _, ok := refs[ref.Hash]; !ok {
			refs[ref.Hash] = ref
			owners[ref.Hash] = owner{m.BackupID, m.VMName}
		}
	}
	for _, m := range manifests {
		for _, d := range m.Disks {
			for _, c := range d.Chunks {
				add(m, c)
			}
			for _, e := range d.Extents {
				for _, c := range e.Chunks {
					add(m, c)
				}
			}
		}
	}
	res.UniqueChunks = len(refs)

	openPacks := make(map[string]*os.File)
	defer func() {
		for _, f := range openPacks {
			_ = f.Close()
		}
	}()

	done := 0
	for hash, ref := range refs {
		r.mu.Lock()
		_, inIndex := r.index[hash]
		r.mu.Unlock()
		if !inIndex {
			res.MissingChunks++
			o := owners[hash]
			addErr("chunk %s missing from index (backup %s, %s)", shortHash(hash), o.backup, o.vm)
		} else if full {
			plain, err := r.readAndVerifyChunk(openPacks, ref)
			if err != nil {
				o := owners[hash]
				if strings.Contains(err.Error(), "open pack") {
					res.MissingChunks++
				} else {
					res.CorruptChunks++
				}
				addErr("backup %s (%s): %v", o.backup, o.vm, err)
			} else {
				res.BytesVerified += int64(len(plain))
			}
		}
		res.ChunksChecked++
		done++
		if progress != nil && (done%2000 == 0 || done == len(refs)) {
			progress(done, len(refs))
		}
	}

	res.OK = res.ManifestErrors == 0 && res.BrokenChains == 0 && res.MissingChunks == 0 && res.CorruptChunks == 0
	res.DurationSeconds = time.Since(start).Seconds()
	return res, nil
}

func shortHash(h string) string {
	if len(h) > 12 {
		return h[:12]
	}
	return h
}
