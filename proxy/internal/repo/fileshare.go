package repo

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"sort"
	"strings"
)

// DiskFormatFileShare marks a file-level (catalog) backup of a file share.
const DiskFormatFileShare = "fileshare"

// ManifestFile is one entry of a file-share catalog. Paths are relative, forward-slash separated.
type ManifestFile struct {
	Path    string             `json:"p"`
	Dir     bool               `json:"d,omitempty"`
	Size    int64              `json:"s,omitempty"`
	MTimeNs int64              `json:"m"`
	Mode    uint32             `json:"o,omitempty"`
	Attrs   uint32             `json:"a,omitempty"`   // Windows file attributes
	SDDL    string             `json:"acl,omitempty"` // Windows security descriptor (owner/DACL)
	SHA256  string             `json:"h,omitempty"`
	Chunks  []ManifestChunkRef `json:"c,omitempty"`
}

// FileShareStats summarises what changed in a file-share backup.
type FileShareStats struct {
	SourcePath   string   `json:"source_path"`
	Files        int      `json:"files"`
	Dirs         int      `json:"dirs"`
	TotalBytes   int64    `json:"total_bytes"`
	NewFiles     int      `json:"new_files"`
	ChangedFiles int      `json:"changed_files"`
	Unchanged    int      `json:"unchanged_files"`
	DeletedFiles int      `json:"deleted_files"`
	ReadBytes    int64    `json:"read_bytes"`
	Errors       int      `json:"errors,omitempty"`
	Include      []string `json:"include,omitempty"`
	Exclude      []string `json:"exclude,omitempty"`
}

// CleanCatalogPath normalises a catalog path (forward slashes, no leading slash, no "..").
func CleanCatalogPath(p string) (string, error) {
	p = strings.ReplaceAll(p, "\\", "/")
	p = path.Clean("/" + p)
	p = strings.TrimPrefix(p, "/")
	if p == "" || p == "." {
		return "", errors.New("empty path")
	}
	for _, part := range strings.Split(p, "/") {
		if part == ".." {
			return "", fmt.Errorf("invalid path %q", p)
		}
	}
	return p, nil
}

// WriteFileData chunks, dedups and stores one file's contents. It returns the chunk refs, byte count and SHA-256.
func (s *BackupSession) WriteFileData(src io.Reader) ([]ManifestChunkRef, int64, string, error) {
	if s.closed {
		return nil, 0, "", errors.New("backup session is already closed")
	}
	h := sha256.New()
	var n int64
	var refs []ManifestChunkRef
	err := s.repo.chunker.Split(io.TeeReader(src, h), func(chunk []byte) error {
		n += int64(len(chunk))
		ref, err := s.ingestChunk(chunk)
		if err != nil {
			return err
		}
		refs = append(refs, ref)
		return nil
	})
	if err != nil {
		return nil, n, "", err
	}
	return refs, n, hex.EncodeToString(h.Sum(nil)), nil
}

// AddFile appends a catalog entry. Chunks of unchanged files are carried over from the previous catalog.
func (s *BackupSession) AddFile(f ManifestFile) {
	s.manifest.Files = append(s.manifest.Files, f)
}

// SetFileShareStats records change counters on the manifest.
func (s *BackupSession) SetFileShareStats(st FileShareStats) {
	c := st
	s.manifest.FileShare = &c
}

// FindLatestFileShare returns the newest fileshare backup for a share key, or nil.
func (r *Repo) FindLatestFileShare(vmMoRef string) (*BackupManifest, error) {
	all, err := r.ListBackups()
	if err != nil {
		return nil, err
	}
	for i := range all {
		if all[i].VMMoRef == vmMoRef && all[i].DiskFormat == DiskFormatFileShare {
			return &all[i], nil
		}
	}
	return nil, nil
}

// ReadFileTo writes a catalog file's contents to dst, verifying every chunk.
func (r *Repo) ReadFileTo(f ManifestFile, dst io.Writer) error {
	open := make(map[string]*os.File)
	defer func() {
		for _, pf := range open {
			_ = pf.Close()
		}
	}()
	for _, c := range f.Chunks {
		data, err := r.readAndVerifyChunk(open, c)
		if err != nil {
			return fmt.Errorf("%s: %w", f.Path, err)
		}
		if _, err := dst.Write(data); err != nil {
			return err
		}
	}
	return nil
}

// SelectFiles returns catalog entries matching the given paths (a directory selects everything below it).
// An empty selection returns the whole catalog. Result is sorted with directories before their contents.
func SelectFiles(files []ManifestFile, selection []string) []ManifestFile {
	var out []ManifestFile
	if len(selection) == 0 {
		out = append(out, files...)
	} else {
		var prefixes []string
		for _, s := range selection {
			if c, err := CleanCatalogPath(s); err == nil {
				prefixes = append(prefixes, c)
			}
		}
		for _, f := range files {
			for _, p := range prefixes {
				if f.Path == p || strings.HasPrefix(f.Path, p+"/") {
					out = append(out, f)
					break
				}
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out
}

// forEachChunkRef visits every chunk referenced by a manifest (disk streams, CBT extents and file catalog).
func forEachChunkRef(m BackupManifest, fn func(ManifestChunkRef)) {
	for _, d := range m.Disks {
		for _, c := range d.Chunks {
			fn(c)
		}
		for _, e := range d.Extents {
			for _, c := range e.Chunks {
				fn(c)
			}
		}
	}
	for _, f := range m.Files {
		for _, c := range f.Chunks {
			fn(c)
		}
	}
}

// StripFileCatalogs drops the (potentially huge) file catalogs from manifests before listing them.
func StripFileCatalogs(list []BackupManifest) {
	for i := range list {
		list[i].Files = nil
	}
}
