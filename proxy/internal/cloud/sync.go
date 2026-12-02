package cloud

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// Provider names supported by DXVault Cloud Offload / Backup Copy.
const (
	ProviderLocalCopy = "local-copy"
	ProviderS3        = "s3"
	ProviderGDrive    = "gdrive"
	ProviderOneDrive  = "onedrive"
)

// Config configures a cloud or secondary-disk copy target.
type Config struct {
	Provider       string `json:"provider"`
	DestPath       string `json:"dest_path,omitempty"`       // local-copy destination folder
	Endpoint       string `json:"endpoint,omitempty"`        // s3 endpoint URL
	Region         string `json:"region,omitempty"`          // s3 region (default us-east-1)
	Bucket         string `json:"bucket,omitempty"`          // s3 bucket
	Prefix         string `json:"prefix,omitempty"`          // s3/cloud folder prefix
	AccessKey      string `json:"access_key,omitempty"`      // s3 access key
	SecretKey      string `json:"secret_key,omitempty"`      // s3 secret key
	ForcePathStyle bool         `json:"force_path_style,omitempty"`
	ObjectLockMode string       `json:"object_lock_mode,omitempty"` // "" | "GOVERNANCE" | "COMPLIANCE"
	ObjectLockDays int          `json:"object_lock_days,omitempty"` // WORM retention period in days
	ClientID       string       `json:"client_id,omitempty"`        // gdrive / onedrive OAuth2 client ID
	ClientSecret   string `json:"client_secret,omitempty"`   // gdrive / onedrive OAuth2 client secret
	RefreshToken   string `json:"refresh_token,omitempty"`   // gdrive / onedrive OAuth2 refresh token
	TenantID       string `json:"tenant_id,omitempty"`       // onedrive tenant (default "common")
	FolderID       string `json:"folder_id,omitempty"`       // gdrive root folder ID or onedrive folder path
	HTTPClient     *http.Client `json:"-"`                   // optional custom HTTP client (for tests)
}

// RemoteFile represents a remote object stored in a cloud/copy backend.
type RemoteFile struct {
	RelPath string `json:"rel_path"`
	Size    int64  `json:"size"`
}

// SyncStats summarizes an incremental repository push or pull.
type SyncStats struct {
	FilesScanned  int   `json:"files_scanned"`
	FilesUploaded int   `json:"files_uploaded"`
	FilesSkipped  int   `json:"files_skipped"`
	BytesUploaded int64 `json:"bytes_uploaded"`
	BytesSkipped  int64 `json:"bytes_skipped"`
}

// Backend defines the storage operations required for encrypted DXVault pack sync & disaster recovery pull.
type Backend interface {
	List(ctx context.Context) (map[string]RemoteFile, error)
	Put(ctx context.Context, relPath string, localPath string, size int64) error
	Get(ctx context.Context, relPath string, localPath string) error
}

// OpenBackend instantiates the requested cloud/copy backend.
func OpenBackend(cfg Config) (Backend, error) {
	switch strings.ToLower(strings.TrimSpace(cfg.Provider)) {
	case ProviderLocalCopy:
		return newLocalCopyBackend(cfg.DestPath)
	case ProviderS3:
		return newS3Backend(cfg)
	case ProviderGDrive:
		return newGDriveBackend(cfg)
	case ProviderOneDrive:
		return newOneDriveBackend(cfg)
	default:
		return nil, fmt.Errorf("unsupported cloud provider %q", cfg.Provider)
	}
}

// SyncRepo incrementally copies encrypted DXVault repo files to the target backend.
// Order: packs/*.dxp -> manifests/*.enc -> repo.json -> index/chunks.idx (index last for consistency).
func SyncRepo(ctx context.Context, repoRoot string, cfg Config) (SyncStats, error) {
	if _, err := os.Stat(filepath.Join(repoRoot, "repo.json")); err != nil {
		return SyncStats{}, fmt.Errorf("source is not a valid DXVault repository (%s): %w", repoRoot, err)
	}

	b, err := OpenBackend(cfg)
	if err != nil {
		return SyncStats{}, err
	}

	remoteFiles, err := b.List(ctx)
	if err != nil {
		return SyncStats{}, fmt.Errorf("list remote objects: %w", err)
	}

	type localItem struct {
		rel      string
		full     string
		size     int64
		priority int // 0=packs, 1=manifests, 2=repo.json, 3=chunks.idx
	}
	var items []localItem
	err = filepath.WalkDir(repoRoot, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		if strings.HasSuffix(d.Name(), ".tmp") {
			return nil
		}
		rel, rErr := filepath.Rel(repoRoot, p)
		if rErr != nil {
			return rErr
		}
		relSlash := filepath.ToSlash(rel)
		fi, iErr := d.Info()
		if iErr != nil {
			return iErr
		}
		prio := 1
		switch {
		case strings.HasPrefix(relSlash, "packs/"):
			prio = 0
		case relSlash == "repo.json":
			prio = 2
		case relSlash == "index/chunks.idx":
			prio = 3
		}
		items = append(items, localItem{rel: relSlash, full: p, size: fi.Size(), priority: prio})
		return nil
	})
	if err != nil {
		return SyncStats{}, err
	}

	sort.Slice(items, func(i, j int) bool {
		if items[i].priority != items[j].priority {
			return items[i].priority < items[j].priority
		}
		return items[i].rel < items[j].rel
	})

	var stats SyncStats
	stats.FilesScanned = len(items)
	for _, it := range items {
		if ctx.Err() != nil {
			return stats, ctx.Err()
		}
		// Immutable .dxp pack files can always be skipped if remote size matches.
		if rf, ok := remoteFiles[it.rel]; ok && strings.HasPrefix(it.rel, "packs/") && rf.Size == it.size {
			stats.FilesSkipped++
			stats.BytesSkipped += it.size
			continue
		}
		// Immutable manifests can also be skipped on exact size match.
		if rf, ok := remoteFiles[it.rel]; ok && strings.HasPrefix(it.rel, "manifests/") && rf.Size == it.size {
			stats.FilesSkipped++
			stats.BytesSkipped += it.size
			continue
		}

		if err := b.Put(ctx, it.rel, it.full, it.size); err != nil {
			return stats, fmt.Errorf("upload %s: %w", it.rel, err)
		}
		stats.FilesUploaded++
		stats.BytesUploaded += it.size
	}
	return stats, nil
}

// PullRepo downloads missing or updated repository files from a cloud/copy backend into localDir.
func PullRepo(ctx context.Context, localDir string, cfg Config) (SyncStats, error) {
	b, err := OpenBackend(cfg)
	if err != nil {
		return SyncStats{}, err
	}

	remoteFiles, err := b.List(ctx)
	if err != nil {
		return SyncStats{}, fmt.Errorf("list remote objects: %w", err)
	}
	if len(remoteFiles) == 0 {
		return SyncStats{}, errors.New("remote storage contains no repository files")
	}

	var keys []string
	for k := range remoteFiles {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var stats SyncStats
	stats.FilesScanned = len(keys)
	cleanRoot, err := filepath.Abs(localDir)
	if err != nil {
		return stats, err
	}

	for _, rel := range keys {
		if ctx.Err() != nil {
			return stats, ctx.Err()
		}
		rf := remoteFiles[rel]
		dst := filepath.Clean(filepath.Join(cleanRoot, filepath.FromSlash(rel)))
		if dst != cleanRoot && !strings.HasPrefix(dst, cleanRoot+string(os.PathSeparator)) {
			return stats, fmt.Errorf("unsafe remote path %q", rel)
		}

		if fi, statErr := os.Stat(dst); statErr == nil && strings.HasPrefix(rel, "packs/") && fi.Size() == rf.Size {
			stats.FilesSkipped++
			stats.BytesSkipped += rf.Size
			continue
		}

		if err := os.MkdirAll(filepath.Dir(dst), 0o750); err != nil {
			return stats, err
		}
		tmp := dst + ".tmp"
		if err := b.Get(ctx, rel, tmp); err != nil {
			_ = os.Remove(tmp)
			return stats, fmt.Errorf("download %s: %w", rel, err)
		}
		if err := os.Rename(tmp, dst); err != nil {
			_ = os.Remove(tmp)
			return stats, err
		}
		stats.FilesUploaded++
		stats.BytesUploaded += rf.Size
	}
	return stats, nil
}

func sha256Hex(data []byte) string {
	h := sha256.Sum256(data)
	return hex.EncodeToString(h[:])
}

func copyFileAtomic(src, dst string) error {
	if err := os.MkdirAll(filepath.Dir(dst), 0o750); err != nil {
		return err
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()

	tmp := dst + ".tmp"
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o640)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := out.Sync(); err != nil {
		_ = out.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := out.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, dst)
}
