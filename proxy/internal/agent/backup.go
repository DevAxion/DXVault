package agent

import (
	"archive/tar"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/devaxion/dxvault/proxy/internal/repo"
)

// ProgressInfo reports live progress during an in-guest backup.
type ProgressInfo struct {
	BytesProcessed int64   `json:"bytes_processed"`
	TotalBytes     int64   `json:"total_bytes"`
	Percent        float64 `json:"percent"`
	SpeedMBs       float64 `json:"speed_mb_s"`
}

// Controller manages pause/resume/cancel for a running agent backup.
type Controller struct {
	ctx    context.Context
	cancel context.CancelFunc
	mu     sync.Mutex
	cond   *sync.Cond
	paused bool
}

// NewController creates a pause/cancel controller derived from parent context.
func NewController(parent context.Context) *Controller {
	ctx, cancel := context.WithCancel(parent)
	c := &Controller{ctx: ctx, cancel: cancel}
	c.cond = sync.NewCond(&c.mu)
	return c
}

func (c *Controller) SetPaused(p bool) {
	c.mu.Lock()
	c.paused = p
	c.mu.Unlock()
	c.cond.Broadcast()
}

func (c *Controller) Cancel() {
	c.cancel()
	c.SetPaused(false)
}

func (c *Controller) waitIfPaused() error {
	c.mu.Lock()
	for c.paused {
		if c.ctx.Err() != nil {
			c.mu.Unlock()
			return c.ctx.Err()
		}
		c.cond.Wait()
	}
	c.mu.Unlock()
	return c.ctx.Err()
}

// BackupPath snapshots sourcePath (when useSnapshot is true), tars its contents into r, and commits.
func BackupPath(
	ctx context.Context,
	ctrl *Controller,
	r *repo.Repo,
	hostName string,
	sourcePath string,
	useSnapshot bool,
	onProgress func(ProgressInfo),
) (repo.BackupManifest, repo.BackupStats, string, error) {
	if ctrl == nil {
		ctrl = NewController(ctx)
		defer ctrl.Cancel()
	}

	snap, err := AcquireSnapshot(ctrl.ctx, sourcePath, useSnapshot)
	if err != nil {
		return repo.BackupManifest{}, repo.BackupStats{}, "", err
	}
	defer func() { _ = snap.Cleanup() }()

	totalBytes := estimateTreeSize(ctrl.ctx, snap.SourcePath)

	session, err := r.BeginBackup(hostName, "agent-"+hostName, "agent://"+hostName, snap.Tech)
	if err != nil {
		return repo.BackupManifest{}, repo.BackupStats{}, snap.Tech, err
	}
	session.SetChainMetadata("full", "", "agent-tar")
	committed := false
	defer func() {
		if !committed {
			session.Abort()
		}
	}()

	pr, pw := io.Pipe()
	tarErrCh := make(chan error, 1)

	go func() {
		err := streamDirectoryAsTar(ctrl, snap.SourcePath, pw, totalBytes, onProgress)
		_ = pw.CloseWithError(err)
		tarErrCh <- err
	}()

	_, writeErr := session.WriteDisk(0, filepath.Base(sourcePath), sourcePath, totalBytes, pr)
	_ = pr.Close()
	tarErr := <-tarErrCh
	if writeErr != nil {
		return repo.BackupManifest{}, repo.BackupStats{}, snap.Tech, writeErr
	}
	if tarErr != nil {
		return repo.BackupManifest{}, repo.BackupStats{}, snap.Tech, tarErr
	}

	manifest, stats, err := session.Commit()
	if err != nil {
		return repo.BackupManifest{}, repo.BackupStats{}, snap.Tech, err
	}
	committed = true
	return manifest, stats, snap.Tech, nil
}

// RestoreToDir extracts an agent-tar backup from repository into outDir with path-traversal checks.
func RestoreToDir(r *repo.Repo, backupID, outDir string) (repo.ManifestDisk, error) {
	m, err := r.FindBackup(backupID)
	if err != nil {
		return repo.ManifestDisk{}, err
	}
	if m.DiskFormat != "agent-tar" {
		return repo.ManifestDisk{}, fmt.Errorf("backup %s has format %q, expected agent-tar", backupID, m.DiskFormat)
	}
	if len(m.Disks) == 0 {
		return repo.ManifestDisk{}, errors.New("backup contains no disk/archive stream")
	}

	cleanBase, err := filepath.Abs(outDir)
	if err != nil {
		return repo.ManifestDisk{}, err
	}
	if err := os.MkdirAll(cleanBase, 0o750); err != nil {
		return repo.ManifestDisk{}, err
	}

	pr, pw := io.Pipe()
	restoreErrCh := make(chan error, 1)
	var restoredDisk repo.ManifestDisk
	go func() {
		d, err := r.RestoreDisk(backupID, 0, pw)
		restoredDisk = d
		_ = pw.CloseWithError(err)
		restoreErrCh <- err
	}()

	tr := tar.NewReader(pr)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			_ = pr.Close()
			return repo.ManifestDisk{}, err
		}

		rel := filepath.FromSlash(hdr.Name)
		target := filepath.Clean(filepath.Join(cleanBase, rel))
		if target != cleanBase && !strings.HasPrefix(target, cleanBase+string(os.PathSeparator)) {
			_ = pr.Close()
			return repo.ManifestDisk{}, fmt.Errorf("blocked unsafe archive path %q", hdr.Name)
		}

		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(target, os.FileMode(hdr.Mode)&0o777); err != nil {
				_ = pr.Close()
				return repo.ManifestDisk{}, err
			}
		case tar.TypeReg:
			if err := os.MkdirAll(filepath.Dir(target), 0o750); err != nil {
				_ = pr.Close()
				return repo.ManifestDisk{}, err
			}
			f, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, os.FileMode(hdr.Mode)&0o777)
			if err != nil {
				_ = pr.Close()
				return repo.ManifestDisk{}, err
			}
			_, copyErr := io.Copy(f, tr)
			closeErr := f.Close()
			if copyErr != nil {
				_ = pr.Close()
				return repo.ManifestDisk{}, copyErr
			}
			if closeErr != nil {
				_ = pr.Close()
				return repo.ManifestDisk{}, closeErr
			}
			_ = os.Chtimes(target, hdr.ModTime, hdr.ModTime)
		}
	}

	_ = pr.Close()
	if rErr := <-restoreErrCh; rErr != nil {
		return repo.ManifestDisk{}, rErr
	}
	return restoredDisk, nil
}

func estimateTreeSize(ctx context.Context, root string) int64 {
	var total int64
	_ = filepath.WalkDir(root, func(_ string, d os.DirEntry, err error) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err == nil && !d.IsDir() {
			if info, iErr := d.Info(); iErr == nil {
				total += info.Size()
			}
		}
		return nil
	})
	return total
}

func streamDirectoryAsTar(
	ctrl *Controller,
	root string,
	w io.Writer,
	totalBytes int64,
	onProgress func(ProgressInfo),
) error {
	tw := tar.NewWriter(w)
	defer tw.Close()

	absRoot, err := filepath.Abs(root)
	if err != nil {
		return err
	}

	startedAt := time.Now()
	lastEmit := startedAt.Add(-2 * time.Second)
	var processed int64

	return filepath.WalkDir(absRoot, func(path string, d os.DirEntry, walkErr error) error {
		if err := ctrl.waitIfPaused(); err != nil {
			return err
		}
		if walkErr != nil {
			// Skip unreadable transient OS files (e.g., locked pagefile) when reading live FS.
			return nil
		}

		info, err := d.Info()
		if err != nil {
			return nil
		}
		rel, err := filepath.Rel(absRoot, path)
		if err != nil || rel == "." {
			return nil
		}

		hdr, err := tar.FileInfoHeader(info, "")
		if err != nil {
			return nil
		}
		hdr.Name = filepath.ToSlash(rel)

		if info.IsDir() {
			return tw.WriteHeader(hdr)
		}
		if !info.Mode().IsRegular() {
			return nil
		}

		if err := tw.WriteHeader(hdr); err != nil {
			return err
		}

		f, err := os.Open(path)
		if err != nil {
			// Cannot read locked file when VSS isn't active: write zero-padded placeholder or skip?
			// Return error only if file size > 0 wasn't readable; better to fail loudly or log?
			return fmt.Errorf("open %s: %w", path, err)
		}

		buf := make([]byte, 256*1024)
		for {
			if err := ctrl.waitIfPaused(); err != nil {
				_ = f.Close()
				return err
			}
			n, rErr := f.Read(buf)
			if n > 0 {
				if _, wErr := tw.Write(buf[:n]); wErr != nil {
					_ = f.Close()
					return wErr
				}
				processed += int64(n)
				now := time.Now()
				if onProgress != nil && now.Sub(lastEmit) >= 800*time.Millisecond {
					lastEmit = now
					emitProgress(onProgress, processed, totalBytes, startedAt)
				}
			}
			if rErr == io.EOF {
				break
			}
			if rErr != nil {
				_ = f.Close()
				return rErr
			}
		}
		return f.Close()
	})
}

func emitProgress(fn func(ProgressInfo), processed, total int64, startedAt time.Time) {
	elapsed := time.Since(startedAt).Seconds()
	var speed float64
	if elapsed > 0.1 {
		speed = float64(processed) / (1024 * 1024) / elapsed
	}
	pct := 0.0
	if total > 0 {
		pct = (float64(processed) / float64(total)) * 100.0
		if pct > 99.5 {
			pct = 99.5
		}
	}
	fn(ProgressInfo{
		BytesProcessed: processed,
		TotalBytes:     total,
		Percent:        pct,
		SpeedMBs:       speed,
	})
}
