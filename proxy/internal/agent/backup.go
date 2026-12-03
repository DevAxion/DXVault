package agent

import (
	"archive/tar"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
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
	vols := []VolumeInfo{{
		Path:       sourcePath,
		Label:      filepath.Base(sourcePath),
		TotalBytes: EstimateTreeSize(ctx, sourcePath),
	}}
	return BackupVolumes(ctx, ctrl, r, hostName, vols, "agent-tar", useSnapshot, onProgress)
}

// BackupSystem discovers all local fixed volumes and backs up the entire system
// either as multi-volume tar archives ("agent-system") or raw VSS/LVM block images ("agent-raw").
func BackupSystem(
	ctx context.Context,
	ctrl *Controller,
	r *repo.Repo,
	hostName string,
	rawBlocks bool,
	useSnapshot bool,
	onProgress func(ProgressInfo),
) (repo.BackupManifest, repo.BackupStats, string, error) {
	vols := DiscoverVolumes(ctx)
	if len(vols) == 0 {
		return repo.BackupManifest{}, repo.BackupStats{}, "", errors.New("sistemdə heç bir lokal disk/həcm tapılmadı")
	}
	format := "agent-system"
	if rawBlocks {
		format = "agent-raw"
		useSnapshot = true
	}
	return BackupVolumes(ctx, ctrl, r, hostName, vols, format, useSnapshot, onProgress)
}

// BackupVolumes backs up one or more volumes into r under the requested diskFormat ("agent-tar", "agent-system", or "agent-raw").
func BackupVolumes(
	ctx context.Context,
	ctrl *Controller,
	r *repo.Repo,
	hostName string,
	vols []VolumeInfo,
	diskFormat string,
	useSnapshot bool,
	onProgress func(ProgressInfo),
) (repo.BackupManifest, repo.BackupStats, string, error) {
	if ctrl == nil {
		ctrl = NewController(ctx)
		defer ctrl.Cancel()
	}

	var grandTotal int64
	for i := range vols {
		used := vols[i].TotalBytes - vols[i].FreeBytes
		if diskFormat != "agent-raw" && vols[i].FreeBytes > 0 && used > 0 {
			grandTotal += used
		} else if vols[i].TotalBytes > 0 {
			grandTotal += vols[i].TotalBytes
		} else {
			est := EstimateTreeSize(ctrl.ctx, vols[i].Path)
			vols[i].TotalBytes = est
			grandTotal += est
		}
	}

	session, err := r.BeginBackup(hostName, "agent-"+hostName, "agent://"+hostName, SnapshotTechName())
	if err != nil {
		return repo.BackupManifest{}, repo.BackupStats{}, "", err
	}
	session.SetChainMetadata("full", "", diskFormat)
	committed := false
	defer func() {
		if !committed {
			session.Abort()
		}
	}()

	var techs []string
	var baseOffset int64
	startedAt := time.Now()

	for idx, vol := range vols {
		snap, err := AcquireSnapshot(ctrl.ctx, vol.Path, useSnapshot)
		if err != nil {
			return repo.BackupManifest{}, repo.BackupStats{}, "", err
		}
		techs = append(techs, snap.Tech)

		label := vol.Path
		if vol.Label != "" {
			label = fmt.Sprintf("%s (%s)", vol.Path, vol.Label)
		}

		var diskMeta repo.ManifestDisk
		var writeErr error

		if diskFormat == "agent-raw" {
			diskMeta, writeErr = backupVolumeRawBlock(ctrl, session, idx, label, vol, snap, baseOffset, grandTotal, startedAt, onProgress)
		} else {
			diskMeta, writeErr = backupVolumeTar(ctrl, session, idx, label, vol, snap, baseOffset, grandTotal, startedAt, onProgress)
		}

		_ = snap.Cleanup()
		if writeErr != nil {
			return repo.BackupManifest{}, repo.BackupStats{}, strings.Join(techs, ","), writeErr
		}
		baseOffset += diskMeta.StreamBytes
	}

	manifest, stats, err := session.Commit()
	if err != nil {
		return repo.BackupManifest{}, repo.BackupStats{}, strings.Join(techs, ","), err
	}
	committed = true
	return manifest, stats, strings.Join(techs, ","), nil
}

func backupVolumeRawBlock(
	ctrl *Controller,
	session *repo.BackupSession,
	idx int,
	label string,
	vol VolumeInfo,
	snap SnapshotHandle,
	baseOffset int64,
	grandTotal int64,
	startedAt time.Time,
	onProgress func(ProgressInfo),
) (repo.ManifestDisk, error) {
	if snap.BlockDevice == "" {
		return repo.ManifestDisk{}, fmt.Errorf(
			"raw blok imici üçün %s üzərində VSS/LVM snapshot yaradıla bilmədi (Windows-da Administrator, Linux-da root/LVM tələb olunur): %s",
			vol.Path, snap.Note)
	}

	f, err := os.Open(snap.BlockDevice)
	if err != nil {
		return repo.ManifestDisk{}, fmt.Errorf("raw snapshot cihazı açılmadı (%s): %w", snap.BlockDevice, err)
	}
	defer f.Close()

	var r io.Reader = f
	if vol.TotalBytes > 0 {
		r = io.LimitReader(f, vol.TotalBytes)
	}
	wrapped := &ctrlStreamReader{
		src:        r,
		ctrl:       ctrl,
		baseOffset: baseOffset,
		totalBytes: grandTotal,
		startedAt:  startedAt,
		lastEmit:   startedAt.Add(-2 * time.Second),
		onProgress: onProgress,
	}
	return session.WriteDisk(int32(idx), label, vol.Path, vol.TotalBytes, wrapped)
}

func backupVolumeTar(
	ctrl *Controller,
	session *repo.BackupSession,
	idx int,
	label string,
	vol VolumeInfo,
	snap SnapshotHandle,
	baseOffset int64,
	grandTotal int64,
	startedAt time.Time,
	onProgress func(ProgressInfo),
) (repo.ManifestDisk, error) {
	pr, pw := io.Pipe()
	tarErrCh := make(chan error, 1)

	go func() {
		err := streamDirectoryAsTar(ctrl, snap.SourcePath, pw, baseOffset, grandTotal, startedAt, onProgress)
		_ = pw.CloseWithError(err)
		tarErrCh <- err
	}()

	diskMeta, writeErr := session.WriteDisk(int32(idx), label, vol.Path, vol.TotalBytes, pr)
	_ = pr.Close()
	tarErr := <-tarErrCh
	if writeErr != nil {
		return repo.ManifestDisk{}, writeErr
	}
	if tarErr != nil {
		return repo.ManifestDisk{}, tarErr
	}
	return diskMeta, nil
}

// RestoreToDir extracts an agent-tar or agent-system backup (or raw images for agent-raw) into outDir.
func RestoreToDir(r *repo.Repo, backupID, outDir string) (repo.ManifestDisk, error) {
	m, err := r.FindBackup(backupID)
	if err != nil {
		return repo.ManifestDisk{}, err
	}
	if m.DiskFormat != "agent-tar" && m.DiskFormat != "agent-system" && m.DiskFormat != "agent-raw" {
		return repo.ManifestDisk{}, fmt.Errorf("backup %s has format %q, expected agent backup", backupID, m.DiskFormat)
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

	var lastDisk repo.ManifestDisk
	for idx, d := range m.Disks {
		if m.DiskFormat == "agent-raw" {
			imgPath := filepath.Join(cleanBase, fmt.Sprintf("volume-%d.img", idx))
			restored, err := r.RestoreDiskToFile(backupID, idx, imgPath)
			if err != nil {
				return repo.ManifestDisk{}, err
			}
			lastDisk = restored
			continue
		}

		targetDir, err := RestoreTargetDir(cleanBase, m.DiskFormat, idx, d.FileName)
		if err != nil {
			return repo.ManifestDisk{}, err
		}
		restored, err := extractTarDisk(r, backupID, idx, targetDir)
		if err != nil {
			return repo.ManifestDisk{}, err
		}
		lastDisk = restored
	}
	return lastDisk, nil
}

// RestoreTargetDir resolves the destination directory for an agent disk/volume restore.
func RestoreTargetDir(outDir, diskFormat string, diskIdx int, fileName string) (string, error) {
	cleanBase, err := filepath.Abs(outDir)
	if err != nil {
		return "", err
	}
	if diskFormat == "agent-system" {
		return filepath.Join(cleanBase, fmt.Sprintf("vol-%d-%s", diskIdx, sanitizeVolFolder(fileName))), nil
	}
	return cleanBase, nil
}

// WriteRawDiskStream writes a raw volume stream from src to volume-<diskIdx>.img under outDir.
func WriteRawDiskStream(src io.Reader, outDir string, diskIdx int) (int64, error) {
	cleanBase, err := filepath.Abs(outDir)
	if err != nil {
		return 0, err
	}
	if err := os.MkdirAll(cleanBase, 0o750); err != nil {
		return 0, err
	}
	imgPath := filepath.Join(cleanBase, fmt.Sprintf("volume-%d.img", diskIdx))
	f, err := os.OpenFile(imgPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o640)
	if err != nil {
		return 0, err
	}
	buf := make([]byte, 256*1024)
	n, copyErr := io.CopyBuffer(f, src, buf)
	syncErr := f.Sync()
	closeErr := f.Close()
	if copyErr != nil {
		return n, copyErr
	}
	if syncErr != nil {
		return n, syncErr
	}
	if closeErr != nil {
		return n, closeErr
	}
	return n, nil
}

// RestoreRawVolume streams a raw volume/disk image from backupID[diskIdx] straight to a target block device
// (e.g. /dev/sda2, \\.\E:) or file path for Bare-Metal Recovery (BMR).
func RestoreRawVolume(r *repo.Repo, backupID string, diskIdx int, targetDeviceOrFile string) (repo.ManifestDisk, error) {
	if strings.TrimSpace(targetDeviceOrFile) == "" {
		return repo.ManifestDisk{}, errors.New("target block device or output file path is required")
	}
	m, err := r.FindBackup(backupID)
	if err != nil {
		return repo.ManifestDisk{}, err
	}
	if diskIdx < 0 || diskIdx >= len(m.Disks) {
		return repo.ManifestDisk{}, fmt.Errorf("disk index %d out of range (0..%d)", diskIdx, len(m.Disks)-1)
	}

	var f *os.File
	if _, statErr := os.Stat(targetDeviceOrFile); statErr == nil {
		f, err = os.OpenFile(targetDeviceOrFile, os.O_WRONLY, 0o640)
	} else {
		if pErr := os.MkdirAll(filepath.Dir(targetDeviceOrFile), 0o750); pErr != nil {
			return repo.ManifestDisk{}, pErr
		}
		f, err = os.OpenFile(targetDeviceOrFile, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o640)
	}
	if err != nil {
		return repo.ManifestDisk{}, fmt.Errorf("open target %s: %w", targetDeviceOrFile, err)
	}

	diskMeta, rErr := r.RestoreDisk(backupID, diskIdx, f)
	_ = f.Sync()
	cErr := f.Close()
	if rErr != nil {
		return repo.ManifestDisk{}, rErr
	}
	if cErr != nil {
		return repo.ManifestDisk{}, cErr
	}
	return diskMeta, nil
}

func extractTarDisk(r *repo.Repo, backupID string, diskIdx int, outDir string) (repo.ManifestDisk, error) {
	pr, pw := io.Pipe()
	restoreErrCh := make(chan error, 1)
	var restoredDisk repo.ManifestDisk
	go func() {
		d, err := r.RestoreDisk(backupID, diskIdx, pw)
		restoredDisk = d
		_ = pw.CloseWithError(err)
		restoreErrCh <- err
	}()

	extractErr := ExtractTarReader(pr, outDir)
	_ = pr.Close()
	rErr := <-restoreErrCh
	if extractErr != nil {
		return repo.ManifestDisk{}, extractErr
	}
	if rErr != nil {
		return repo.ManifestDisk{}, rErr
	}
	return restoredDisk, nil
}

// ExtractTarReader safely extracts a tar archive stream into outDir with traversal checks.
func ExtractTarReader(src io.Reader, outDir string) error {
	cleanBase, err := filepath.Abs(outDir)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(cleanBase, 0o750); err != nil {
		return err
	}

	tr := tar.NewReader(src)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}

		rel := filepath.FromSlash(hdr.Name)
		target := filepath.Clean(filepath.Join(cleanBase, rel))
		if target != cleanBase && !strings.HasPrefix(target, cleanBase+string(os.PathSeparator)) {
			return fmt.Errorf("blocked unsafe archive path %q", hdr.Name)
		}

		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(target, os.FileMode(hdr.Mode)&0o777); err != nil {
				return err
			}
		case tar.TypeReg:
			if err := os.MkdirAll(filepath.Dir(target), 0o750); err != nil {
				return err
			}
			f, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, os.FileMode(hdr.Mode)&0o777)
			if err != nil {
				return err
			}
			_, copyErr := io.Copy(f, tr)
			closeErr := f.Close()
			if copyErr != nil {
				return copyErr
			}
			if closeErr != nil {
				return closeErr
			}
			_ = os.Chtimes(target, hdr.ModTime, hdr.ModTime)
		}
	}
}

// EstimateTreeSize estimates the total byte size of regular files under root.
func EstimateTreeSize(ctx context.Context, root string) int64 {
	var total int64
	_ = filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err != nil {
			return nil
		}
		if d.IsDir() && shouldSkipDir(p, d.Name()) {
			return filepath.SkipDir
		}
		if !d.IsDir() && !shouldSkipFile(d.Name()) {
			if info, iErr := d.Info(); iErr == nil {
				total += info.Size()
			}
		}
		return nil
	})
	return total
}

// StreamDirectoryAsTar streams root's directory tree as a tar archive into w.
func StreamDirectoryAsTar(ctrl *Controller, root string, w io.Writer) error {
	return streamDirectoryAsTar(ctrl, root, w, 0, 0, time.Now(), nil)
}

func streamDirectoryAsTar(
	ctrl *Controller,
	root string,
	w io.Writer,
	baseOffset int64,
	totalBytes int64,
	startedAt time.Time,
	onProgress func(ProgressInfo),
) error {
	if ctrl == nil {
		ctrl = NewController(context.Background())
		defer ctrl.Cancel()
	}
	tw := tar.NewWriter(w)

	absRoot, err := filepath.Abs(root)
	if err != nil {
		return err
	}

	lastEmit := startedAt.Add(-2 * time.Second)
	var processed int64

	walkErr := filepath.WalkDir(absRoot, func(path string, d os.DirEntry, walkErr error) error {
		if err := ctrl.waitIfPaused(); err != nil {
			return err
		}
		if walkErr != nil {
			return nil
		}

		if d.IsDir() && path != absRoot && shouldSkipDir(path, d.Name()) {
			return filepath.SkipDir
		}

		info, err := d.Info()
		if err != nil {
			return nil
		}
		rel, err := filepath.Rel(absRoot, path)
		if err != nil || rel == "." {
			return nil
		}

		if !info.IsDir() && shouldSkipFile(d.Name()) {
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

		f, err := os.Open(path)
		if err != nil {
			// Skip locked OS files gracefully when running without VSS or on transient files.
			return nil
		}

		if err := tw.WriteHeader(hdr); err != nil {
			_ = f.Close()
			return err
		}

		buf := make([]byte, 256*1024)
		var written int64
		for {
			if err := ctrl.waitIfPaused(); err != nil {
				_ = f.Close()
				return err
			}
			n, rErr := f.Read(buf)
			if n > 0 {
				if written+int64(n) > hdr.Size {
					n = int(hdr.Size - written)
				}
				if n > 0 {
					if _, wErr := tw.Write(buf[:n]); wErr != nil {
						_ = f.Close()
						return wErr
					}
					written += int64(n)
					processed += int64(n)
				}
				now := time.Now()
				if onProgress != nil && now.Sub(lastEmit) >= 800*time.Millisecond {
					lastEmit = now
					emitProgress(onProgress, baseOffset+processed, totalBytes, startedAt)
				}
			}
			if rErr == io.EOF || written >= hdr.Size {
				break
			}
			if rErr != nil {
				_ = f.Close()
				return rErr
			}
		}
		if written < hdr.Size {
			// Pad remaining bytes if file shrank mid-read so tar stream stays valid.
			pad := make([]byte, min(hdr.Size-written, 256*1024))
			for written < hdr.Size {
				chunk := min(hdr.Size-written, int64(len(pad)))
				if _, wErr := tw.Write(pad[:chunk]); wErr != nil {
					_ = f.Close()
					return wErr
				}
				written += chunk
			}
		}
		return f.Close()
	})
	if walkErr != nil {
		return walkErr
	}
	return tw.Close()
}

type ctrlStreamReader struct {
	src        io.Reader
	ctrl       *Controller
	baseOffset int64
	totalBytes int64
	readBytes  int64
	startedAt  time.Time
	lastEmit   time.Time
	onProgress func(ProgressInfo)
}

func (r *ctrlStreamReader) Read(p []byte) (int, error) {
	if err := r.ctrl.waitIfPaused(); err != nil {
		return 0, err
	}
	n, err := r.src.Read(p)
	if n > 0 {
		r.readBytes += int64(n)
		now := time.Now()
		if r.onProgress != nil && now.Sub(r.lastEmit) >= 800*time.Millisecond {
			r.lastEmit = now
			emitProgress(r.onProgress, r.baseOffset+r.readBytes, r.totalBytes, r.startedAt)
		}
	}
	return n, err
}

func shouldSkipDir(fullPath, name string) bool {
	if runtime.GOOS == "windows" {
		low := strings.ToLower(name)
		return low == "$recycle.bin" || low == "system volume information"
	}
	switch fullPath {
	case "/proc", "/sys", "/dev", "/run", "/tmp", "/mnt", "/media", "/lost+found":
		return true
	}
	return false
}

func shouldSkipFile(name string) bool {
	if runtime.GOOS == "windows" {
		low := strings.ToLower(name)
		return low == "pagefile.sys" || low == "hiberfil.sys" || low == "swapfile.sys" || low == "dumpstack.log.tmp"
	}
	return false
}

func sanitizeVolFolder(p string) string {
	s := strings.TrimSpace(p)
	s = strings.ReplaceAll(s, ":", "")
	s = strings.ReplaceAll(s, "\\", "_")
	s = strings.ReplaceAll(s, "/", "_")
	s = strings.Trim(s, "_")
	if s == "" {
		return "root"
	}
	return s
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
