package agent

import (
	"archive/tar"
	"context"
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
	"time"

	"github.com/devaxion/dxvault/proxy/internal/repo"
)

// PITRArchiveConfig configures continuous WAL / binlog segment archiving into a DXVault repo.
type PITRArchiveConfig struct {
	Engine    string // "postgres" | "mysql"
	HostName  string
	LogDir    string
	StateFile string
}

// PITRArchiveResult summarizes newly archived transaction log segments.
type PITRArchiveResult struct {
	BackupID         string   `json:"backup_id,omitempty"`
	Engine           string   `json:"engine"`
	SegmentsArchived int      `json:"segments_archived"`
	Files            []string `json:"files"`
	RawBytes         int64    `json:"raw_bytes"`
	StoredBytes      int64    `json:"stored_bytes"`
}

// PITRRestoreConfig configures point-in-time database recovery to an exact timestamp.
type PITRRestoreConfig struct {
	Engine      string    // "postgres" | "mysql"
	HostName    string    // optional filter
	TargetTime  time.Time // exact point-in-time cutoff (UTC)
	OutDir      string
	IncludeBase bool
}

// PITRRestoreResult reports restored base backup, replayed WAL/binlog segments, and recovery config files.
type PITRRestoreResult struct {
	Engine             string   `json:"engine"`
	TargetTimeUTC      string   `json:"target_time_utc"`
	BaseBackupID       string   `json:"base_backup_id,omitempty"`
	LogBackupIDs       []string `json:"log_backup_ids"`
	RestoredSegments   []string `json:"restored_segments"`
	SkippedAfterTarget int      `json:"skipped_after_target"`
	LogsDir            string   `json:"logs_dir"`
	RecoveryConfigPath string   `json:"recovery_config_path"`
}

type pitrState struct {
	Archived map[string]string `json:"archived"` // relPath -> sha256
}

func normalizePITREngine(e string) (string, string, error) {
	switch strings.ToLower(strings.TrimSpace(e)) {
	case "postgres", "postgresql", "pg":
		return "postgres", "db-wal-postgres", nil
	case "mysql", "mariadb":
		return "mysql", "db-binlog-mysql", nil
	default:
		return "", "", fmt.Errorf("unsupported PITR engine %q (expected postgres or mysql)", e)
	}
}

// ArchiveWALSegments scans LogDir for new or updated PostgreSQL WAL / MySQL binlog segments
// and archives them as an encrypted deduplicated tar stream in r.
func ArchiveWALSegments(ctx context.Context, r *repo.Repo, cfg PITRArchiveConfig) (PITRArchiveResult, error) {
	engine, diskFormat, err := normalizePITREngine(cfg.Engine)
	if err != nil {
		return PITRArchiveResult{}, err
	}
	if strings.TrimSpace(cfg.LogDir) == "" {
		return PITRArchiveResult{}, errors.New("log_dir is required")
	}
	info, err := os.Stat(cfg.LogDir)
	if err != nil || !info.IsDir() {
		return PITRArchiveResult{}, fmt.Errorf("invalid log_dir %q: %v", cfg.LogDir, err)
	}
	host := strings.TrimSpace(cfg.HostName)
	if host == "" {
		host, _ = os.Hostname()
		if host == "" {
			host = "db-host"
		}
	}

	statePath := strings.TrimSpace(cfg.StateFile)
	if statePath == "" {
		statePath = filepath.Join(r.Root(), fmt.Sprintf("pitr-state-%s-%s.json", engine, sanitizeID(host)))
	}
	st := loadPITRState(statePath)

	type candFile struct {
		absPath string
		relPath string
		size    int64
		modTime time.Time
		sha256  string
	}
	var candidates []candFile
	err = filepath.WalkDir(cfg.LogDir, func(p string, d os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if d.IsDir() {
			return nil
		}
		base := d.Name()
		if strings.HasSuffix(base, ".tmp") || strings.HasSuffix(base, ".ready") || strings.HasSuffix(base, ".done") {
			return nil
		}
		fi, err := d.Info()
		if err != nil {
			return err
		}
		sum, err := fileSHA256(p)
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(cfg.LogDir, p)
		rel = filepath.ToSlash(rel)
		if st.Archived[rel] == sum {
			return nil
		}
		candidates = append(candidates, candFile{
			absPath: p,
			relPath: rel,
			size:    fi.Size(),
			modTime: fi.ModTime().UTC(),
			sha256:  sum,
		})
		return nil
	})
	if err != nil {
		return PITRArchiveResult{}, err
	}
	if len(candidates) == 0 {
		return PITRArchiveResult{Engine: engine, Files: []string{}}, nil
	}

	sort.Slice(candidates, func(i, j int) bool {
		if !candidates[i].modTime.Equal(candidates[j].modTime) {
			return candidates[i].modTime.Before(candidates[j].modTime)
		}
		return candidates[i].relPath < candidates[j].relPath
	})

	pr, pw := io.Pipe()
	go func() {
		tw := tar.NewWriter(pw)
		for _, cf := range candidates {
			hdr := &tar.Header{
				Name:    cf.relPath,
				Size:    cf.size,
				Mode:    0o640,
				ModTime: cf.modTime,
			}
			if err := tw.WriteHeader(hdr); err != nil {
				_ = pw.CloseWithError(err)
				return
			}
			f, err := os.Open(cf.absPath)
			if err != nil {
				_ = pw.CloseWithError(err)
				return
			}
			_, copyErr := io.Copy(tw, f)
			_ = f.Close()
			if copyErr != nil {
				_ = pw.CloseWithError(copyErr)
				return
			}
		}
		_ = tw.Close()
		_ = pw.Close()
	}()

	var totalRaw int64
	var fileNames []string
	for _, cf := range candidates {
		totalRaw += cf.size
		fileNames = append(fileNames, cf.relPath)
	}

	session, err := r.BeginBackup(fmt.Sprintf("%s (%s)", host, engine), fmt.Sprintf("pitr-%s-%s", engine, sanitizeID(host)),
		fmt.Sprintf("pitr://%s/%s", engine, host), candidates[len(candidates)-1].modTime.Format(time.RFC3339))
	if err != nil {
		return PITRArchiveResult{}, err
	}
	session.SetChainMetadata("log", "", diskFormat)
	committed := false
	defer func() {
		if !committed {
			session.Abort()
		}
	}()

	if _, err := session.WriteDisk(0, engine+"-logs", fmt.Sprintf("%s-logs.tar", engine), totalRaw, pr); err != nil {
		return PITRArchiveResult{}, err
	}
	manifest, bStats, err := session.Commit()
	if err != nil {
		return PITRArchiveResult{}, err
	}
	committed = true

	for _, cf := range candidates {
		st.Archived[cf.relPath] = cf.sha256
	}
	if err := savePITRState(statePath, st); err != nil {
		return PITRArchiveResult{}, err
	}

	return PITRArchiveResult{
		BackupID:         manifest.BackupID,
		Engine:           engine,
		SegmentsArchived: len(candidates),
		Files:            fileNames,
		RawBytes:         bStats.RawBytes,
		StoredBytes:      bStats.StoredBytes,
	}, nil
}

// RestoreDBPointInTime restores the latest matching base backup (optional) plus all WAL/binlog
// segments modified at or before cfg.TargetTime, and writes engine recovery instructions.
func RestoreDBPointInTime(ctx context.Context, r *repo.Repo, cfg PITRRestoreConfig) (PITRRestoreResult, error) {
	engine, diskFormat, err := normalizePITREngine(cfg.Engine)
	if err != nil {
		return PITRRestoreResult{}, err
	}
	if cfg.TargetTime.IsZero() {
		return PITRRestoreResult{}, errors.New("target_time is required")
	}
	if strings.TrimSpace(cfg.OutDir) == "" {
		return PITRRestoreResult{}, errors.New("out_dir is required")
	}
	targetUTC := cfg.TargetTime.UTC()

	backups, err := r.ListBackups()
	if err != nil {
		return PITRRestoreResult{}, err
	}

	logsDir := filepath.Join(cfg.OutDir, "logs")
	if err := os.MkdirAll(logsDir, 0o755); err != nil {
		return PITRRestoreResult{}, err
	}

	res := PITRRestoreResult{
		Engine:        engine,
		TargetTimeUTC: targetUTC.Format(time.RFC3339),
		LogsDir:       logsDir,
	}

	// Optional base backup restore (latest full/tar backup <= targetUTC matching host if specified).
	if cfg.IncludeBase {
		var bestBase *repo.BackupManifest
		for i := range backups {
			bm := &backups[i]
			if bm.DiskFormat == diskFormat || strings.HasPrefix(bm.DiskFormat, "db-") {
				continue
			}
			if bm.DiskFormat != "agent-tar" && bm.DiskFormat != "agent-system" {
				continue
			}
			if cfg.HostName != "" && !strings.Contains(strings.ToLower(bm.VMName), strings.ToLower(cfg.HostName)) {
				continue
			}
			if bm.CreatedUTC.After(targetUTC) {
				continue
			}
			if bestBase == nil || bm.CreatedUTC.After(bestBase.CreatedUTC) {
				bestBase = bm
			}
		}
		if bestBase != nil {
			baseDir := filepath.Join(cfg.OutDir, "base")
			if _, err := RestoreToDir(r, bestBase.BackupID, baseDir); err != nil {
				return PITRRestoreResult{}, err
			}
			res.BaseBackupID = bestBase.BackupID
		}
	}

	// Collect and sort log archives chronologically.
	var logBackups []repo.BackupManifest
	for _, bm := range backups {
		if bm.DiskFormat != diskFormat {
			continue
		}
		if cfg.HostName != "" && !strings.Contains(strings.ToLower(bm.VMName), strings.ToLower(cfg.HostName)) {
			continue
		}
		logBackups = append(logBackups, bm)
	}
	sort.Slice(logBackups, func(i, j int) bool {
		return logBackups[i].CreatedUTC.Before(logBackups[j].CreatedUTC)
	})

	for _, lb := range logBackups {
		if ctx.Err() != nil {
			return PITRRestoreResult{}, ctx.Err()
		}
		if len(lb.Disks) == 0 {
			continue
		}
		vd, err := r.OpenVirtualDisk(lb.BackupID, 0)
		if err != nil {
			return PITRRestoreResult{}, err
		}
		tr := tar.NewReader(vd.NewStreamReader())
		usedArchive := false
		for {
			hdr, err := tr.Next()
			if err == io.EOF {
				break
			}
			if err != nil {
				_ = vd.Close()
				return PITRRestoreResult{}, err
			}
			if hdr.Typeflag != tar.TypeReg {
				continue
			}
			// Enforce strict Point-in-Time cutoff against each segment's timestamp.
			if hdr.ModTime.UTC().After(targetUTC) {
				res.SkippedAfterTarget++
				if _, err := io.Copy(io.Discard, tr); err != nil {
					_ = vd.Close()
					return PITRRestoreResult{}, err
				}
				continue
			}
			cleanName := filepath.Clean(filepath.FromSlash(hdr.Name))
			if strings.HasPrefix(cleanName, "..") {
				continue
			}
			destPath := filepath.Join(logsDir, cleanName)
			if err := os.MkdirAll(filepath.Dir(destPath), 0o755); err != nil {
				_ = vd.Close()
				return PITRRestoreResult{}, err
			}
			outF, err := os.OpenFile(destPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o640)
			if err != nil {
				_ = vd.Close()
				return PITRRestoreResult{}, err
			}
			if _, err := io.Copy(outF, tr); err != nil {
				_ = outF.Close()
				_ = vd.Close()
				return PITRRestoreResult{}, err
			}
			_ = outF.Close()
			_ = os.Chtimes(destPath, hdr.ModTime, hdr.ModTime)
			res.RestoredSegments = append(res.RestoredSegments, filepath.ToSlash(cleanName))
			usedArchive = true
		}
		_ = vd.Close()
		if usedArchive {
			res.LogBackupIDs = append(res.LogBackupIDs, lb.BackupID)
		}
	}

	// Generate engine recovery config/replay script.
	switch engine {
	case "postgres":
		sigPath := filepath.Join(cfg.OutDir, "recovery.signal")
		_ = os.WriteFile(sigPath, []byte("# DXVault PostgreSQL Point-in-Time Recovery Trigger\n"), 0o644)
		confPath := filepath.Join(cfg.OutDir, "postgresql.dxvault-pitr.conf")
		conf := fmt.Sprintf("# Append or include in postgresql.conf inside PGDATA\nrestore_command = 'cp \"%s/%%f\" \"%%p\"'\nrecovery_target_time = '%s'\nrecovery_target_inclusive = true\nrecovery_target_action = 'promote'\n",
			filepath.ToSlash(logsDir), targetUTC.Format("2006-01-02 15:04:05.000Z"))
		if err := os.WriteFile(confPath, []byte(conf), 0o644); err != nil {
			return PITRRestoreResult{}, err
		}
		res.RecoveryConfigPath = confPath
	case "mysql":
		scriptPath := filepath.Join(cfg.OutDir, "dxvault-pitr-replay.sh")
		var b strings.Builder
		b.WriteString("#!/usr/bin/env bash\nset -euo pipefail\n")
		b.WriteString(fmt.Sprintf("TARGET_DT=%q\n", targetUTC.Format("2006-01-02 15:04:05")))
		b.WriteString("mysqlbinlog --stop-datetime=\"$TARGET_DT\"")
		for _, seg := range res.RestoredSegments {
			b.WriteString(fmt.Sprintf(" %q", filepath.ToSlash(filepath.Join(logsDir, seg))))
		}
		b.WriteString(" | mysql -u root\n")
		if err := os.WriteFile(scriptPath, []byte(b.String()), 0o755); err != nil {
			return PITRRestoreResult{}, err
		}
		res.RecoveryConfigPath = scriptPath
	}

	return res, nil
}

func loadPITRState(path string) pitrState {
	st := pitrState{Archived: map[string]string{}}
	raw, err := os.ReadFile(path)
	if err != nil {
		return st
	}
	_ = json.Unmarshal(raw, &st)
	if st.Archived == nil {
		st.Archived = map[string]string{}
	}
	return st
}

func savePITRState(path string, st pitrState) error {
	raw, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, raw, 0o600)
}

func fileSHA256(p string) (string, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func sanitizeID(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(s) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		} else {
			b.WriteByte('-')
		}
	}
	res := strings.Trim(b.String(), "-")
	if res == "" {
		return "host"
	}
	return res
}
