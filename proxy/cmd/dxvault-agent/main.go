package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/devaxion/dxvault/proxy/internal/agent"
	"github.com/devaxion/dxvault/proxy/internal/repo"
	"github.com/devaxion/dxvault/proxy/internal/winsvc"
)

const agentVersion = "0.1.0-agent"

type agentJob struct {
	ID           string              `json:"id"`
	Status       string              `json:"status"`
	SnapshotTech string              `json:"snapshot_tech,omitempty"`
	Progress     agent.ProgressInfo  `json:"progress"`
	Manifest     *repo.BackupManifest `json:"manifest,omitempty"`
	Stats        *repo.BackupStats    `json:"stats,omitempty"`
	ErrorMessage string              `json:"error_message,omitempty"`
	StartedUTC   time.Time           `json:"started_utc"`
	FinishedUTC  *time.Time          `json:"finished_utc,omitempty"`
	ctrl         *agent.Controller   `json:"-"`
	cancelReq    bool                `json:"-"`
	mu           sync.Mutex          `json:"-"`
}

type agentDaemon struct {
	token string
	mu    sync.RWMutex
	jobs  map[string]*agentJob
}

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(2)
	}

	var err error
	switch os.Args[1] {
	case "serve":
		err = runServe(os.Args[2:])
	case "install-service":
		err = runInstallService(os.Args[2:])
	case "uninstall-service":
		err = runUninstallService(os.Args[2:])
	case "backup":
		err = runBackupCLI(os.Args[2:])
	case "restore":
		err = runRestoreCLI(os.Args[2:])
	case "restore-raw":
		err = runRestoreRawCLI(os.Args[2:])
	case "archive-db-logs":
		err = runArchiveDBLogsCLI(os.Args[2:])
	case "restore-db-pitr":
		err = runRestoreDBPITRCLI(os.Args[2:])
	case "version":
		fmt.Printf("dxvault-agent %s\n", agentVersion)
		return
	case "-h", "--help", "help":
		printUsage()
		return
	default:
		err = fmt.Errorf("unknown command: %s", os.Args[1])
	}

	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

func printUsage() {
	fmt.Fprintf(os.Stderr, `dxvault-agent %s

Usage:
  dxvault-agent serve            --listen :8444 --token <secret> [--tls-cert c --tls-key k]
  dxvault-agent install-service  --listen :8444 --token <secret> [--service-name DXVaultAgent]
  dxvault-agent uninstall-service [--service-name DXVaultAgent]
  dxvault-agent backup  --path <dir> --repo <dir> [--passphrase <p>] [--snapshot=true]
  dxvault-agent restore     --repo <dir> --backup-id <id> --out <dir> [--passphrase <p>]
  dxvault-agent restore-raw     --repo <dir> --backup-id <id> --disk-index 0 --target <device_or_img> [--passphrase <p>]
  dxvault-agent archive-db-logs --engine <postgres|mysql> --log-dir <dir> --repo <dir> [--passphrase <p>]
  dxvault-agent restore-db-pitr --engine <postgres|mysql> --target-time <RFC3339> --repo <dir> --out <dir>
  dxvault-agent version
`, agentVersion)
}

func runServe(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	listen := fs.String("listen", ":8444", "listen address")
	token := fs.String("token", os.Getenv("DXVAULT_AGENT_TOKEN"), "bearer token")
	tlsCert := fs.String("tls-cert", os.Getenv("DXVAULT_TLS_CERT"), "TLS cert path")
	tlsKey := fs.String("tls-key", os.Getenv("DXVAULT_TLS_KEY"), "TLS key path")
	serviceName := fs.String("service-name", "DXVaultAgent", "Windows service name")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*token) == "" {
		return errors.New("--token or DXVAULT_AGENT_TOKEN is required")
	}

	runServer := func(ctx context.Context) error {
		d := &agentDaemon{token: *token, jobs: make(map[string]*agentJob)}
		mux := http.NewServeMux()
		mux.HandleFunc("/v1/health", d.auth(d.handleHealth))
		mux.HandleFunc("/v1/backup/start", d.auth(d.handleBackupStart))
		mux.HandleFunc("/v1/backup/stream", d.auth(d.handleBackupStream))
		mux.HandleFunc("/v1/jobs/", d.auth(d.handleJobAction))
		mux.HandleFunc("/v1/restore", d.auth(d.handleRestore))
		mux.HandleFunc("/v1/restore/stream", d.auth(d.handleRestoreStream))
		mux.HandleFunc("/v1/pitr/archive", d.auth(d.handlePITRArchive))
		mux.HandleFunc("/v1/pitr/restore", d.auth(d.handlePITRRestore))
		mux.HandleFunc("/v1/fs/shares", d.auth(d.handleFSShares))
		mux.HandleFunc("/v1/fs/scan", d.auth(d.handleFSScan))
		mux.HandleFunc("/v1/fs/backup", d.auth(d.handleFSBackup))
		mux.HandleFunc("/v1/fs/restore", d.auth(d.handleFSRestore))
		mux.HandleFunc("/v1/fs/prune", d.auth(d.handleFSPrune))

		srv := &http.Server{Addr: *listen, Handler: mux, ReadHeaderTimeout: 15 * time.Second}
		go func() {
			<-ctx.Done()
			c, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			_ = srv.Shutdown(c)
		}()

		fmt.Fprintf(os.Stderr, "dxvault-agent %s listening on %s (%s/%s, snapshot=%s)\n",
			agentVersion, *listen, runtime.GOOS, runtime.GOARCH, agent.SnapshotTechName())

		if *tlsCert != "" && *tlsKey != "" {
			if err := srv.ListenAndServeTLS(*tlsCert, *tlsKey); err != nil && !errors.Is(err, http.ErrServerClosed) {
				return err
			}
			return nil
		}
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			return err
		}
		return nil
	}

	if winsvc.IsWindowsService() {
		return winsvc.RunService(*serviceName, runServer)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return runServer(ctx)
}

func runInstallService(args []string) error {
	fs := flag.NewFlagSet("install-service", flag.ContinueOnError)
	listen := fs.String("listen", ":8444", "listen address")
	token := fs.String("token", os.Getenv("DXVAULT_AGENT_TOKEN"), "bearer token")
	tlsCert := fs.String("tls-cert", os.Getenv("DXVAULT_TLS_CERT"), "TLS cert path")
	tlsKey := fs.String("tls-key", os.Getenv("DXVAULT_TLS_KEY"), "TLS key path")
	serviceName := fs.String("service-name", "DXVaultAgent", "Windows service name")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*token) == "" {
		return errors.New("--token or DXVAULT_AGENT_TOKEN is required")
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	svcArgs := winsvc.BuildServeArgs(*listen, *token, *serviceName, *tlsCert, *tlsKey)
	if err := winsvc.InstallAndStart(*serviceName, "DXVault In-Guest Backup Agent", "DXVault silent VSS/LVM backup and DB PITR agent service.", exe, svcArgs...); err != nil {
		return err
	}
	fmt.Printf("Windows Service '%s' installed and started (%s)\n", *serviceName, *listen)
	return nil
}

func runUninstallService(args []string) error {
	fs := flag.NewFlagSet("uninstall-service", flag.ContinueOnError)
	serviceName := fs.String("service-name", "DXVaultAgent", "Windows service name")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if err := winsvc.Uninstall(*serviceName); err != nil {
		return err
	}
	fmt.Printf("Windows Service '%s' uninstalled\n", *serviceName)
	return nil
}

func (d *agentDaemon) auth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		got := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		if len(got) == 0 || subtle.ConstantTimeCompare([]byte(got), []byte(d.token)) != 1 {
			writeJSONErr(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		next(w, r)
	}
}

func (d *agentDaemon) handleHealth(w http.ResponseWriter, r *http.Request) {
	host, _ := os.Hostname()
	vols := agent.DiscoverVolumes(r.Context())
	writeJSON(w, http.StatusOK, map[string]any{
		"status":        "ok",
		"version":       agentVersion,
		"hostname":      host,
		"os":            runtime.GOOS,
		"arch":          runtime.GOARCH,
		"snapshot_tech": agent.SnapshotTechName(),
		"volumes":       vols,
	})
}

type backupStartReq struct {
	Scope       string `json:"scope"` // "path" (default), "system", "system-raw"
	SourcePath  string `json:"source_path"`
	RepoPath    string `json:"repo_path"`
	Passphrase  string `json:"passphrase"`
	UseSnapshot bool   `json:"use_snapshot"`
	AppQuiesce  string `json:"app_quiesce,omitempty"` // "" | "auto" | "postgres" | "mysql" | "mssql"
}

func (d *agentDaemon) handleBackupStart(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONErr(w, http.StatusMethodNotAllowed, "POST required")
		return
	}
	var req backupStartReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSONErr(w, http.StatusBadRequest, err.Error())
		return
	}
	scope := strings.ToLower(strings.TrimSpace(req.Scope))
	if scope == "" {
		scope = "path"
	}
	if scope == "path" && strings.TrimSpace(req.SourcePath) == "" {
		writeJSONErr(w, http.StatusBadRequest, "source_path is required when scope=path")
		return
	}
	if strings.TrimSpace(req.RepoPath) == "" || strings.TrimSpace(req.Passphrase) == "" {
		writeJSONErr(w, http.StatusBadRequest, "repo_path and passphrase are required")
		return
	}

	rp, err := openOrInitRepo(req.RepoPath, req.Passphrase)
	if err != nil {
		writeJSONErr(w, http.StatusBadRequest, err.Error())
		return
	}

	idBytes := make([]byte, 8)
	_, _ = rand.Read(idBytes)
	jobID := hex.EncodeToString(idBytes)

	ctrl := agent.NewController(context.Background())
	job := &agentJob{
		ID:         jobID,
		Status:     "Running",
		StartedUTC: time.Now().UTC(),
		ctrl:       ctrl,
	}
	d.mu.Lock()
	d.jobs[jobID] = job
	d.mu.Unlock()

	go func() {
		defer rp.Close()
		defer ctrl.Cancel()

		host, _ := os.Hostname()
		if host == "" {
			host = "guest"
		}
		progressCb := func(p agent.ProgressInfo) {
			job.mu.Lock()
			job.Progress = p
			job.mu.Unlock()
		}

		var (
			man     repo.BackupManifest
			stats   repo.BackupStats
			tech    string
			bErr    error
			appNote string
		)
		if strings.TrimSpace(req.AppQuiesce) != "" {
			eng, thaw, qErr := agent.PrepareAppQuiesce(context.Background(), agent.QuiesceConfig{Mode: req.AppQuiesce})
			if qErr != nil {
				bErr = qErr
			} else {
				appNote = eng
				defer thaw()
			}
		}
		if bErr == nil {
			switch scope {
			case "system":
				man, stats, tech, bErr = agent.BackupSystem(context.Background(), ctrl, rp, host, false, req.UseSnapshot, progressCb)
			case "system-raw":
				man, stats, tech, bErr = agent.BackupSystem(context.Background(), ctrl, rp, host, true, true, progressCb)
			default:
				man, stats, tech, bErr = agent.BackupPath(context.Background(), ctrl, rp, host, req.SourcePath, req.UseSnapshot, progressCb)
			}
		}
		if appNote != "" {
			tech = tech + "+" + appNote
		}

		fin := time.Now().UTC()
		job.mu.Lock()
		defer job.mu.Unlock()
		job.FinishedUTC = &fin
		job.SnapshotTech = tech

		if bErr != nil {
			if job.cancelReq {
				job.Status = "Cancelled"
			} else {
				job.Status = "Failed"
				job.ErrorMessage = bErr.Error()
			}
			return
		}

		job.Status = "Succeeded"
		job.Progress.Percent = 100
		job.Manifest = &man
		job.Stats = &stats
	}()

	writeJSON(w, http.StatusAccepted, map[string]string{"job_id": jobID, "status": "Running"})
}

func (d *agentDaemon) handleJobAction(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, "/v1/jobs/")
	parts := strings.Split(strings.Trim(rest, "/"), "/")
	if len(parts) == 0 || parts[0] == "" {
		writeJSONErr(w, http.StatusBadRequest, "job id required")
		return
	}
	d.mu.RLock()
	job, ok := d.jobs[parts[0]]
	d.mu.RUnlock()
	if !ok {
		writeJSONErr(w, http.StatusNotFound, "job not found")
		return
	}

	if len(parts) == 1 && r.Method == http.MethodGet {
		job.mu.Lock()
		defer job.mu.Unlock()
		writeJSON(w, http.StatusOK, job)
		return
	}
	if len(parts) == 2 && r.Method == http.MethodPost {
		job.mu.Lock()
		defer job.mu.Unlock()
		if job.Status != "Running" && job.Status != "Paused" {
			writeJSONErr(w, http.StatusBadRequest, "job is not active")
			return
		}
		switch parts[1] {
		case "pause":
			job.ctrl.SetPaused(true)
			job.Status = "Paused"
		case "resume":
			job.ctrl.SetPaused(false)
			job.Status = "Running"
		case "cancel":
			job.cancelReq = true
			job.Status = "Cancelling"
			job.ctrl.Cancel()
		default:
			writeJSONErr(w, http.StatusBadRequest, "unknown action")
			return
		}
		writeJSON(w, http.StatusOK, job)
		return
	}
	writeJSONErr(w, http.StatusMethodNotAllowed, "invalid method")
}

type restoreReq struct {
	RepoPath   string `json:"repo_path"`
	Passphrase string `json:"passphrase"`
	BackupID   string `json:"backup_id"`
	OutDir     string `json:"out_dir"`
}

func (d *agentDaemon) handleRestore(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONErr(w, http.StatusMethodNotAllowed, "POST required")
		return
	}
	var req restoreReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSONErr(w, http.StatusBadRequest, err.Error())
		return
	}
	rp, err := repo.Open(req.RepoPath, req.Passphrase)
	if err != nil {
		writeJSONErr(w, http.StatusBadRequest, err.Error())
		return
	}
	defer rp.Close()

	disk, err := agent.RestoreToDir(rp, req.BackupID, req.OutDir)
	if err != nil {
		writeJSONErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status":       "ok",
		"out_dir":      req.OutDir,
		"stream_bytes": disk.StreamBytes,
	})
}

type backupStreamReq struct {
	Scope       string `json:"scope"`        // "path" (default), "system", "system-raw"
	SourcePath  string `json:"source_path"`  // directory or volume path
	VolumeIndex int    `json:"volume_index"` // volume index when scope is system/system-raw
	UseSnapshot bool   `json:"use_snapshot"`
	AppQuiesce  string `json:"app_quiesce,omitempty"`
}

func (d *agentDaemon) handleBackupStream(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONErr(w, http.StatusMethodNotAllowed, "POST required")
		return
	}
	var req backupStreamReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSONErr(w, http.StatusBadRequest, err.Error())
		return
	}
	scope := strings.ToLower(strings.TrimSpace(req.Scope))
	if scope == "" {
		scope = "path"
	}

	var (
		vol        agent.VolumeInfo
		diskFormat string
		useSnap    = req.UseSnapshot
		estBytes   int64
	)

	switch scope {
	case "path":
		if strings.TrimSpace(req.SourcePath) == "" {
			writeJSONErr(w, http.StatusBadRequest, "source_path is required when scope=path")
			return
		}
		if _, err := os.Stat(req.SourcePath); err != nil {
			writeJSONErr(w, http.StatusBadRequest, err.Error())
			return
		}
		diskFormat = "agent-tar"
		estBytes = agent.EstimateTreeSize(r.Context(), req.SourcePath)
		vol = agent.VolumeInfo{
			Path:       req.SourcePath,
			Label:      filepath.Base(req.SourcePath),
			TotalBytes: estBytes,
		}
	case "system", "system-raw":
		vols := agent.DiscoverVolumes(r.Context())
		if len(vols) == 0 {
			writeJSONErr(w, http.StatusBadRequest, "sistemdə heç bir lokal disk/həcm tapılmadı")
			return
		}
		matchedIdx := -1
		if strings.TrimSpace(req.SourcePath) != "" {
			for i, v := range vols {
				if strings.EqualFold(v.Path, req.SourcePath) {
					matchedIdx = i
					break
				}
			}
		}
		if matchedIdx < 0 {
			if req.VolumeIndex < 0 || req.VolumeIndex >= len(vols) {
				writeJSONErr(w, http.StatusBadRequest, fmt.Sprintf("volume_index %d out of range (0..%d)", req.VolumeIndex, len(vols)-1))
				return
			}
			matchedIdx = req.VolumeIndex
		}
		vol = vols[matchedIdx]
		if scope == "system-raw" {
			diskFormat = "agent-raw"
			useSnap = true
			estBytes = vol.TotalBytes
		} else {
			diskFormat = "agent-system"
			used := vol.TotalBytes - vol.FreeBytes
			if vol.FreeBytes > 0 && used > 0 {
				estBytes = used
			} else if vol.TotalBytes > 0 {
				estBytes = vol.TotalBytes
			} else {
				estBytes = agent.EstimateTreeSize(r.Context(), vol.Path)
			}
		}
	default:
		writeJSONErr(w, http.StatusBadRequest, fmt.Sprintf("unsupported scope %q", scope))
		return
	}

	var appNote string
	if strings.TrimSpace(req.AppQuiesce) != "" {
		eng, thaw, qErr := agent.PrepareAppQuiesce(r.Context(), agent.QuiesceConfig{Mode: req.AppQuiesce})
		if qErr != nil {
			writeJSONErr(w, http.StatusBadRequest, qErr.Error())
			return
		}
		appNote = eng
		defer thaw()
	}

	snap, err := agent.AcquireSnapshot(r.Context(), vol.Path, useSnap)
	if err != nil {
		writeJSONErr(w, http.StatusBadRequest, err.Error())
		return
	}
	defer func() { _ = snap.Cleanup() }()

	var rawFile *os.File
	if diskFormat == "agent-raw" {
		if snap.BlockDevice == "" {
			writeJSONErr(w, http.StatusBadRequest, fmt.Sprintf(
				"raw blok imici üçün %s üzərində VSS/LVM snapshot yaradıla bilmədi (Windows-da Administrator, Linux-da root/LVM tələb olunur): %s",
				vol.Path, snap.Note))
			return
		}
		rawFile, err = os.Open(snap.BlockDevice)
		if err != nil {
			writeJSONErr(w, http.StatusBadRequest, fmt.Sprintf("raw snapshot cihazı açılmadı (%s): %v", snap.BlockDevice, err))
			return
		}
		defer rawFile.Close()
	}

	host, _ := os.Hostname()
	if host == "" {
		host = "guest"
	}
	label := vol.Path
	if vol.Label != "" {
		label = fmt.Sprintf("%s (%s)", vol.Path, vol.Label)
	}
	tech := snap.Tech
	if appNote != "" {
		tech = tech + "+" + appNote
	}

	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Add("Trailer", "X-DXVault-Stream-Status")
	w.Header().Add("Trailer", "X-DXVault-Stream-Error")
	w.Header().Set("X-DXVault-Disk-Format", diskFormat)
	w.Header().Set("X-DXVault-Snapshot-Tech", tech)
	w.Header().Set("X-DXVault-Host", host)
	w.Header().Set("X-DXVault-Label", label)
	w.Header().Set("X-DXVault-File-Name", vol.Path)
	w.Header().Set("X-DXVault-Capacity-Bytes", strconv.FormatInt(vol.TotalBytes, 10))
	w.Header().Set("X-DXVault-Estimated-Bytes", strconv.FormatInt(estBytes, 10))
	w.WriteHeader(http.StatusOK)

	ctrl := agent.NewController(r.Context())
	defer ctrl.Cancel()

	var streamErr error
	if diskFormat == "agent-raw" {
		var src io.Reader = rawFile
		if vol.TotalBytes > 0 {
			src = io.LimitReader(rawFile, vol.TotalBytes)
		}
		buf := make([]byte, 256*1024)
		_, streamErr = io.CopyBuffer(w, src, buf)
	} else {
		bw := bufio.NewWriterSize(w, 256*1024)
		streamErr = agent.StreamDirectoryAsTar(ctrl, snap.SourcePath, bw)
		if streamErr == nil {
			streamErr = bw.Flush()
		}
	}

	if streamErr != nil {
		w.Header().Set("X-DXVault-Stream-Status", "error")
		w.Header().Set("X-DXVault-Stream-Error", streamErr.Error())
		return
	}
	w.Header().Set("X-DXVault-Stream-Status", "ok")
}

func (d *agentDaemon) handleRestoreStream(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONErr(w, http.StatusMethodNotAllowed, "POST required")
		return
	}
	q := r.URL.Query()
	outDir := strings.TrimSpace(q.Get("out_dir"))
	if outDir == "" {
		writeJSONErr(w, http.StatusBadRequest, "out_dir query parameter is required")
		return
	}
	diskFormat := strings.TrimSpace(q.Get("disk_format"))
	if diskFormat == "" {
		diskFormat = "agent-tar"
	}
	diskIdx := 0
	if rawIdx := strings.TrimSpace(q.Get("disk_index")); rawIdx != "" {
		parsed, err := strconv.Atoi(rawIdx)
		if err != nil || parsed < 0 {
			writeJSONErr(w, http.StatusBadRequest, "invalid disk_index")
			return
		}
		diskIdx = parsed
	}
	fileName := strings.TrimSpace(q.Get("file_name"))

	if diskFormat == "agent-raw" {
		n, err := agent.WriteRawDiskStream(r.Body, outDir, diskIdx)
		if err != nil {
			writeJSONErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"status":        "ok",
			"out_dir":       outDir,
			"bytes_written": n,
		})
		return
	}

	targetDir, err := agent.RestoreTargetDir(outDir, diskFormat, diskIdx, fileName)
	if err != nil {
		writeJSONErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := agent.ExtractTarReader(r.Body, targetDir); err != nil {
		writeJSONErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status":  "ok",
		"out_dir": targetDir,
	})
}

func runBackupCLI(args []string) error {
	fs := flag.NewFlagSet("backup", flag.ContinueOnError)
	scope := fs.String("scope", "path", "backup scope: path, system, or system-raw")
	src := fs.String("path", "", "source directory/volume (for scope=path)")
	repoPath := fs.String("repo", os.Getenv("DXVAULT_REPO"), "repository path")
	pass := fs.String("passphrase", os.Getenv("DXVAULT_REPO_PASSPHRASE"), "repository passphrase")
	snap := fs.Bool("snapshot", true, "use VSS (Windows) or LVM (Linux) snapshot")
	appQuiesce := fs.String("app-quiesce", "", "optional DB quiesce mode: auto, postgres, mysql, mssql")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *repoPath == "" || *pass == "" || (*scope == "path" && *src == "") {
		return errors.New("--repo, --passphrase (and --path for scope=path) are required")
	}

	rp, err := openOrInitRepo(*repoPath, *pass)
	if err != nil {
		return err
	}
	defer rp.Close()

	if strings.TrimSpace(*appQuiesce) != "" {
		eng, thaw, qErr := agent.PrepareAppQuiesce(context.Background(), agent.QuiesceConfig{Mode: *appQuiesce})
		if qErr != nil {
			return qErr
		}
		if eng != "" {
			defer thaw()
		}
	}

	host, _ := os.Hostname()
	var (
		man   repo.BackupManifest
		stats repo.BackupStats
		tech  string
	)
	switch *scope {
	case "system":
		man, stats, tech, err = agent.BackupSystem(context.Background(), nil, rp, host, false, *snap, nil)
	case "system-raw":
		man, stats, tech, err = agent.BackupSystem(context.Background(), nil, rp, host, true, true, nil)
	default:
		man, stats, tech, err = agent.BackupPath(context.Background(), nil, rp, host, *src, *snap, nil)
	}
	if err != nil {
		return err
	}
	fmt.Printf("Backup ID: %s | Format: %s | Snapshot: %s | Raw: %d B | Stored: %d B (dedup=%d/%d)\n",
		man.BackupID, man.DiskFormat, tech, stats.RawBytes, stats.StoredBytes, stats.DedupedChunks, stats.TotalChunks)
	return nil
}

func runRestoreCLI(args []string) error {
	fs := flag.NewFlagSet("restore", flag.ContinueOnError)
	repoPath := fs.String("repo", os.Getenv("DXVAULT_REPO"), "repository path")
	pass := fs.String("passphrase", os.Getenv("DXVAULT_REPO_PASSPHRASE"), "repository passphrase")
	backupID := fs.String("backup-id", "", "backup ID")
	outDir := fs.String("out", "", "output directory")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *repoPath == "" || *pass == "" || *backupID == "" || *outDir == "" {
		return errors.New("--repo, --passphrase, --backup-id and --out are required")
	}
	rp, err := repo.Open(*repoPath, *pass)
	if err != nil {
		return err
	}
	defer rp.Close()

	disk, err := agent.RestoreToDir(rp, *backupID, *outDir)
	if err != nil {
		return err
	}
	fmt.Printf("Restored %d bytes to %s\n", disk.StreamBytes, *outDir)
	return nil
}

func runRestoreRawCLI(args []string) error {
	fs := flag.NewFlagSet("restore-raw", flag.ContinueOnError)
	repoPath := fs.String("repo", os.Getenv("DXVAULT_REPO"), "repository path")
	pass := fs.String("passphrase", os.Getenv("DXVAULT_REPO_PASSPHRASE"), "repository passphrase")
	backupID := fs.String("backup-id", "", "backup ID")
	diskIdx := fs.Int("disk-index", 0, "disk/volume index")
	target := fs.String("target", "", "target block device (e.g. /dev/sda2 or \\\\.\\E:) or image path")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *repoPath == "" || *pass == "" || *backupID == "" || *target == "" {
		return errors.New("--repo, --passphrase, --backup-id and --target are required")
	}
	rp, err := repo.Open(*repoPath, *pass)
	if err != nil {
		return err
	}
	defer rp.Close()

	disk, err := agent.RestoreRawVolume(rp, *backupID, *diskIdx, *target)
	if err != nil {
		return err
	}
	fmt.Printf("BMR restored %d bytes (%s) to %s (SHA-256 verified)\n", disk.StreamBytes, disk.Label, *target)
	return nil
}

func runArchiveDBLogsCLI(args []string) error {
	fs := flag.NewFlagSet("archive-db-logs", flag.ContinueOnError)
	engine := fs.String("engine", "postgres", "postgres or mysql")
	logDir := fs.String("log-dir", "", "WAL / binlog directory")
	repoPath := fs.String("repo", os.Getenv("DXVAULT_REPO"), "repository path")
	pass := fs.String("passphrase", os.Getenv("DXVAULT_REPO_PASSPHRASE"), "repository passphrase")
	asJSON := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	rp, err := openOrInitRepo(*repoPath, *pass)
	if err != nil {
		return err
	}
	defer rp.Close()
	host, _ := os.Hostname()
	res, err := agent.ArchiveWALSegments(context.Background(), rp, agent.PITRArchiveConfig{
		Engine: *engine, HostName: host, LogDir: *logDir,
	})
	if err != nil {
		return err
	}
	if *asJSON {
		return json.NewEncoder(os.Stdout).Encode(res)
	}
	fmt.Printf("PITR archived %d %s segments (backup_id=%s)\n", res.SegmentsArchived, res.Engine, res.BackupID)
	return nil
}

func runRestoreDBPITRCLI(args []string) error {
	fs := flag.NewFlagSet("restore-db-pitr", flag.ContinueOnError)
	engine := fs.String("engine", "postgres", "postgres or mysql")
	targetStr := fs.String("target-time", "", "RFC3339 target timestamp (e.g. 2026-12-02T10:20:00Z)")
	repoPath := fs.String("repo", os.Getenv("DXVAULT_REPO"), "repository path")
	pass := fs.String("passphrase", os.Getenv("DXVAULT_REPO_PASSPHRASE"), "repository passphrase")
	outDir := fs.String("out", "", "output directory")
	hostFilter := fs.String("host", "", "optional host filter")
	includeBase := fs.Bool("include-base", true, "restore base backup prior to logs")
	asJSON := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	tt, err := time.Parse(time.RFC3339, strings.TrimSpace(*targetStr))
	if err != nil {
		return fmt.Errorf("invalid --target-time (expected RFC3339): %w", err)
	}
	rp, err := repo.Open(*repoPath, *pass)
	if err != nil {
		return err
	}
	defer rp.Close()
	res, err := agent.RestoreDBPointInTime(context.Background(), rp, agent.PITRRestoreConfig{
		Engine: *engine, HostName: *hostFilter, TargetTime: tt, OutDir: *outDir, IncludeBase: *includeBase,
	})
	if err != nil {
		return err
	}
	if *asJSON {
		return json.NewEncoder(os.Stdout).Encode(res)
	}
	fmt.Printf("PITR restored %d segments to %s (config: %s)\n", len(res.RestoredSegments), res.LogsDir, res.RecoveryConfigPath)
	return nil
}

func (d *agentDaemon) handlePITRArchive(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONErr(w, http.StatusMethodNotAllowed, "POST required")
		return
	}
	var req struct {
		Engine     string `json:"engine"`
		LogDir     string `json:"log_dir"`
		RepoPath   string `json:"repo_path"`
		Passphrase string `json:"passphrase"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSONErr(w, http.StatusBadRequest, err.Error())
		return
	}
	rp, err := openOrInitRepo(req.RepoPath, req.Passphrase)
	if err != nil {
		writeJSONErr(w, http.StatusBadRequest, err.Error())
		return
	}
	defer rp.Close()
	host, _ := os.Hostname()
	res, err := agent.ArchiveWALSegments(r.Context(), rp, agent.PITRArchiveConfig{
		Engine: req.Engine, HostName: host, LogDir: req.LogDir,
	})
	if err != nil {
		writeJSONErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (d *agentDaemon) handlePITRRestore(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONErr(w, http.StatusMethodNotAllowed, "POST required")
		return
	}
	var req struct {
		Engine      string `json:"engine"`
		TargetTime  string `json:"target_time"`
		HostName    string `json:"host_name"`
		RepoPath    string `json:"repo_path"`
		Passphrase  string `json:"passphrase"`
		OutDir      string `json:"out_dir"`
		IncludeBase bool   `json:"include_base"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSONErr(w, http.StatusBadRequest, err.Error())
		return
	}
	tt, err := time.Parse(time.RFC3339, strings.TrimSpace(req.TargetTime))
	if err != nil {
		writeJSONErr(w, http.StatusBadRequest, "invalid target_time (RFC3339 required)")
		return
	}
	rp, err := repo.Open(req.RepoPath, req.Passphrase)
	if err != nil {
		writeJSONErr(w, http.StatusBadRequest, err.Error())
		return
	}
	defer rp.Close()
	res, err := agent.RestoreDBPointInTime(r.Context(), rp, agent.PITRRestoreConfig{
		Engine: req.Engine, HostName: req.HostName, TargetTime: tt, OutDir: req.OutDir, IncludeBase: req.IncludeBase,
	})
	if err != nil {
		writeJSONErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func openOrInitRepo(path, passphrase string) (*repo.Repo, error) {
	if _, err := os.Stat(path + string(os.PathSeparator) + "repo.json"); os.IsNotExist(err) {
		return repo.Init(path, passphrase)
	}
	return repo.Open(path, passphrase)
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeJSONErr(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}
