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
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/devaxion/dxvault/proxy/internal/driver"
	"github.com/devaxion/dxvault/proxy/internal/driver/vadp"
	"github.com/devaxion/dxvault/proxy/internal/driver/vddk"
	"github.com/devaxion/dxvault/proxy/internal/repo"
	"github.com/devaxion/dxvault/proxy/internal/winsvc"
)

type daemonJob struct {
	ID           string            `json:"id"`
	Status       string            `json:"status"`
	Progress     progressPayload   `json:"progress"`
	BackupType   string            `json:"backup_type,omitempty"`
	Result       *backupJSONOutput `json:"result,omitempty"`
	ErrorMessage string            `json:"error_message,omitempty"`
	LogOutput    string            `json:"log_output,omitempty"`
	StartedUTC   time.Time         `json:"started_utc"`
	FinishedUTC  *time.Time        `json:"finished_utc,omitempty"`
	stdinWriter  io.WriteCloser    `json:"-"`
	cmd          *exec.Cmd         `json:"-"`
	cancelReq    bool              `json:"-"`
	mu           sync.Mutex        `json:"-"`
}

type backupJSONOutput struct {
	Manifest repo.BackupManifest `json:"manifest"`
	Stats    repo.BackupStats    `json:"stats"`
}

type proxyDaemon struct {
	token string
	mu    sync.RWMutex
	jobs  map[string]*daemonJob
}

func runServe(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	listen := fs.String("listen", ":8443", "listen address (e.g. :8443 or 127.0.0.1:8443)")
	token := fs.String("token", os.Getenv("DXVAULT_PROXY_TOKEN"), "bearer auth token")
	tlsCert := fs.String("tls-cert", os.Getenv("DXVAULT_TLS_CERT"), "optional TLS certificate path")
	tlsKey := fs.String("tls-key", os.Getenv("DXVAULT_TLS_KEY"), "optional TLS private key path")
	serviceName := fs.String("service-name", "DXVaultProxy", "Windows service name")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*token) == "" {
		return errors.New("--token or DXVAULT_PROXY_TOKEN is required")
	}

	runServer := func(ctx context.Context) error {
		d := &proxyDaemon{
			token: *token,
			jobs:  make(map[string]*daemonJob),
		}

		mux := http.NewServeMux()
		mux.HandleFunc("/v1/health", d.auth(d.handleHealth))
		mux.HandleFunc("/v1/inventory", d.auth(d.handleInventory))
		mux.HandleFunc("/v1/resources", d.auth(d.handleResources))
		mux.HandleFunc("/v1/repo/init", d.auth(d.handleRepoInit))
		mux.HandleFunc("/v1/repo/backups", d.auth(d.handleRepoBackups))
		mux.HandleFunc("/v1/repo/delete-backup", d.auth(d.handleRepoDeleteBackup))
		mux.HandleFunc("/v1/repo/retention", d.auth(d.handleRepoRetention))
		mux.HandleFunc("/v1/repo/synth-full", d.auth(d.handleRepoSynthFull))
		mux.HandleFunc("/v1/repo/gc", d.auth(d.handleRepoGC))
		mux.HandleFunc("/v1/repo/flr-list", d.auth(d.handleRepoFLRList))
		mux.HandleFunc("/v1/repo/flr-extract", d.auth(d.handleRepoFLRExtract))
		mux.HandleFunc("/v1/restore", d.auth(d.handleRestoreLocal))
		mux.HandleFunc("/v1/restore-esxi", d.auth(d.handleRestoreESXi))
		mux.HandleFunc("/v1/backup/start", d.auth(d.handleBackupStart))
		mux.HandleFunc("/v1/jobs/", d.auth(d.handleJobAction))

		srv := &http.Server{
			Addr:              *listen,
			Handler:           mux,
			ReadHeaderTimeout: 15 * time.Second,
		}

		go func() {
			<-ctx.Done()
			shutCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			_ = srv.Shutdown(shutCtx)
		}()

		fmt.Fprintf(os.Stderr, "dxvault-proxy daemon %s listening on %s (os=%s/%s, vddk=%v)\n",
			version, *listen, runtime.GOOS, runtime.GOARCH, vddk.Available())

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

func runInstallProxyService(args []string) error {
	fs := flag.NewFlagSet("install-service", flag.ContinueOnError)
	listen := fs.String("listen", ":8443", "listen address")
	token := fs.String("token", os.Getenv("DXVAULT_PROXY_TOKEN"), "bearer token")
	tlsCert := fs.String("tls-cert", os.Getenv("DXVAULT_TLS_CERT"), "TLS cert path")
	tlsKey := fs.String("tls-key", os.Getenv("DXVAULT_TLS_KEY"), "TLS key path")
	serviceName := fs.String("service-name", "DXVaultProxy", "Windows service name")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*token) == "" {
		return errors.New("--token or DXVAULT_PROXY_TOKEN is required")
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	svcArgs := winsvc.BuildServeArgs(*listen, *token, *serviceName, *tlsCert, *tlsKey)
	if err := winsvc.InstallAndStart(*serviceName, "DXVault Backup Proxy Service", "DXVault remote data mover & backup proxy service.", exe, svcArgs...); err != nil {
		return err
	}
	fmt.Printf("Windows Service '%s' installed and started (%s)\n", *serviceName, *listen)
	return nil
}

func runUninstallProxyService(args []string) error {
	fs := flag.NewFlagSet("uninstall-service", flag.ContinueOnError)
	serviceName := fs.String("service-name", "DXVaultProxy", "Windows service name")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if err := winsvc.Uninstall(*serviceName); err != nil {
		return err
	}
	fmt.Printf("Windows Service '%s' uninstalled\n", *serviceName)
	return nil
}

func (d *proxyDaemon) auth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		got := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		if len(got) == 0 || subtle.ConstantTimeCompare([]byte(got), []byte(d.token)) != 1 {
			writeJSONError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		next(w, r)
	}
}

func (d *proxyDaemon) handleHealth(w http.ResponseWriter, r *http.Request) {
	modes := []string{"http-nfc", "datastore-http", "ssh"}
	if vddk.Available() {
		modes = append(vddk.SupportedTransports(), modes...)
	}
	if hasSanFabricOnLinux() {
		modes = append(modes, "san-lun-visible")
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status":          "ok",
		"version":         version,
		"os":              runtime.GOOS,
		"arch":            runtime.GOARCH,
		"vddk_available":  vddk.Available(),
		"transport_modes": modes,
	})
}

func hasSanFabricOnLinux() bool {
	if runtime.GOOS != "linux" {
		return false
	}
	if ents, err := os.ReadDir("/sys/class/fc_host"); err == nil && len(ents) > 0 {
		return true
	}
	if matches, err := filepath.Glob("/dev/mapper/mpath*"); err == nil && len(matches) > 0 {
		return true
	}
	return false
}

type targetReq struct {
	Endpoint string `json:"endpoint"`
	Username string `json:"username"`
	Password string `json:"password"`
	Insecure bool   `json:"insecure"`
	Driver   string `json:"driver,omitempty"`
}

func (d *proxyDaemon) handleInventory(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "POST required")
		return
	}
	var req targetReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
	defer cancel()

	report, err := fetchInventoryByDriver(ctx, req.Driver, driver.ConnectionConfig{
		Endpoint: req.Endpoint, Username: req.Username, Password: req.Password, Insecure: req.Insecure,
	})
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, report)
}

func (d *proxyDaemon) handleResources(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "POST required")
		return
	}
	var req targetReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
	defer cancel()

	res, err := fetchResourcesByDriver(ctx, req.Driver, driver.ConnectionConfig{
		Endpoint: req.Endpoint, Username: req.Username, Password: req.Password, Insecure: req.Insecure,
	})
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

type repoReq struct {
	RepoPath   string `json:"repo_path"`
	Passphrase string `json:"passphrase"`
	BackupID   string `json:"backup_id,omitempty"`
	OutDir     string `json:"out_dir,omitempty"`
	VmMoRef    string `json:"vm_moref,omitempty"`
	KeepLast   int    `json:"keep_last,omitempty"`
	KeepDaily  int    `json:"keep_daily,omitempty"`
	KeepWeekly int    `json:"keep_weekly,omitempty"`
	KeepMonth  int    `json:"keep_monthly,omitempty"`
	KeepYear   int    `json:"keep_yearly,omitempty"`
	KeepWithin int    `json:"keep_within_days,omitempty"`
}

func (d *proxyDaemon) handleRepoInit(w http.ResponseWriter, r *http.Request) {
	var req repoReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	rp, err := repo.Init(req.RepoPath, req.Passphrase)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	_ = rp.Close()
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (d *proxyDaemon) handleRepoBackups(w http.ResponseWriter, r *http.Request) {
	var req repoReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	rp, err := repo.Open(req.RepoPath, req.Passphrase)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	defer rp.Close()

	list, err := rp.ListBackups()
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if list == nil {
		list = []repo.BackupManifest{}
	}
	repo.StripFileCatalogs(list)
	writeJSON(w, http.StatusOK, list)
}

func (d *proxyDaemon) handleRepoDeleteBackup(w http.ResponseWriter, r *http.Request) {
	var req repoReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	rp, err := repo.Open(req.RepoPath, req.Passphrase)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	defer rp.Close()

	if err := rp.DeleteBackup(req.BackupID); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	stats, err := rp.GC()
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, stats)
}

func (d *proxyDaemon) handleRepoRetention(w http.ResponseWriter, r *http.Request) {
	var req repoReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	rp, err := repo.Open(req.RepoPath, req.Passphrase)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	defer rp.Close()

	res, err := rp.ApplyRetention(repo.RetentionPolicy{
		KeepLast: req.KeepLast, KeepDaily: req.KeepDaily, KeepWeekly: req.KeepWeekly, KeepMonthly: req.KeepMonth, KeepYearly: req.KeepYear, KeepWithinDays: req.KeepWithin,
	}, req.VmMoRef, true)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (d *proxyDaemon) handleRepoSynthFull(w http.ResponseWriter, r *http.Request) {
	var req repoReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	rp, err := repo.Open(req.RepoPath, req.Passphrase)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	defer rp.Close()

	manifest, stats, err := rp.CreateSyntheticFull(req.BackupID)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, backupJSONOutput{Manifest: manifest, Stats: stats})
}

func (d *proxyDaemon) handleRepoGC(w http.ResponseWriter, r *http.Request) {
	var req repoReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	rp, err := repo.Open(req.RepoPath, req.Passphrase)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	defer rp.Close()

	stats, err := rp.GC()
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, stats)
}

func (d *proxyDaemon) handleRepoFLRList(w http.ResponseWriter, r *http.Request) {
	var req struct {
		RepoPath   string `json:"repo_path"`
		Passphrase string `json:"passphrase"`
		BackupID   string `json:"backup_id"`
		DiskIndex  int    `json:"disk_index"`
		Prefix     string `json:"prefix"`
		Limit      int    `json:"limit"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	rp, err := repo.Open(req.RepoPath, req.Passphrase)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	defer rp.Close()

	entries, sourceKind, err := rp.InspectBackupEntries(req.BackupID, req.DiskIndex, req.Prefix, req.Limit)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"backup_id":   req.BackupID,
		"disk_index":  req.DiskIndex,
		"source_kind": sourceKind,
		"entries":     entries,
	})
}

func (d *proxyDaemon) handleRepoFLRExtract(w http.ResponseWriter, r *http.Request) {
	var req struct {
		RepoPath   string `json:"repo_path"`
		Passphrase string `json:"passphrase"`
		BackupID   string `json:"backup_id"`
		DiskIndex  int    `json:"disk_index"`
		EntryPath  string `json:"entry_path"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	rp, err := repo.Open(req.RepoPath, req.Passphrase)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	defer rp.Close()

	w.Header().Set("Content-Type", "application/octet-stream")
	if _, err := rp.ExtractBackupEntry(req.BackupID, req.DiskIndex, req.EntryPath, w); err != nil {
		// Note: headers already flushed if partial write occurred; report error on stderr cleanly.
		fmt.Fprintf(os.Stderr, "flr-extract error: %v\n", err)
	}
}

func (d *proxyDaemon) handleRestoreLocal(w http.ResponseWriter, r *http.Request) {
	var req repoReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	rp, err := repo.Open(req.RepoPath, req.Passphrase)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	defer rp.Close()

	man, err := rp.FindBackup(req.BackupID)
	if err != nil {
		writeJSONError(w, http.StatusNotFound, err.Error())
		return
	}
	if err := os.MkdirAll(req.OutDir, 0o750); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	var lines []string
	for idx, disk := range man.Disks {
		name := restoredFileName(man.DiskFormat, idx)
		outPath := req.OutDir + string(os.PathSeparator) + name
		restored, err := rp.RestoreDiskToFile(req.BackupID, idx, outPath)
		if err != nil {
			writeJSONError(w, http.StatusInternalServerError, err.Error())
			return
		}
		lines = append(lines, fmt.Sprintf("Restored %s -> %s (%s)", disk.Label, outPath, formatBytes(restored.StreamBytes)))
	}
	writeJSON(w, http.StatusOK, map[string]string{"message": strings.Join(lines, "\n"), "out_dir": req.OutDir})
}

type restoreEsxiReq struct {
	Endpoint      string `json:"endpoint"`
	Username      string `json:"username"`
	Password      string `json:"password"`
	Insecure      bool   `json:"insecure"`
	Driver        string `json:"driver,omitempty"`
	RepoPath      string `json:"repo_path"`
	Passphrase    string `json:"passphrase"`
	BackupID      string `json:"backup_id"`
	VMName        string `json:"vm_name"`
	HostName      string `json:"host_name,omitempty"`
	DatastoreName string `json:"datastore_name"`
	NetworkName   string `json:"network_name"`
	NumCPUs       int32  `json:"num_cpus"`
	MemoryMB      int64  `json:"memory_mb"`
	PowerOn       bool   `json:"power_on"`
}

func (d *proxyDaemon) handleRestoreESXi(w http.ResponseWriter, r *http.Request) {
	var req restoreEsxiReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	rp, err := repo.Open(req.RepoPath, req.Passphrase)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	defer rp.Close()

	man, err := rp.FindBackup(req.BackupID)
	if err != nil {
		writeJSONError(w, http.StatusNotFound, err.Error())
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 180*time.Minute)
	defer cancel()

	res, err := restoreHypervisorByDriver(ctx, req.Driver, 22, driver.ConnectionConfig{
		Endpoint: req.Endpoint, Username: req.Username, Password: req.Password, Insecure: req.Insecure,
	}, rp, man, vadp.DirectRestoreSpec{
		VMName: req.VMName, HostName: req.HostName, DatastoreName: req.DatastoreName, NetworkName: req.NetworkName,
		NumCPUs: req.NumCPUs, MemoryMB: req.MemoryMB, PowerOn: req.PowerOn,
	})
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

type startBackupReq struct {
	Endpoint   string `json:"endpoint"`
	Username   string `json:"username"`
	Password   string `json:"password"`
	Insecure   bool   `json:"insecure"`
	Driver     string `json:"driver,omitempty"`
	VMMoRef    string `json:"vm_moref"`
	RepoPath   string `json:"repo_path"`
	Passphrase string `json:"passphrase"`
	Mode       string `json:"mode"`
	Transport  string `json:"transport,omitempty"`
	Quiesce    bool   `json:"quiesce"`
}

func (d *proxyDaemon) handleBackupStart(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "POST required")
		return
	}
	var req startBackupReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}

	exe, err := os.Executable()
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}

	args := []string{
		"backup",
		"--endpoint", req.Endpoint,
		"--user", req.Username,
		"--vm", req.VMMoRef,
		"--repo", req.RepoPath,
		"--mode", nonEmpty(req.Mode, "cbt"),
		"--json",
	}
	if req.Insecure {
		args = append(args, "--insecure")
	}
	if req.Quiesce {
		args = append(args, "--quiesce")
	}
	if strings.TrimSpace(req.Driver) != "" {
		args = append(args, "--driver", req.Driver)
	}
	if strings.TrimSpace(req.Transport) != "" {
		args = append(args, "--transport", req.Transport)
	}

	cmd := exec.Command(exe, args...)
	cmd.Env = append(os.Environ(),
		"DXVAULT_PASSWORD="+req.Password,
		"DXVAULT_REPO_PASSPHRASE="+req.Passphrase,
	)

	stdin, err := cmd.StdinPipe()
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}

	if err := cmd.Start(); err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}

	idBytes := make([]byte, 8)
	_, _ = rand.Read(idBytes)
	jobID := hex.EncodeToString(idBytes)

	job := &daemonJob{
		ID:          jobID,
		Status:      "Running",
		StartedUTC:  time.Now().UTC(),
		stdinWriter: stdin,
		cmd:         cmd,
	}
	d.mu.Lock()
	d.jobs[jobID] = job
	d.mu.Unlock()

	go func() {
		var logLines []string
		sc := bufio.NewScanner(stderr)
		for sc.Scan() {
			line := sc.Text()
			if strings.HasPrefix(line, "PROGRESS ") {
				var p progressPayload
				if json.Unmarshal([]byte(strings.TrimPrefix(line, "PROGRESS ")), &p) == nil {
					job.mu.Lock()
					job.Progress = p
					job.mu.Unlock()
				}
			} else {
				logLines = append(logLines, line)
			}
		}

		outBytes, _ := io.ReadAll(stdout)
		waitErr := cmd.Wait()
		fin := time.Now().UTC()

		job.mu.Lock()
		defer job.mu.Unlock()
		job.FinishedUTC = &fin
		job.LogOutput = strings.Join(logLines, "\n")

		if waitErr != nil {
			if job.cancelReq {
				job.Status = "Cancelled"
			} else {
				job.Status = "Failed"
				job.ErrorMessage = extractLastError(logLines, waitErr)
			}
			return
		}

		var res backupJSONOutput
		if uErr := json.Unmarshal(outBytes, &res); uErr != nil {
			job.Status = "Failed"
			job.ErrorMessage = uErr.Error()
			return
		}
		job.Status = "Succeeded"
		job.BackupType = res.Manifest.BackupType
		job.Progress.Percent = 100
		job.Result = &res
	}()

	writeJSON(w, http.StatusAccepted, map[string]string{"job_id": jobID, "status": "Running"})
}

func (d *proxyDaemon) handleJobAction(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, "/v1/jobs/")
	parts := strings.Split(strings.Trim(rest, "/"), "/")
	if len(parts) == 0 || parts[0] == "" {
		writeJSONError(w, http.StatusBadRequest, "job id required")
		return
	}

	d.mu.RLock()
	job, ok := d.jobs[parts[0]]
	d.mu.RUnlock()
	if !ok {
		writeJSONError(w, http.StatusNotFound, "job not found")
		return
	}

	if len(parts) == 1 && r.Method == http.MethodGet {
		job.mu.Lock()
		defer job.mu.Unlock()
		writeJSON(w, http.StatusOK, job)
		return
	}

	if len(parts) == 2 && r.Method == http.MethodPost {
		action := parts[1]
		job.mu.Lock()
		defer job.mu.Unlock()
		if job.Status != "Running" && job.Status != "Paused" {
			writeJSONError(w, http.StatusBadRequest, "job is not active")
			return
		}
		switch action {
		case "pause":
			_, _ = io.WriteString(job.stdinWriter, "pause\n")
			job.Status = "Paused"
		case "resume":
			_, _ = io.WriteString(job.stdinWriter, "resume\n")
			job.Status = "Running"
		case "cancel":
			job.cancelReq = true
			job.Status = "Cancelling"
			_, _ = io.WriteString(job.stdinWriter, "cancel\n")
		default:
			writeJSONError(w, http.StatusBadRequest, "unknown action")
			return
		}
		writeJSON(w, http.StatusOK, job)
		return
	}

	writeJSONError(w, http.StatusMethodNotAllowed, "invalid job method")
}

func extractLastError(lines []string, fallback error) string {
	for i := len(lines) - 1; i >= 0; i-- {
		if strings.HasPrefix(strings.ToLower(lines[i]), "error:") {
			return lines[i]
		}
	}
	if len(lines) > 0 {
		return lines[len(lines)-1]
	}
	return fallback.Error()
}

func nonEmpty(v, def string) string {
	if strings.TrimSpace(v) == "" {
		return def
	}
	return v
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeJSONError(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}
