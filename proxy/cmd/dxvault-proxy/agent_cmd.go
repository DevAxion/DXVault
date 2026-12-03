package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/devaxion/dxvault/proxy/internal/agent"
	"github.com/devaxion/dxvault/proxy/internal/repo"
)

type agentHealthInfo struct {
	Status       string             `json:"status"`
	Hostname     string             `json:"hostname"`
	SnapshotTech string             `json:"snapshot_tech"`
	Volumes      []agent.VolumeInfo `json:"volumes"`
}

func runAgentBackup(args []string) error {
	fs := flag.NewFlagSet("agent-backup", flag.ContinueOnError)
	agentURL := fs.String("agent-url", os.Getenv("DXVAULT_AGENT_URL"), "In-Guest agent base URL (e.g. https://10.30.1.18:8444)")
	agentToken := fs.String("agent-token", os.Getenv("DXVAULT_AGENT_TOKEN"), "In-Guest agent bearer token")
	insecure := fs.Bool("insecure", envBool("DXVAULT_INSECURE"), "skip agent TLS certificate verification")
	scopeFlag := fs.String("scope", "path", "backup scope: path, system, or system-raw")
	srcPath := fs.String("path", "", "source directory/path (when scope=path)")
	repoPath := fs.String("repo", os.Getenv("DXVAULT_REPO"), "repository directory path")
	passphrase := fs.String("passphrase", os.Getenv("DXVAULT_REPO_PASSPHRASE"), "repository encryption passphrase")
	useSnapshot := fs.Bool("snapshot", true, "use VSS (Windows) or LVM (Linux) snapshot")
	appQuiesce := fs.String("app-quiesce", "", "optional DB quiesce mode: auto, postgres, mysql, mssql")
	vmNameFlag := fs.String("vm-name", "", "override VM/host label stored in manifest")
	timeout := fs.Duration("timeout", 180*time.Minute, "backup timeout")
	asJSON := fs.Bool("json", false, "output JSON")

	if err := fs.Parse(args); err != nil {
		return err
	}

	baseURL := strings.TrimRight(strings.TrimSpace(*agentURL), "/")
	token := strings.TrimSpace(*agentToken)
	scope := strings.ToLower(strings.TrimSpace(*scopeFlag))
	if scope == "" {
		scope = "path"
	}
	if baseURL == "" || token == "" {
		return errors.New("--agent-url and --agent-token are required")
	}
	if strings.TrimSpace(*repoPath) == "" || strings.TrimSpace(*passphrase) == "" {
		return errors.New("--repo and --passphrase are required")
	}
	if scope == "path" && strings.TrimSpace(*srcPath) == "" {
		return errors.New("--path is required when --scope=path")
	}

	baseCtx, baseCancel := context.WithTimeout(context.Background(), *timeout)
	defer baseCancel()
	ctrl := newJobController(baseCtx)
	defer ctrl.cancel()
	ctrl.startStdinListener()
	ctx := ctrl.ctx

	r, err := openOrInitAgentRepo(*repoPath, *passphrase)
	if err != nil {
		return err
	}
	defer r.Close()

	client := newAgentHTTPClient(*insecure)
	manifest, stats, err := streamBackupFromAgent(ctx, client, ctrl, r, baseURL, token, agentBackupParams{
		Scope:       scope,
		SourcePath:  strings.TrimSpace(*srcPath),
		UseSnapshot: *useSnapshot,
		AppQuiesce:  strings.TrimSpace(*appQuiesce),
		VMName:      strings.TrimSpace(*vmNameFlag),
	})
	if err != nil {
		return err
	}
	return printBackupOutput(manifest, stats, *asJSON)
}

type agentBackupParams struct {
	Scope       string
	SourcePath  string
	UseSnapshot bool
	AppQuiesce  string
	VMName      string
}

func streamBackupFromAgent(
	ctx context.Context,
	client *http.Client,
	ctrl *jobController,
	r *repo.Repo,
	baseURL string,
	token string,
	p agentBackupParams,
) (repo.BackupManifest, repo.BackupStats, error) {
	health, err := fetchAgentHealth(ctx, client, baseURL, token)
	if err != nil {
		return repo.BackupManifest{}, repo.BackupStats{}, err
	}

	vmName := strings.TrimSpace(p.VMName)
	if vmName == "" {
		vmName = strings.TrimSpace(health.Hostname)
	}
	if vmName == "" {
		vmName = "guest"
	}

	var diskFormat string
	var targets []agent.VolumeInfo
	switch p.Scope {
	case "path":
		diskFormat = "agent-tar"
		targets = []agent.VolumeInfo{{
			Path:  p.SourcePath,
			Label: filepath.Base(p.SourcePath),
		}}
	case "system":
		diskFormat = "agent-system"
		targets = health.Volumes
	case "system-raw":
		diskFormat = "agent-raw"
		targets = health.Volumes
	default:
		return repo.BackupManifest{}, repo.BackupStats{}, fmt.Errorf("unsupported scope %q", p.Scope)
	}
	if len(targets) == 0 {
		return repo.BackupManifest{}, repo.BackupStats{}, errors.New("agentdə heç bir lokal disk/həcm tapılmadı")
	}

	var grandTotal int64
	for _, v := range targets {
		used := v.TotalBytes - v.FreeBytes
		if diskFormat != "agent-raw" && v.FreeBytes > 0 && used > 0 {
			grandTotal += used
		} else if v.TotalBytes > 0 {
			grandTotal += v.TotalBytes
		}
	}

	snapTech := strings.TrimSpace(health.SnapshotTech)
	if snapTech == "" {
		snapTech = "agent-stream"
	}

	session, err := r.BeginBackup(vmName, "agent-"+vmName, "agent://"+vmName, snapTech)
	if err != nil {
		return repo.BackupManifest{}, repo.BackupStats{}, err
	}
	session.SetChainMetadata("full", "", diskFormat)
	committed := false
	defer func() {
		if !committed {
			session.Abort()
		}
	}()

	var baseOffset int64
	for idx, vol := range targets {
		appQ := ""
		if idx == 0 {
			appQ = p.AppQuiesce
		}
		reqBody, _ := json.Marshal(map[string]any{
			"scope":        p.Scope,
			"source_path":  vol.Path,
			"volume_index": idx,
			"use_snapshot": p.UseSnapshot,
			"app_quiesce":  appQ,
		})
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+"/v1/backup/stream", bytes.NewReader(reqBody))
		if err != nil {
			return repo.BackupManifest{}, repo.BackupStats{}, err
		}
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")

		fmt.Fprintf(os.Stderr, "[%d/%d] Streaming In-Guest %s (%s) -> FastCDC -> Zstd -> AES-GCM...\n",
			idx+1, len(targets), vmName, vol.Path)

		resp, err := client.Do(req)
		if err != nil {
			return repo.BackupManifest{}, repo.BackupStats{}, err
		}
		if resp.StatusCode >= 400 {
			errMsg := readHTTPError(resp)
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusNotFound {
				return repo.BackupManifest{}, repo.BackupStats{}, errors.New("agentdə '/v1/backup/stream' endpoint-i tapılmadı (köhnə agent versiyası). Zəhmət olmasa 'In-Guest Agentlər -> + Uzaqdan Push-Deploy' ilə agenti yeniləyin")
			}
			return repo.BackupManifest{}, repo.BackupStats{}, fmt.Errorf("agent /v1/backup/stream: %s", errMsg)
		}

		fileName := strings.TrimSpace(resp.Header.Get("X-DXVault-File-Name"))
		if fileName == "" {
			fileName = vol.Path
		}
		label := strings.TrimSpace(resp.Header.Get("X-DXVault-Label"))
		if label == "" {
			label = fileName
		}
		capBytes := parseHeaderInt64(resp.Header.Get("X-DXVault-Capacity-Bytes"))
		estBytes := parseHeaderInt64(resp.Header.Get("X-DXVault-Estimated-Bytes"))

		totalForBar := grandTotal
		if totalForBar <= 0 && estBytes > 0 {
			totalForBar = estBytes
		}
		if totalForBar <= 0 {
			totalForBar = 1
		}

		sr := &trailerCheckedReader{src: resp.Body, resp: resp}
		wrapped := newControlledProgressReader(sr, ctrl, idx, label, baseOffset, totalForBar)
		diskMeta, writeErr := session.WriteDisk(int32(idx), label, fileName, capBytes, wrapped)
		_ = resp.Body.Close()
		if writeErr != nil {
			return repo.BackupManifest{}, repo.BackupStats{}, writeErr
		}
		baseOffset += diskMeta.StreamBytes
	}

	manifest, stats, err := session.Commit()
	if err != nil {
		return repo.BackupManifest{}, repo.BackupStats{}, err
	}
	committed = true
	return manifest, stats, nil
}

type stringSliceFlag []string

func (s *stringSliceFlag) String() string { return strings.Join(*s, ",") }
func (s *stringSliceFlag) Set(val string) error {
	if strings.TrimSpace(val) != "" {
		*s = append(*s, strings.TrimSpace(val))
	}
	return nil
}

func runAgentRestore(args []string) error {
	fs := flag.NewFlagSet("agent-restore", flag.ContinueOnError)
	agentURL := fs.String("agent-url", os.Getenv("DXVAULT_AGENT_URL"), "In-Guest agent base URL")
	agentToken := fs.String("agent-token", os.Getenv("DXVAULT_AGENT_TOKEN"), "In-Guest agent bearer token")
	insecure := fs.Bool("insecure", envBool("DXVAULT_INSECURE"), "skip agent TLS certificate verification")
	repoPath := fs.String("repo", os.Getenv("DXVAULT_REPO"), "repository directory path")
	passphrase := fs.String("passphrase", os.Getenv("DXVAULT_REPO_PASSPHRASE"), "repository encryption passphrase")
	backupID := fs.String("backup-id", "", "backup ID to restore")
	outDir := fs.String("out", "", "destination directory on guest agent")
	diskIdx := fs.Int("disk-index", -1, "specific disk index (-1 for all disks, or 0+ for FLR selective restore)")
	var selectedPaths stringSliceFlag
	fs.Var(&selectedPaths, "path", "repeatable relative path or folder inside backup to restore selectively")
	timeout := fs.Duration("timeout", 180*time.Minute, "restore timeout")
	asJSON := fs.Bool("json", false, "output JSON")

	if err := fs.Parse(args); err != nil {
		return err
	}
	if rawJSON := strings.TrimSpace(os.Getenv("DXVAULT_RESTORE_PATHS_JSON")); rawJSON != "" {
		var envPaths []string
		if err := json.Unmarshal([]byte(rawJSON), &envPaths); err != nil {
			return fmt.Errorf("invalid DXVAULT_RESTORE_PATHS_JSON: %w", err)
		}
		for _, p := range envPaths {
			if strings.TrimSpace(p) != "" {
				selectedPaths = append(selectedPaths, strings.TrimSpace(p))
			}
		}
	}

	baseURL := strings.TrimRight(strings.TrimSpace(*agentURL), "/")
	token := strings.TrimSpace(*agentToken)
	if baseURL == "" || token == "" || strings.TrimSpace(*repoPath) == "" || strings.TrimSpace(*passphrase) == "" || strings.TrimSpace(*backupID) == "" || strings.TrimSpace(*outDir) == "" {
		return errors.New("--agent-url, --agent-token, --repo, --passphrase, --backup-id and --out are required")
	}

	baseCtx, baseCancel := context.WithTimeout(context.Background(), *timeout)
	defer baseCancel()
	ctrl := newJobController(baseCtx)
	defer ctrl.cancel()
	ctrl.startStdinListener()

	r, err := repo.Open(*repoPath, *passphrase)
	if err != nil {
		return err
	}
	defer r.Close()

	client := newAgentHTTPClient(*insecure)
	totalBytes, lastOutDir, err := streamRestoreToAgent(
		ctrl.ctx, client, ctrl, r, baseURL, token, *backupID, strings.TrimSpace(*outDir), *diskIdx, selectedPaths)
	if err != nil {
		return err
	}
	if *asJSON {
		return json.NewEncoder(os.Stdout).Encode(map[string]any{
			"status":         "ok",
			"backup_id":      *backupID,
			"out_dir":        lastOutDir,
			"stream_bytes":   totalBytes,
			"selected_count": len(selectedPaths),
		})
	}
	fmt.Printf("Restored backup %s -> agent %s (%s, %s verified)\n",
		*backupID, baseURL, lastOutDir, formatBytes(totalBytes))
	return nil
}

func streamRestoreToAgent(
	ctx context.Context,
	client *http.Client,
	ctrl *jobController,
	r *repo.Repo,
	baseURL string,
	token string,
	backupID string,
	outDir string,
	diskIndex int,
	selectedPaths []string,
) (int64, string, error) {
	m, err := r.FindBackup(backupID)
	if err != nil {
		return 0, "", err
	}
	if len(m.Disks) == 0 {
		return 0, "", errors.New("backup contains no disk/archive stream")
	}

	if len(selectedPaths) > 0 {
		targetDisk := diskIndex
		if targetDisk < 0 {
			targetDisk = 0
		}
		if targetDisk >= len(m.Disks) {
			return 0, "", fmt.Errorf("disk index %d out of range (0..%d)", targetDisk, len(m.Disks)-1)
		}
		d := m.Disks[targetDisk]
		var totalWritten int64
		lastOutDir, err := postRestoreStreamChunk(
			ctx, client, ctrl, baseURL, token, outDir,
			"agent-tar", targetDisk, d.FileName, d.Label, 0, max(d.StreamBytes, 1),
			func(pw io.Writer) error {
				n, _, exErr := r.ExtractSelectedToTar(backupID, targetDisk, selectedPaths, pw)
				totalWritten = n
				return exErr
			},
		)
		return totalWritten, lastOutDir, err
	}

	var diskIndices []int
	var grandTotal int64
	if diskIndex >= 0 {
		if diskIndex >= len(m.Disks) {
			return 0, "", fmt.Errorf("disk index %d out of range (0..%d)", diskIndex, len(m.Disks)-1)
		}
		diskIndices = []int{diskIndex}
		grandTotal = m.Disks[diskIndex].StreamBytes
	} else {
		for idx, d := range m.Disks {
			diskIndices = append(diskIndices, idx)
			grandTotal += d.StreamBytes
		}
	}

	var baseOffset int64
	lastOutDir := outDir
	for _, idx := range diskIndices {
		d := m.Disks[idx]
		out, err := postRestoreStreamChunk(
			ctx, client, ctrl, baseURL, token, outDir,
			m.DiskFormat, idx, d.FileName, d.Label, baseOffset, max(grandTotal, 1),
			func(pw io.Writer) error {
				_, rErr := r.RestoreDisk(backupID, idx, pw)
				return rErr
			},
		)
		if err != nil {
			return 0, "", err
		}
		if out != "" {
			lastOutDir = out
		}
		baseOffset += d.StreamBytes
	}

	return baseOffset, lastOutDir, nil
}

func postRestoreStreamChunk(
	ctx context.Context,
	client *http.Client,
	ctrl *jobController,
	baseURL string,
	token string,
	outDir string,
	diskFormat string,
	diskIdx int,
	fileName string,
	diskLabel string,
	baseOffset int64,
	totalForBar int64,
	produce func(pw io.Writer) error,
) (string, error) {
	pr, pw := io.Pipe()
	restoreErrCh := make(chan error, 1)
	go func() {
		rErr := produce(pw)
		_ = pw.CloseWithError(rErr)
		restoreErrCh <- rErr
	}()

	wrapped := newControlledProgressReader(pr, ctrl, diskIdx, diskLabel, baseOffset, max(totalForBar, 1))
	q := url.Values{}
	q.Set("out_dir", outDir)
	q.Set("disk_format", diskFormat)
	q.Set("disk_index", strconv.Itoa(diskIdx))
	q.Set("file_name", fileName)

	targetURL := fmt.Sprintf("%s/v1/restore/stream?%s", baseURL, q.Encode())
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, targetURL, wrapped)
	if err != nil {
		_ = pr.Close()
		<-restoreErrCh
		return "", err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/octet-stream")

	resp, err := client.Do(req)
	_ = pr.Close()
	rErr := <-restoreErrCh
	if err != nil {
		return "", err
	}
	if resp.StatusCode >= 400 {
		errMsg := readHTTPError(resp)
		_ = resp.Body.Close()
		if resp.StatusCode == http.StatusNotFound {
			return "", errors.New("agentdə '/v1/restore/stream' endpoint-i tapılmadı (köhnə agent versiyası). Zəhmət olmasa 'In-Guest Agentlər -> + Uzaqdan Push-Deploy' ilə agenti yeniləyin")
		}
		return "", fmt.Errorf("agent /v1/restore/stream: %s", errMsg)
	}
	var resBody struct {
		OutDir string `json:"out_dir"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&resBody)
	_ = resp.Body.Close()
	if rErr != nil {
		return "", rErr
	}
	if resBody.OutDir != "" {
		return resBody.OutDir, nil
	}
	return outDir, nil
}

func fetchAgentHealth(ctx context.Context, client *http.Client, baseURL, token string) (agentHealthInfo, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+"/v1/health", nil)
	if err != nil {
		return agentHealthInfo{}, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := client.Do(req)
	if err != nil {
		return agentHealthInfo{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return agentHealthInfo{}, fmt.Errorf("agent /v1/health: %s", readHTTPError(resp))
	}
	var h agentHealthInfo
	if err := json.NewDecoder(resp.Body).Decode(&h); err != nil {
		return agentHealthInfo{}, err
	}
	return h, nil
}

func newAgentHTTPClient(insecure bool) *http.Client {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.ResponseHeaderTimeout = 5 * time.Minute
	if insecure {
		if tr.TLSClientConfig == nil {
			tr.TLSClientConfig = &tls.Config{}
		}
		tr.TLSClientConfig.InsecureSkipVerify = true // #nosec G402 -- self-signed guest agent certs when agent.SkipTlsVerify is configured
	}
	return &http.Client{Transport: tr}
}

func openOrInitAgentRepo(repoPath, passphrase string) (*repo.Repo, error) {
	if _, err := os.Stat(filepath.Join(repoPath, "repo.json")); os.IsNotExist(err) {
		return repo.Init(repoPath, passphrase)
	}
	return repo.Open(repoPath, passphrase)
}

func readHTTPError(resp *http.Response) string {
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	var parsed struct {
		Error string `json:"error"`
	}
	if json.Unmarshal(body, &parsed) == nil && parsed.Error != "" {
		return parsed.Error
	}
	txt := strings.TrimSpace(string(body))
	if txt != "" {
		return txt
	}
	return resp.Status
}

func parseHeaderInt64(raw string) int64 {
	v, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
	if err != nil || v < 0 {
		return 0
	}
	return v
}

// trailerCheckedReader verifies the agent HTTP chunked stream completed cleanly
// before reporting io.EOF to the chunking/dedup writer.
type trailerCheckedReader struct {
	src  io.Reader
	resp *http.Response
}

func (r *trailerCheckedReader) Read(p []byte) (int, error) {
	n, err := r.src.Read(p)
	if errors.Is(err, io.EOF) {
		if status := strings.TrimSpace(r.resp.Trailer.Get("X-DXVault-Stream-Status")); status != "" && status != "ok" {
			errMsg := strings.TrimSpace(r.resp.Trailer.Get("X-DXVault-Stream-Error"))
			if errMsg == "" {
				errMsg = "unknown stream error on agent"
			}
			return n, fmt.Errorf("agent backup stream failed: %s", errMsg)
		}
	}
	return n, err
}
