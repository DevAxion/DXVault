package hyperv

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"

	"github.com/devaxion/dxvault/proxy/internal/driver"
	"github.com/devaxion/dxvault/proxy/internal/driver/sshhostkey"
	"github.com/devaxion/dxvault/proxy/internal/driver/vadp"
	"github.com/devaxion/dxvault/proxy/internal/repo"
	"golang.org/x/crypto/ssh"
)

// Runner abstracts local or SSH-remote PowerShell execution and VHDX streaming.
type Runner interface {
	RunPS(ctx context.Context, script string) (string, error)
	OpenReadStream(ctx context.Context, diskPath string) (io.ReadCloser, error)
	WriteFileStream(ctx context.Context, diskPath string, r io.Reader) error
	Close() error
}

// Driver implements agent-less Microsoft Hyper-V inventory, checkpoint-quiesced VHDX backup,
// and direct New-VM restore locally via PowerShell or remotely over OpenSSH.
type Driver struct {
	endpoint string
	host     string
	port     int
	user     string
	password string
	isLocal  bool
	runner   Runner
}

// New creates a new Microsoft Hyper-V driver.
func New() *Driver {
	return &Driver{port: 22}
}

// Name returns the driver identifier.
func (d *Driver) Name() string { return "hyperv" }

// SetTestRunner injects a mock PowerShell/VHDX runner for unit tests.
func (d *Driver) SetTestRunner(r Runner) {
	d.runner = r
}

// IsHyperVConfig detects whether explicit driver or endpoint targets Microsoft Hyper-V.
func IsHyperVConfig(explicitDriver, endpoint, _ string) bool {
	switch strings.ToLower(strings.TrimSpace(explicitDriver)) {
	case "hyperv", "hyper-v", "hv":
		return true
	case "vmware", "vadp", "esxi", "vcenter", "proxmox", "pve", "azure", "arm", "az", "aws", "ec2", "ebs", "kvm", "libvirt", "qemu":
		return false
	}
	ep := strings.ToLower(strings.TrimSpace(endpoint))
	return strings.HasPrefix(ep, "hyperv://") || strings.HasPrefix(ep, "hv://")
}

func parseHyperVEndpoint(endpoint string) (host string, port int, isLocal bool, err error) {
	ep := strings.TrimSpace(endpoint)
	if ep == "" {
		return "", 0, false, errors.New("Hyper-V endpoint is required")
	}
	if !strings.Contains(ep, "://") {
		ep = "hyperv://" + ep
	}
	u, err := url.Parse(ep)
	if err != nil {
		return "", 0, false, err
	}
	h := u.Hostname()
	if h == "" {
		h = strings.Trim(u.Path, "/")
	}
	if h == "" {
		return "", 0, false, fmt.Errorf("missing host in Hyper-V endpoint %q", endpoint)
	}
	p := 22
	if ps := u.Port(); ps != "" {
		if n, err := strconv.Atoi(ps); err == nil && n > 0 {
			p = n
		}
	}
	local := strings.EqualFold(h, "localhost") || h == "127.0.0.1" || h == "."
	return h, p, local, nil
}

// Connect establishes local PowerShell or remote SSH-PowerShell connectivity and checks Hyper-V module.
func (d *Driver) Connect(ctx context.Context, cfg driver.ConnectionConfig) error {
	host, port, isLocal, err := parseHyperVEndpoint(cfg.Endpoint)
	if err != nil {
		return err
	}
	d.endpoint = cfg.Endpoint
	d.host = host
	d.port = port
	d.user = strings.TrimSpace(cfg.Username)
	d.password = cfg.Password
	d.isLocal = isLocal

	if d.runner == nil {
		if isLocal {
			if runtime.GOOS != "windows" {
				return errors.New("local Hyper-V mode requires Windows host; use remote SSH endpoint for Linux proxy")
			}
			d.runner = &localPSRunner{}
		} else {
			if d.user == "" {
				return errors.New("username is required for remote Hyper-V SSH host")
			}
			client, err := dialSSH(host, port, d.user, d.password)
			if err != nil {
				return err
			}
			d.runner = &sshPSRunner{client: client}
		}
	}

	_, err = d.runner.RunPS(ctx, "Get-Command Get-VM -ErrorAction Stop | Select-Object -ExpandProperty Name")
	return err
}

func (d *Driver) Close(context.Context) error {
	if d.runner != nil {
		return d.runner.Close()
	}
	return nil
}

func (d *Driver) Capabilities(context.Context) (driver.DriverCapabilities, error) {
	mode := "ssh+powershell"
	if d.isLocal {
		mode = "local-powershell"
	}
	return driver.DriverCapabilities{
		SupportsAPIWrite: true,
		SupportsCBT:      false,
		TransportModes:   []string{mode, "checkpoint-vhdx"},
	}, nil
}

type hvVMRow struct {
	ID         string      `json:"Id"`
	Name       string      `json:"Name"`
	State      any         `json:"State"` // string or numeric VMState enum
	Generation int         `json:"Generation"`
	Disks      []hvDiskRow `json:"Disks"`
}

type hvDiskRow struct {
	Path      string `json:"Path"`
	SizeBytes int64  `json:"SizeBytes"`
	Label     string `json:"Label"`
}

// ListVMs enumerates Hyper-V VMs and attached VHD/VHDX disks via PowerShell JSON output.
func (d *Driver) ListVMs(ctx context.Context) ([]driver.VMInfo, error) {
	ps := `
$vms = Get-VM | ForEach-Object {
  $vm = $_
  $disks = @(Get-VMHardDiskDrive -VMName $vm.Name | ForEach-Object {
    $p = $_.Path
    $sz = 0
    if ($p -and (Test-Path -LiteralPath $p)) {
      try { $sz = (Get-VHD -Path $p -ErrorAction Stop).Size } catch { $sz = (Get-Item -LiteralPath $p).Length }
    }
    [PSCustomObject]@{ Path = $p; SizeBytes = [int64]$sz; Label = "$($_.ControllerType) $($_.ControllerNumber):$($_.ControllerLocation)" }
  })
  [PSCustomObject]@{
    Id = [string]$vm.Id
    Name = $vm.Name
    State = [string]$vm.State
    Generation = [int]$vm.Generation
    Disks = $disks
  }
}
@($vms) | ConvertTo-Json -Depth 5 -Compress
`
	raw, err := d.runner.RunPS(ctx, ps)
	if err != nil {
		return nil, fmt.Errorf("Hyper-V Get-VM failed: %w", err)
	}
	rows, err := decodeJSONArrayOrOne[hvVMRow](raw)
	if err != nil {
		return nil, fmt.Errorf("parse Hyper-V VM JSON: %w", err)
	}

	var out []driver.VMInfo
	for _, row := range rows {
		stateStr := fmt.Sprint(row.State)
		psState := "poweredOff"
		if strings.EqualFold(stateStr, "Running") || stateStr == "2" {
			psState = "poweredOn"
		}
		var disks []driver.DiskInfo
		var totalB int64
		for i, dk := range row.Disks {
			totalB += dk.SizeBytes
			lbl := dk.Label
			if lbl == "" {
				lbl = fmt.Sprintf("Hard disk %d", i+1)
			}
			disks = append(disks, driver.DiskInfo{
				Key:             int32(i),
				Label:           lbl,
				FileName:        dk.Path,
				CapacityBytes:   dk.SizeBytes,
				ThinProvisioned: true,
				DiskMode:        "vhdx",
			})
		}
		moref := row.ID
		if moref == "" {
			moref = row.Name
		}
		out = append(out, driver.VMInfo{
			MoRef:        moref,
			Name:         row.Name,
			InstanceUUID: row.ID,
			GuestOS:      fmt.Sprintf("Hyper-V Gen%d", row.Generation),
			PowerState:   psState,
			HostMoRef:    d.host,
			TotalDiskB:   totalB,
			Disks:        disks,
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// Inventory returns Hyper-V host and VM inventory details.
func (d *Driver) Inventory(ctx context.Context) (driver.InventoryReport, error) {
	caps, _ := d.Capabilities(ctx)
	verOut, _ := d.runner.RunPS(ctx, "[Environment]::OSVersion.VersionString")
	vms, err := d.ListVMs(ctx)
	if err != nil {
		return driver.InventoryReport{}, err
	}
	return driver.InventoryReport{
		APIType:      "Hyper-V",
		APIVersion:   strings.TrimSpace(verOut),
		ProductName:  fmt.Sprintf("Microsoft Hyper-V (%s)", d.host),
		Capabilities: caps,
		Hosts: []driver.HostInfo{{
			Name:            d.host,
			MoRef:           d.host,
			Product:         "Microsoft Hyper-V",
			Version:         strings.TrimSpace(verOut),
			ConnectionState: "connected",
		}},
		VMs: vms,
	}, nil
}

// ListTargetResources lists Windows Hyper-V VHD storage volumes and VMSwitches.
func (d *Driver) ListTargetResources(ctx context.Context) (vadp.TargetResources, error) {
	ps := `
$defaultPath = (Get-VMHost).VirtualHardDiskPath
$drives = @(Get-PSDrive -PSProvider FileSystem | Where-Object { $_.Free -gt 0 } | ForEach-Object {
  [PSCustomObject]@{ Name = "$($_.Root)DXVaultRestore"; Type = "HyperV-Volume"; CapacityBytes = [int64]($_.Used + $_.Free); FreeBytes = [int64]$_.Free }
})
$switches = @(Get-VMSwitch | Select-Object -ExpandProperty Name)
[PSCustomObject]@{ DefaultPath = $defaultPath; Datastores = $drives; Networks = $switches } | ConvertTo-Json -Depth 4 -Compress
`
	raw, err := d.runner.RunPS(ctx, ps)
	if err != nil {
		return vadp.TargetResources{}, err
	}
	var parsed struct {
		DefaultPath string `json:"DefaultPath"`
		Datastores  []struct {
			Name          string `json:"Name"`
			Type          string `json:"Type"`
			CapacityBytes int64  `json:"CapacityBytes"`
			FreeBytes     int64  `json:"FreeBytes"`
		} `json:"Datastores"`
		Networks []string `json:"Networks"`
	}
	if err := json.Unmarshal([]byte(strings.TrimSpace(raw)), &parsed); err != nil {
		return vadp.TargetResources{}, err
	}
	var res vadp.TargetResources
	if strings.TrimSpace(parsed.DefaultPath) != "" {
		res.Datastores = append(res.Datastores, vadp.TargetDatastore{
			Name:          parsed.DefaultPath,
			Type:          "HyperV-DefaultVHD",
			CapacityBytes: 1024 * 1024 * 1024 * 1024,
			FreeBytes:     1024 * 1024 * 1024 * 1024,
		})
	}
	for _, ds := range parsed.Datastores {
		res.Datastores = append(res.Datastores, vadp.TargetDatastore{
			Name:          ds.Name,
			Type:          ds.Type,
			CapacityBytes: ds.CapacityBytes,
			FreeBytes:     ds.FreeBytes,
		})
	}
	res.Networks = parsed.Networks
	if len(res.Networks) == 0 {
		res.Networks = []string{"Default Switch"}
	}
	return res, nil
}

// ResolveVM finds a Hyper-V VM by GUID or Name.
func (d *Driver) ResolveVM(ctx context.Context, ident string) (driver.VMInfo, error) {
	vms, err := d.ListVMs(ctx)
	if err != nil {
		return driver.VMInfo{}, err
	}
	id := strings.TrimSpace(ident)
	for _, vm := range vms {
		if strings.EqualFold(vm.Name, id) || strings.EqualFold(vm.MoRef, id) {
			return vm, nil
		}
	}
	return driver.VMInfo{}, fmt.Errorf("Hyper-V VM %q not found", ident)
}

// StreamVMBackup creates a transient Hyper-V Checkpoint (freezing parent base VHD/VHDX while VM writes
// go to the differencing .avhdx), streams every frozen base VHDX into r, and deletes the checkpoint.
func (d *Driver) StreamVMBackup(
	ctx context.Context,
	vm driver.VMInfo,
	r *repo.Repo,
	wrapProgress func(src io.Reader, idx int, label string, baseOff, totalB int64) io.Reader,
) (repo.BackupManifest, repo.BackupStats, error) {
	if len(vm.Disks) == 0 {
		return repo.BackupManifest{}, repo.BackupStats{}, fmt.Errorf("Hyper-V VM %s has no virtual disks", vm.Name)
	}

	snapName := "dxvault-" + time.Now().UTC().Format("20060102T150405Z")
	chkCmd := fmt.Sprintf("Checkpoint-VM -Name %s -SnapshotName %s -Confirm:$false -ErrorAction Stop",
		psQuote(vm.Name), psQuote(snapName))
	if _, err := d.runner.RunPS(ctx, chkCmd); err != nil {
		return repo.BackupManifest{}, repo.BackupStats{}, fmt.Errorf("Hyper-V Checkpoint-VM failed: %w", err)
	}
	defer func() {
		rmCmd := fmt.Sprintf("Remove-VMSnapshot -VMName %s -Name %s -Confirm:$false -ErrorAction SilentlyContinue",
			psQuote(vm.Name), psQuote(snapName))
		_, _ = d.runner.RunPS(context.Background(), rmCmd)
	}()

	session, err := r.BeginBackup(vm.Name, vm.MoRef, d.endpoint, snapName)
	if err != nil {
		return repo.BackupManifest{}, repo.BackupStats{}, err
	}
	session.SetChainMetadata("full", "", "hyperv-vhdx")
	committed := false
	defer func() {
		if !committed {
			session.Abort()
		}
	}()

	for idx, disk := range vm.Disks {
		rc, err := d.runner.OpenReadStream(ctx, disk.FileName)
		if err != nil {
			return repo.BackupManifest{}, repo.BackupStats{}, fmt.Errorf("read VHDX %s: %w", disk.FileName, err)
		}
		var src io.Reader = rc
		if wrapProgress != nil {
			src = wrapProgress(rc, idx, disk.Label, 0, disk.CapacityBytes)
		}
		_, err = session.WriteDisk(disk.Key, disk.Label, filepath.Base(strings.ReplaceAll(disk.FileName, `\`, "/")), disk.CapacityBytes, src)
		_ = rc.Close()
		if err != nil {
			return repo.BackupManifest{}, repo.BackupStats{}, err
		}
	}

	manifest, stats, err := session.Commit()
	if err != nil {
		return repo.BackupManifest{}, repo.BackupStats{}, err
	}
	committed = true
	return manifest, stats, nil
}

// RestoreBackupDirect writes backed-up VHDX files into target Hyper-V storage path and registers a VM with New-VM.
func (d *Driver) RestoreBackupDirect(
	ctx context.Context,
	r *repo.Repo,
	manifest repo.BackupManifest,
	spec vadp.DirectRestoreSpec,
) (vadp.DirectRestoreResult, error) {
	if len(manifest.Disks) == 0 {
		return vadp.DirectRestoreResult{}, errors.New("manifest has no disks to restore")
	}
	vmName := strings.TrimSpace(spec.VMName)
	if vmName == "" {
		vmName = manifest.VMName + "-restored"
	}
	destDir := strings.TrimSpace(spec.DatastoreName)
	if destDir == "" {
		destDir = `C:\HyperV\DXVaultRestore`
	}
	destDir = strings.TrimRight(destDir, `\/`)

	_, _ = d.runner.RunPS(ctx, fmt.Sprintf("New-Item -ItemType Directory -Force -Path %s | Out-Null", psQuote(destDir)))

	var diskPaths []string
	for idx, disk := range manifest.Disks {
		fn := path.Base(strings.ReplaceAll(disk.FileName, `\`, "/"))
		if fn == "" || fn == "." {
			fn = fmt.Sprintf("disk-%d.vhdx", idx)
		}
		targetVHD := destDir + `\` + sanitizeWinName(vmName) + fmt.Sprintf("-%d-%s", idx, fn)
		vd, err := r.OpenVirtualDisk(manifest.BackupID, idx)
		if err != nil {
			return vadp.DirectRestoreResult{}, err
		}
		var stream io.Reader = vd.NewStreamReader()
		if disk.StreamBytes > 0 && len(disk.Extents) == 0 {
			stream = io.NewSectionReader(vd, 0, disk.StreamBytes)
		}
		upErr := d.runner.WriteFileStream(ctx, targetVHD, stream)
		_ = vd.Close()
		if upErr != nil {
			return vadp.DirectRestoreResult{}, upErr
		}
		diskPaths = append(diskPaths, targetVHD)
	}

	vcpus := spec.NumCPUs
	if vcpus < 1 {
		vcpus = 2
	}
	memBytes := spec.MemoryMB * 1024 * 1024
	if memBytes < 512*1024*1024 {
		memBytes = 2048 * 1024 * 1024
	}
	sw := strings.TrimSpace(spec.NetworkName)

	var ps strings.Builder
	ps.WriteString(fmt.Sprintf("$vm = New-VM -Name %s -MemoryStartupBytes %d -VHDPath %s -Generation 2 -ErrorAction Stop\n",
		psQuote(vmName), memBytes, psQuote(diskPaths[0])))
	ps.WriteString(fmt.Sprintf("Set-VMProcessor -VMName %s -Count %d -ErrorAction SilentlyContinue\n",
		psQuote(vmName), vcpus))
	for _, extraVHD := range diskPaths[1:] {
		ps.WriteString(fmt.Sprintf("Add-VMHardDiskDrive -VMName %s -Path %s -ErrorAction Stop\n",
			psQuote(vmName), psQuote(extraVHD)))
	}
	if sw != "" {
		ps.WriteString(fmt.Sprintf("Get-VMNetworkAdapter -VMName %s | Connect-VMNetworkAdapter -SwitchName %s -ErrorAction SilentlyContinue\n",
			psQuote(vmName), psQuote(sw)))
	}
	if spec.PowerOn {
		ps.WriteString(fmt.Sprintf("Start-VM -Name %s -ErrorAction Stop\n", psQuote(vmName)))
	}
	ps.WriteString("[string]$vm.Id\n")

	outID, err := d.runner.RunPS(ctx, ps.String())
	if err != nil {
		return vadp.DirectRestoreResult{}, fmt.Errorf("Hyper-V New-VM restore failed: %w", err)
	}
	moref := strings.TrimSpace(outID)
	if moref == "" {
		moref = vmName
	}

	return vadp.DirectRestoreResult{
		VMName:        vmName,
		VMMoRef:       moref,
		DatastoreName: destDir,
		DiskCount:     len(diskPaths),
		PoweredOn:     spec.PowerOn,
	}, nil
}

// --- Local & Remote SSH PowerShell Runners ---

type localPSRunner struct{}

func (l *localPSRunner) RunPS(ctx context.Context, script string) (string, error) {
	enc := encodePSCommand(script)
	cmd := exec.CommandContext(ctx, "powershell", "-NoProfile", "-NonInteractive", "-EncodedCommand", enc)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return stdout.String(), fmt.Errorf("%w: %s", err, strings.TrimSpace(stderr.String()))
	}
	return stdout.String(), nil
}

func (l *localPSRunner) OpenReadStream(_ context.Context, diskPath string) (io.ReadCloser, error) {
	return os.Open(diskPath)
}

func (l *localPSRunner) WriteFileStream(_ context.Context, diskPath string, r io.Reader) error {
	if err := os.MkdirAll(filepath.Dir(diskPath), 0o755); err != nil {
		return err
	}
	f, err := os.OpenFile(diskPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o640)
	if err != nil {
		return err
	}
	defer f.Close()
	if _, err := io.Copy(f, r); err != nil {
		return err
	}
	return f.Sync()
}

func (l *localPSRunner) Close() error { return nil }

type sshPSRunner struct {
	client *ssh.Client
}

func dialSSH(host string, port int, user, pass string) (*ssh.Client, error) {
	cfg := &ssh.ClientConfig{
		User:            user,
		Auth:            []ssh.AuthMethod{ssh.Password(pass)},
		HostKeyCallback: sshhostkey.Callback(""),
		Timeout:         20 * time.Second,
	}
	return ssh.Dial("tcp", net.JoinHostPort(host, strconv.Itoa(port)), cfg)
}

func (s *sshPSRunner) RunPS(ctx context.Context, script string) (string, error) {
	sess, err := s.client.NewSession()
	if err != nil {
		return "", err
	}
	defer sess.Close()
	var stdout, stderr bytes.Buffer
	sess.Stdout = &stdout
	sess.Stderr = &stderr
	cmdStr := "powershell -NoProfile -NonInteractive -EncodedCommand " + encodePSCommand(script)
	done := make(chan error, 1)
	go func() { done <- sess.Run(cmdStr) }()
	select {
	case <-ctx.Done():
		_ = sess.Signal(ssh.SIGTERM)
		return "", ctx.Err()
	case err := <-done:
		if err != nil {
			return stdout.String(), fmt.Errorf("%w: %s", err, strings.TrimSpace(stderr.String()))
		}
		return stdout.String(), nil
	}
}

func (s *sshPSRunner) OpenReadStream(_ context.Context, diskPath string) (io.ReadCloser, error) {
	sess, err := s.client.NewSession()
	if err != nil {
		return nil, err
	}
	stdout, err := sess.StdoutPipe()
	if err != nil {
		_ = sess.Close()
		return nil, err
	}
	ps := fmt.Sprintf("$f=[IO.File]::OpenRead(%s); try{$s=[Console]::OpenStandardOutput();$f.CopyTo($s);$s.Flush()}finally{$f.Dispose()}", psQuote(diskPath))
	if err := sess.Start("powershell -NoProfile -NonInteractive -EncodedCommand " + encodePSCommand(ps)); err != nil {
		_ = sess.Close()
		return nil, err
	}
	return &sshStreamRC{r: stdout, sess: sess}, nil
}

type sshStreamRC struct {
	r    io.Reader
	sess *ssh.Session
}

func (c *sshStreamRC) Read(p []byte) (int, error) { return c.r.Read(p) }
func (c *sshStreamRC) Close() error {
	err := c.sess.Wait()
	_ = c.sess.Close()
	return err
}

func (s *sshPSRunner) WriteFileStream(_ context.Context, diskPath string, r io.Reader) error {
	sess, err := s.client.NewSession()
	if err != nil {
		return err
	}
	defer sess.Close()
	sess.Stdin = r
	var stderr bytes.Buffer
	sess.Stderr = &stderr
	ps := fmt.Sprintf("$in=[Console]::OpenStandardInput();$f=[IO.File]::Create(%s);try{$in.CopyTo($f)}finally{$f.Dispose()}", psQuote(diskPath))
	if err := sess.Run("powershell -NoProfile -NonInteractive -EncodedCommand " + encodePSCommand(ps)); err != nil {
		return fmt.Errorf("%w: %s", err, strings.TrimSpace(stderr.String()))
	}
	return nil
}

func (s *sshPSRunner) Close() error { return s.client.Close() }

func encodePSCommand(script string) string {
	u16 := utf16.Encode([]rune(script))
	raw := make([]byte, len(u16)*2)
	for i, v := range u16 {
		raw[i*2] = byte(v)
		raw[i*2+1] = byte(v >> 8)
	}
	return base64.StdEncoding.EncodeToString(raw)
}

func psQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "''") + "'"
}

func sanitizeWinName(s string) string {
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		} else {
			b.WriteByte('-')
		}
	}
	return strings.Trim(b.String(), "-")
}

func decodeJSONArrayOrOne[T any](raw string) ([]T, error) {
	tr := strings.TrimSpace(raw)
	if tr == "" || tr == "null" {
		return nil, nil
	}
	if strings.HasPrefix(tr, "[") {
		var list []T
		return list, json.Unmarshal([]byte(tr), &list)
	}
	var single T
	if err := json.Unmarshal([]byte(tr), &single); err != nil {
		return nil, err
	}
	return []T{single}, nil
}
