package proxmox

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/devaxion/dxvault/proxy/internal/driver"
	"github.com/devaxion/dxvault/proxy/internal/driver/sshhostkey"
	"github.com/devaxion/dxvault/proxy/internal/driver/vadp"
	"github.com/devaxion/dxvault/proxy/internal/repo"
	"golang.org/x/crypto/ssh"
)

// Driver implements Proxmox VE REST API (/api2/json) inventory/resources and SSH vzdump/qmrestore backup/restore.
type Driver struct {
	endpoint   string
	baseURL    string
	username   string
	password   string
	insecure   bool
	httpClient *http.Client

	mu       sync.Mutex
	ticket   string
	csrf     string
	apiToken string
}

// New creates a new Proxmox VE driver instance.
func New() *Driver {
	return &Driver{}
}

// Name returns the driver identifier.
func (d *Driver) Name() string { return "proxmox" }

// IsProxmoxConfig detects whether endpoint/username/explicit driver targets Proxmox VE.
func IsProxmoxConfig(explicitDriver, endpoint, username string) bool {
	switch strings.ToLower(strings.TrimSpace(explicitDriver)) {
	case "proxmox", "pve":
		return true
	case "vmware", "vadp", "esxi", "vcenter":
		return false
	}
	ep := strings.ToLower(strings.TrimSpace(endpoint))
	u := strings.ToLower(strings.TrimSpace(username))
	return strings.Contains(ep, ":8006") || strings.Contains(u, "@pam") || strings.Contains(u, "@pve")
}

// normalizeBaseURL converts raw IP/host/URL to https://<host>:<port> (default 8006).
func normalizeBaseURL(endpoint string) (string, error) {
	ep := strings.TrimSpace(endpoint)
	if ep == "" {
		return "", errors.New("proxmox endpoint is required")
	}
	if !strings.Contains(ep, "://") {
		ep = "https://" + ep
	}
	u, err := url.Parse(ep)
	if err != nil {
		return "", fmt.Errorf("invalid endpoint %q: %w", endpoint, err)
	}
	if u.Host == "" {
		return "", fmt.Errorf("missing host in endpoint %q", endpoint)
	}
	if u.Port() == "" {
		u.Host = net.JoinHostPort(u.Hostname(), "8006")
	}
	return strings.TrimRight(u.Scheme+"://"+u.Host, "/"), nil
}

// sshUsername strips Proxmox realm suffixes (e.g. "root@pam!token" or "root@pam" -> "root").
func sshUsername(pveUser string) string {
	u := strings.TrimSpace(pveUser)
	if idx := strings.Index(u, "!"); idx >= 0 {
		u = u[:idx]
	}
	if idx := strings.Index(u, "@"); idx >= 0 {
		u = u[:idx]
	}
	if u == "" {
		return "root"
	}
	return u
}

// Connect authenticates against Proxmox VE REST API using either API Token ("user@realm!tokenid") or password ticket.
func (d *Driver) Connect(ctx context.Context, cfg driver.ConnectionConfig) error {
	base, err := normalizeBaseURL(cfg.Endpoint)
	if err != nil {
		return err
	}
	d.endpoint = cfg.Endpoint
	d.baseURL = base
	d.username = strings.TrimSpace(cfg.Username)
	d.password = cfg.Password
	d.insecure = cfg.Insecure
	d.httpClient = &http.Client{
		Timeout: 60 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: cfg.Insecure}, //nolint:gosec
		},
	}

	if strings.Contains(d.username, "!") {
		d.apiToken = d.username + "=" + d.password
	} else {
		if err := d.loginTicket(ctx); err != nil {
			return err
		}
	}

	var ver pveVersion
	if err := d.apiGet(ctx, "/api2/json/version", &ver); err != nil {
		return fmt.Errorf("proxmox api version check failed: %w", err)
	}
	return nil
}

// Close clears transient session credentials.
func (d *Driver) Close(_ context.Context) error {
	d.mu.Lock()
	d.ticket = ""
	d.csrf = ""
	d.apiToken = ""
	d.mu.Unlock()
	return nil
}

func (d *Driver) loginTicket(ctx context.Context) error {
	form := url.Values{
		"username": {d.username},
		"password": {d.password},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, d.baseURL+"/api2/json/access/ticket", strings.NewReader(form.Encode()))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	resp, err := d.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("proxmox auth request: %w", err)
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("proxmox login HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}

	var env struct {
		Data struct {
			Ticket              string `json:"ticket"`
			CSRFPreventionToken string `json:"CSRFPreventionToken"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &env); err != nil {
		return fmt.Errorf("decode proxmox ticket response: %w", err)
	}
	if env.Data.Ticket == "" {
		return errors.New("proxmox login returned empty auth ticket")
	}

	d.mu.Lock()
	d.ticket = env.Data.Ticket
	d.csrf = env.Data.CSRFPreventionToken
	d.mu.Unlock()
	return nil
}

func (d *Driver) apiGet(ctx context.Context, path string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, d.baseURL+path, nil)
	if err != nil {
		return err
	}
	d.mu.Lock()
	tok := d.apiToken
	tkt := d.ticket
	d.mu.Unlock()

	if tok != "" {
		req.Header.Set("Authorization", "PVEAPIToken="+tok)
	} else if tkt != "" {
		req.Header.Set("Cookie", "PVEAuthCookie="+tkt)
	}

	resp, err := d.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 8*1024*1024))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("proxmox GET %s HTTP %d: %s", path, resp.StatusCode, strings.TrimSpace(string(raw)))
	}

	if out == nil {
		return nil
	}
	var wrap struct {
		Data json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(raw, &wrap); err != nil {
		return fmt.Errorf("decode envelope %s: %w", path, err)
	}
	return json.Unmarshal(wrap.Data, out)
}

type pveVersion struct {
	Version string `json:"version"`
	Release string `json:"release"`
	RepoID  string `json:"repoid"`
}

type pveNode struct {
	Node   string `json:"node"`
	Status string `json:"status"`
}

type pveClusterResource struct {
	ID      string `json:"id"`
	Type    string `json:"type"` // "qemu" or "lxc"
	VMID    int    `json:"vmid"`
	Name    string `json:"name"`
	Node    string `json:"node"`
	Status  string `json:"status"`
	MaxDisk int64  `json:"maxdisk"`
	Disk    int64  `json:"disk"`
}

type pveStorage struct {
	Storage string `json:"storage"`
	Type    string `json:"type"`
	Content string `json:"content"`
	Active  int    `json:"active"`
	Enabled int    `json:"enabled"`
	Total   int64  `json:"total"`
	Avail   int64  `json:"avail"`
}

type pveNetwork struct {
	Iface  string `json:"iface"`
	Type   string `json:"type"`
	Active int    `json:"active"`
}

// Inventory queries Proxmox VE nodes, QEMU VMs, LXC containers, and virtual disks.
func (d *Driver) Inventory(ctx context.Context) (driver.InventoryReport, error) {
	var ver pveVersion
	if err := d.apiGet(ctx, "/api2/json/version", &ver); err != nil {
		return driver.InventoryReport{}, err
	}

	var nodes []pveNode
	if err := d.apiGet(ctx, "/api2/json/nodes", &nodes); err != nil {
		return driver.InventoryReport{}, err
	}

	var resources []pveClusterResource
	if err := d.apiGet(ctx, "/api2/json/cluster/resources?type=vm", &resources); err != nil {
		return driver.InventoryReport{}, err
	}

	hosts := make([]driver.HostInfo, 0, len(nodes))
	for _, n := range nodes {
		connState := "disconnected"
		if strings.EqualFold(n.Status, "online") {
			connState = "connected"
		}
		hosts = append(hosts, driver.HostInfo{
			Name:            n.Node,
			MoRef:           "node:" + n.Node,
			Product:         "Proxmox VE",
			Version:         ver.Version,
			Build:           ver.Release,
			ConnectionState: connState,
			APIReadOnly:     false,
			Licenses:        []driver.LicenseSummary{{Name: "Proxmox VE", EditionKey: ver.Version}},
		})
	}
	sort.Slice(hosts, func(i, j int) bool { return hosts[i].Name < hosts[j].Name })

	vms := make([]driver.VMInfo, 0, len(resources))
	for _, r := range resources {
		if r.VMID <= 0 || (r.Type != "qemu" && r.Type != "lxc") {
			continue
		}
		var cfg map[string]any
		_ = d.apiGet(ctx, fmt.Sprintf("/api2/json/nodes/%s/%s/%d/config", url.PathEscape(r.Node), r.Type, r.VMID), &cfg)

		disks := parseProxmoxDisks(cfg)
		var totalDisk int64
		for _, dk := range disks {
			totalDisk += dk.CapacityBytes
		}
		if totalDisk == 0 {
			totalDisk = r.MaxDisk
		}
		committed := r.Disk
		if committed == 0 {
			committed = totalDisk
		}

		power := "poweredOff"
		if strings.EqualFold(r.Status, "running") {
			power = "poweredOn"
		}
		vmName := strings.TrimSpace(r.Name)
		if vmName == "" {
			vmName = fmt.Sprintf("%s-%d", r.Type, r.VMID)
		}
		guestOS := ""
		if ost, ok := cfg["ostype"].(string); ok {
			guestOS = fmt.Sprintf("%s (%s)", r.Type, ost)
		} else {
			guestOS = strings.ToUpper(r.Type)
		}

		vms = append(vms, driver.VMInfo{
			MoRef:        fmt.Sprintf("pve:%s:%s:%d", r.Node, r.Type, r.VMID),
			Name:         vmName,
			InstanceUUID: strconv.Itoa(r.VMID),
			GuestOS:      guestOS,
			PowerState:   power,
			CBTEnabled:   false,
			HasSnapshot:  false,
			HostMoRef:    "node:" + r.Node,
			CommittedB:   committed,
			UncommittedB: maxInt64(0, totalDisk-committed),
			TotalDiskB:   totalDisk,
			Disks:        disks,
		})
	}
	sort.Slice(vms, func(i, j int) bool { return vms[i].Name < vms[j].Name })

	return driver.InventoryReport{
		APIType:     "ProxmoxVE",
		APIVersion:  ver.Version,
		ProductName: fmt.Sprintf("Proxmox VE %s", ver.Version),
		Capabilities: driver.DriverCapabilities{
			SupportsAPIWrite: true,
			SupportsCBT:      false,
			TransportModes:   []string{"pve-vzdump-ssh", "proxmox-api"},
		},
		Hosts: hosts,
		VMs:   vms,
	}, nil
}

// ListTargetResources returns available Proxmox storage pools and bridges across online nodes.
func (d *Driver) ListTargetResources(ctx context.Context) (vadp.TargetResources, error) {
	var nodes []pveNode
	if err := d.apiGet(ctx, "/api2/json/nodes", &nodes); err != nil {
		return vadp.TargetResources{}, err
	}

	seenStore := make(map[string]bool)
	seenNet := make(map[string]bool)
	var out vadp.TargetResources

	for _, n := range nodes {
		if !strings.EqualFold(n.Status, "online") {
			continue
		}
		var stores []pveStorage
		if err := d.apiGet(ctx, fmt.Sprintf("/api2/json/nodes/%s/storage", url.PathEscape(n.Node)), &stores); err == nil {
			for _, st := range stores {
				if seenStore[st.Storage] {
					continue
				}
				if !strings.Contains(st.Content, "images") && !strings.Contains(st.Content, "rootdir") {
					continue
				}
				seenStore[st.Storage] = true
				out.Datastores = append(out.Datastores, vadp.TargetDatastore{
					Name:          st.Storage,
					Type:          st.Type,
					CapacityBytes: st.Total,
					FreeBytes:     st.Avail,
				})
			}
		}

		var nets []pveNetwork
		if err := d.apiGet(ctx, fmt.Sprintf("/api2/json/nodes/%s/network", url.PathEscape(n.Node)), &nets); err == nil {
			for _, nw := range nets {
				if nw.Type == "bridge" && !seenNet[nw.Iface] {
					seenNet[nw.Iface] = true
					out.Networks = append(out.Networks, nw.Iface)
				}
			}
		}
	}

	sort.Slice(out.Datastores, func(i, j int) bool { return out.Datastores[i].Name < out.Datastores[j].Name })
	sort.Strings(out.Networks)
	return out, nil
}

// NextVMID fetches the next free VMID from Proxmox cluster/nextid.
func (d *Driver) NextVMID(ctx context.Context) (int, error) {
	var raw any
	if err := d.apiGet(ctx, "/api2/json/cluster/nextid", &raw); err != nil {
		return 0, err
	}
	switch v := raw.(type) {
	case string:
		return strconv.Atoi(strings.TrimSpace(v))
	case float64:
		return int(v), nil
	default:
		return 0, fmt.Errorf("unexpected nextid value %T", raw)
	}
}

// ResolveVM resolves either a "pve:<node>:<type>:<vmid>" MoRef, plain VMID, or VM name.
func (d *Driver) ResolveVM(ctx context.Context, ident string) (driver.VMInfo, error) {
	inv, err := d.Inventory(ctx)
	if err != nil {
		return driver.VMInfo{}, err
	}
	want := strings.TrimSpace(ident)
	for _, vm := range inv.VMs {
		if vm.MoRef == want || vm.InstanceUUID == want || strings.EqualFold(vm.Name, want) {
			return vm, nil
		}
	}
	return driver.VMInfo{}, fmt.Errorf("proxmox VM %q tapılmadı", ident)
}

// ParseMoRef parses "pve:<node>:<qemu|lxc>:<vmid>" into components.
func ParseMoRef(moRef string) (node, vmType string, vmid int, err error) {
	parts := strings.Split(strings.TrimSpace(moRef), ":")
	if len(parts) != 4 || parts[0] != "pve" {
		return "", "", 0, fmt.Errorf("invalid proxmox moref %q", moRef)
	}
	id, convErr := strconv.Atoi(parts[3])
	if convErr != nil || id <= 0 {
		return "", "", 0, fmt.Errorf("invalid vmid in proxmox moref %q", moRef)
	}
	return parts[1], parts[2], id, nil
}

// StreamVzdumpBackup connects over SSH to the Proxmox node, streams `vzdump --stdout --compress 0`,
// and writes the backup into session using the caller's stream wrapper (for progress/pause/cancel).
func (d *Driver) StreamVzdumpBackup(
	ctx context.Context,
	sshPort int,
	vm driver.VMInfo,
	r *repo.Repo,
	mode string,
	wrapReader func(io.Reader, string, int64) io.Reader,
) (repo.BackupManifest, repo.BackupStats, error) {
	node, vmType, vmid, err := ParseMoRef(vm.MoRef)
	if err != nil {
		return repo.BackupManifest{}, repo.BackupStats{}, err
	}

	sshClient, err := d.dialSSH(ctx, sshPort)
	if err != nil {
		return repo.BackupManifest{}, repo.BackupStats{}, err
	}
	defer sshClient.Close()

	vzdumpMode := "snapshot"
	if strings.EqualFold(mode, "stop") || strings.EqualFold(mode, "suspend") {
		vzdumpMode = strings.ToLower(mode)
	}

	ext := "vma"
	diskFormat := "proxmox-qemu"
	if vmType == "lxc" {
		ext = "tar"
		diskFormat = "proxmox-lxc"
	}

	snapLabel := fmt.Sprintf("vzdump-%s-%d-%s", vmType, vmid, time.Now().UTC().Format("20060102-150405"))
	session, err := r.BeginBackup(vm.Name, vm.MoRef, d.endpoint, snapLabel)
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

	sess, err := sshClient.NewSession()
	if err != nil {
		return repo.BackupManifest{}, repo.BackupStats{}, fmt.Errorf("new ssh session: %w", err)
	}
	defer sess.Close()

	stdout, err := sess.StdoutPipe()
	if err != nil {
		return repo.BackupManifest{}, repo.BackupStats{}, err
	}
	var stderr bytes.Buffer
	sess.Stderr = &stderr

	cmdStr := fmt.Sprintf("vzdump %d --mode %s --stdout --compress 0 --quiet 1", vmid, vzdumpMode)
	if err := sess.Start(cmdStr); err != nil {
		return repo.BackupManifest{}, repo.BackupStats{}, fmt.Errorf("start vzdump on node %s: %w", node, err)
	}

	doneWatch := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = sess.Signal(ssh.SIGTERM)
			_ = sess.Close()
		case <-doneWatch:
		}
	}()

	estTotal := vm.TotalDiskB
	if vm.CommittedB > 0 {
		estTotal = vm.CommittedB
	}
	label := fmt.Sprintf("%s-%d.%s", vmType, vmid, ext)
	var body io.Reader = stdout
	if wrapReader != nil {
		body = wrapReader(stdout, label, estTotal)
	}

	_, writeErr := session.WriteDisk(0, label, label, vm.TotalDiskB, body)
	waitErr := sess.Wait()
	close(doneWatch)

	if writeErr != nil {
		return repo.BackupManifest{}, repo.BackupStats{}, fmt.Errorf("stream vzdump %s (%v): %s", vm.Name, writeErr, strings.TrimSpace(stderr.String()))
	}
	if waitErr != nil {
		return repo.BackupManifest{}, repo.BackupStats{}, fmt.Errorf("vzdump failed (%v): %s", waitErr, strings.TrimSpace(stderr.String()))
	}

	manifest, stats, err := session.Commit()
	if err != nil {
		return repo.BackupManifest{}, repo.BackupStats{}, err
	}
	committed = true
	return manifest, stats, nil
}

// RestoreBackupDirect restores a proxmox-qemu (.vma) or proxmox-lxc (.tar) backup directly onto Proxmox VE via SSH.
func (d *Driver) RestoreBackupDirect(
	ctx context.Context,
	sshPort int,
	r *repo.Repo,
	manifest repo.BackupManifest,
	spec vadp.DirectRestoreSpec,
) (vadp.DirectRestoreResult, error) {
	if len(manifest.Disks) == 0 {
		return vadp.DirectRestoreResult{}, errors.New("backup contains no archive stream")
	}
	isLXC := manifest.DiskFormat == "proxmox-lxc"
	if manifest.DiskFormat != "proxmox-qemu" && !isLXC {
		return vadp.DirectRestoreResult{}, fmt.Errorf("backup format %q is not a Proxmox backup (expected proxmox-qemu or proxmox-lxc)", manifest.DiskFormat)
	}

	inv, err := d.Inventory(ctx)
	if err != nil {
		return vadp.DirectRestoreResult{}, err
	}
	targetNode := ""
	for _, h := range inv.Hosts {
		if h.ConnectionState == "connected" {
			targetNode = h.Name
			break
		}
	}
	if targetNode == "" {
		return vadp.DirectRestoreResult{}, errors.New("no online Proxmox node found")
	}

	newVMID, err := d.NextVMID(ctx)
	if err != nil {
		return vadp.DirectRestoreResult{}, fmt.Errorf("allocate next vmid: %w", err)
	}

	sshClient, err := d.dialSSH(ctx, sshPort)
	if err != nil {
		return vadp.DirectRestoreResult{}, err
	}
	defer sshClient.Close()

	ext := "vma"
	if isLXC {
		ext = "tar"
	}
	tmpRemote := fmt.Sprintf("/var/tmp/dxvault-restore-%d-%d.%s", newVMID, time.Now().Unix(), ext)
	defer func() {
		if clSess, sErr := sshClient.NewSession(); sErr == nil {
			_ = clSess.Run("rm -f " + shellQuote(tmpRemote))
			_ = clSess.Close()
		}
	}()

	// 1. Stream decrypted archive over SSH stdin directly to Proxmox temp staging path.
	upSess, err := sshClient.NewSession()
	if err != nil {
		return vadp.DirectRestoreResult{}, err
	}
	stdinPipe, err := upSess.StdinPipe()
	if err != nil {
		_ = upSess.Close()
		return vadp.DirectRestoreResult{}, err
	}
	var upStderr bytes.Buffer
	upSess.Stderr = &upStderr
	if err := upSess.Start("cat > " + shellQuote(tmpRemote)); err != nil {
		_ = upSess.Close()
		return vadp.DirectRestoreResult{}, err
	}

	_, restoreErr := r.RestoreDisk(manifest.BackupID, 0, stdinPipe)
	_ = stdinPipe.Close()
	upWaitErr := upSess.Wait()
	_ = upSess.Close()
	if restoreErr != nil {
		return vadp.DirectRestoreResult{}, fmt.Errorf("decrypt/upload archive: %w", restoreErr)
	}
	if upWaitErr != nil {
		return vadp.DirectRestoreResult{}, fmt.Errorf("remote write %s: %v (%s)", tmpRemote, upWaitErr, strings.TrimSpace(upStderr.String()))
	}

	// 2. Run qmrestore / pct restore + rename + optional start.
	storageArg := ""
	if strings.TrimSpace(spec.DatastoreName) != "" {
		storageArg = " --storage " + shellQuote(spec.DatastoreName)
	}

	var cmdParts []string
	if isLXC {
		cmdParts = append(cmdParts, fmt.Sprintf("pct restore %d %s%s --force 1", newVMID, shellQuote(tmpRemote), storageArg))
		if strings.TrimSpace(spec.VMName) != "" {
			cmdParts = append(cmdParts, fmt.Sprintf("pct set %d --hostname %s", newVMID, shellQuote(spec.VMName)))
		}
		if spec.PowerOn {
			cmdParts = append(cmdParts, fmt.Sprintf("pct start %d", newVMID))
		}
	} else {
		cmdParts = append(cmdParts, fmt.Sprintf("qmrestore %s %d%s --force 1", shellQuote(tmpRemote), newVMID, storageArg))
		if strings.TrimSpace(spec.VMName) != "" {
			cmdParts = append(cmdParts, fmt.Sprintf("qm set %d --name %s", newVMID, shellQuote(spec.VMName)))
		}
		if spec.PowerOn {
			cmdParts = append(cmdParts, fmt.Sprintf("qm start %d", newVMID))
		}
	}

	runSess, err := sshClient.NewSession()
	if err != nil {
		return vadp.DirectRestoreResult{}, err
	}
	var runOut bytes.Buffer
	runSess.Stdout = &runOut
	runSess.Stderr = &runOut
	if err := runSess.Run(strings.Join(cmdParts, " && ")); err != nil {
		_ = runSess.Close()
		return vadp.DirectRestoreResult{}, fmt.Errorf("proxmox restore failed: %v (%s)", err, strings.TrimSpace(runOut.String()))
	}
	_ = runSess.Close()

	vmType := "qemu"
	if isLXC {
		vmType = "lxc"
	}
	return vadp.DirectRestoreResult{
		VMMoRef:       fmt.Sprintf("pve:%s:%s:%d", targetNode, vmType, newVMID),
		VMName:        spec.VMName,
		DatastoreName: spec.DatastoreName,
		DiskCount:     len(manifest.Disks),
		PoweredOn:     spec.PowerOn,
	}, nil
}

func (d *Driver) dialSSH(ctx context.Context, port int) (*ssh.Client, error) {
	if port <= 0 {
		port = 22
	}
	u, _ := url.Parse(d.baseURL)
	host := u.Hostname()
	if host == "" {
		return nil, errors.New("proxmox ssh host is empty")
	}
	user := sshUsername(d.username)
	cfg := &ssh.ClientConfig{
		User: user,
		Auth: []ssh.AuthMethod{
			ssh.Password(d.password),
			ssh.KeyboardInteractive(func(_, _ string, questions []string, _ []bool) ([]string, error) {
				ans := make([]string, len(questions))
				for i := range questions {
					ans[i] = d.password
				}
				return ans, nil
			}),
		},
		HostKeyCallback: sshhostkey.Callback(""),
		Timeout:         20 * time.Second,
	}
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	conn, err := (&net.Dialer{Timeout: 20 * time.Second}).DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("proxmox ssh dial %s: %w", addr, err)
	}
	c, chans, reqs, err := ssh.NewClientConn(conn, addr, cfg)
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("proxmox ssh auth %s (%s): %w", addr, user, err)
	}
	return ssh.NewClient(c, chans, reqs), nil
}

func parseProxmoxDisks(cfg map[string]any) []driver.DiskInfo {
	if len(cfg) == 0 {
		return nil
	}
	prefixes := []string{"scsi", "virtio", "ide", "sata", "efidisk", "tpmstate", "rootfs", "mp"}
	var keys []string
	for k := range cfg {
		for _, p := range prefixes {
			if strings.HasPrefix(k, p) {
				keys = append(keys, k)
				break
			}
		}
	}
	sort.Strings(keys)

	disks := make([]driver.DiskInfo, 0, len(keys))
	for idx, k := range keys {
		val, ok := cfg[k].(string)
		if !ok || strings.Contains(val, "media=cdrom") || strings.TrimSpace(val) == "none" {
			continue
		}
		parts := strings.Split(val, ",")
		fileName := strings.TrimSpace(parts[0])
		var capBytes int64
		for _, p := range parts[1:] {
			kv := strings.SplitN(strings.TrimSpace(p), "=", 2)
			if len(kv) == 2 && kv[0] == "size" {
				capBytes = parseSizeBytes(kv[1])
			}
		}
		disks = append(disks, driver.DiskInfo{
			Key:             int32(3000 + idx),
			Label:           k,
			FileName:        fileName,
			CapacityBytes:   capBytes,
			ThinProvisioned: true,
			DiskMode:        "proxmox-snapshot",
		})
	}
	return disks
}

func parseSizeBytes(s string) int64 {
	s = strings.TrimSpace(strings.ToUpper(s))
	if s == "" {
		return 0
	}
	mult := int64(1)
	switch {
	case strings.HasSuffix(s, "T"):
		mult = 1024 * 1024 * 1024 * 1024
		s = strings.TrimSuffix(s, "T")
	case strings.HasSuffix(s, "G"):
		mult = 1024 * 1024 * 1024
		s = strings.TrimSuffix(s, "G")
	case strings.HasSuffix(s, "M"):
		mult = 1024 * 1024
		s = strings.TrimSuffix(s, "M")
	case strings.HasSuffix(s, "K"):
		mult = 1024
		s = strings.TrimSuffix(s, "K")
	}
	if f, err := strconv.ParseFloat(s, 64); err == nil {
		return int64(f * float64(mult))
	}
	return 0
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "'\"'\"'") + "'"
}

func maxInt64(a, b int64) int64 {
	if a > b {
		return a
	}
	return b
}
