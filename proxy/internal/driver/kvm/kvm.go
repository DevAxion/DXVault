package kvm

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"path"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/devaxion/dxvault/proxy/internal/driver"
	"github.com/devaxion/dxvault/proxy/internal/driver/sshhostkey"
	"github.com/devaxion/dxvault/proxy/internal/driver/vadp"
	"github.com/devaxion/dxvault/proxy/internal/repo"
	"golang.org/x/crypto/ssh"
)

// Runner abstracts SSH command & stream transport for KVM/libvirt hosts (mockable in tests).
type Runner interface {
	Run(ctx context.Context, cmd string) (string, error)
	OpenReadStream(ctx context.Context, remotePath string) (io.ReadCloser, error)
	WriteFileStream(ctx context.Context, remotePath string, r io.Reader) error
	Close() error
}

// Driver implements agent-less KVM / libvirt backup & restore over SSH (`virsh` + `qemu-img` + `virt-install`).
type Driver struct {
	endpoint string
	host     string
	port     int
	user     string
	password string
	runner   Runner
}

// New creates a new KVM / libvirt SSH driver.
func New() *Driver {
	return &Driver{port: 22}
}

// Name returns the driver identifier.
func (d *Driver) Name() string { return "kvm" }

// SetTestRunner injects a mock SSH/virsh runner for unit tests.
func (d *Driver) SetTestRunner(r Runner) {
	d.runner = r
}

// IsKVMConfig detects whether explicit driver or endpoint targets KVM/libvirt.
func IsKVMConfig(explicitDriver, endpoint, _ string) bool {
	switch strings.ToLower(strings.TrimSpace(explicitDriver)) {
	case "kvm", "libvirt", "qemu":
		return true
	case "vmware", "vadp", "esxi", "vcenter", "proxmox", "pve", "azure", "arm", "az", "aws", "ec2", "ebs":
		return false
	}
	ep := strings.ToLower(strings.TrimSpace(endpoint))
	return strings.HasPrefix(ep, "kvm://") || strings.HasPrefix(ep, "libvirt://") || strings.HasPrefix(ep, "qemu+ssh://")
}

func parseHostPort(endpoint string) (string, int, error) {
	ep := strings.TrimSpace(endpoint)
	if ep == "" {
		return "", 0, errors.New("KVM endpoint is required")
	}
	if !strings.Contains(ep, "://") {
		ep = "kvm://" + ep
	}
	u, err := url.Parse(ep)
	if err != nil {
		return "", 0, err
	}
	host := u.Hostname()
	if host == "" {
		return "", 0, fmt.Errorf("missing host in endpoint %q", endpoint)
	}
	port := 22
	if p := u.Port(); p != "" {
		if n, err := strconv.Atoi(p); err == nil && n > 0 {
			port = n
		}
	}
	return host, port, nil
}

// Connect establishes an SSH session to the KVM hypervisor and verifies virsh availability.
func (d *Driver) Connect(ctx context.Context, cfg driver.ConnectionConfig) error {
	host, port, err := parseHostPort(cfg.Endpoint)
	if err != nil {
		return err
	}
	d.endpoint = cfg.Endpoint
	d.host = host
	d.port = port
	d.user = strings.TrimSpace(cfg.Username)
	if d.user == "" {
		d.user = "root"
	}
	d.password = cfg.Password

	if d.runner == nil {
		client, err := dialSSH(host, port, d.user, d.password)
		if err != nil {
			return err
		}
		d.runner = &sshRunner{client: client}
	}

	_, err = d.runner.Run(ctx, "virsh version --daemon || virsh --version")
	return err
}

func (d *Driver) Close(context.Context) error {
	if d.runner != nil {
		return d.runner.Close()
	}
	return nil
}

func (d *Driver) Capabilities(context.Context) (driver.DriverCapabilities, error) {
	return driver.DriverCapabilities{
		SupportsAPIWrite: true,
		SupportsCBT:      false,
		TransportModes:   []string{"ssh+virsh", "disk-only-snapshot"},
	}, nil
}

// ListVMs enumerates libvirt domains and their attached block disks.
func (d *Driver) ListVMs(ctx context.Context) ([]driver.VMInfo, error) {
	out, err := d.runner.Run(ctx, "virsh list --all --name")
	if err != nil {
		return nil, fmt.Errorf("virsh list failed: %w", err)
	}

	var vms []driver.VMInfo
	for _, rawName := range strings.Split(out, "\n") {
		name := strings.TrimSpace(rawName)
		if name == "" {
			continue
		}
		infoOut, _ := d.runner.Run(ctx, "virsh dominfo "+shellQuote(name))
		uuid := ""
		state := "poweredOff"
		for _, line := range strings.Split(infoOut, "\n") {
			if k, v, ok := strings.Cut(line, ":"); ok {
				k = strings.TrimSpace(k)
				v = strings.TrimSpace(v)
				switch strings.ToLower(k) {
				case "uuid":
					uuid = v
				case "state":
					if strings.Contains(strings.ToLower(v), "running") {
						state = "poweredOn"
					}
				}
			}
		}

		blkOut, _ := d.runner.Run(ctx, "virsh domblklist "+shellQuote(name)+" --details")
		var disks []driver.DiskInfo
		var totalB int64
		var idx int32
		for _, line := range strings.Split(blkOut, "\n") {
			fields := strings.Fields(line)
			if len(fields) < 4 || fields[0] == "Type" || strings.HasPrefix(fields[0], "---") {
				continue
			}
			devType := strings.ToLower(fields[1])
			if devType != "disk" {
				continue
			}
			target := fields[2]
			src := fields[3]
			if src == "-" || src == "" {
				continue
			}
			sizeB := d.probeRemoteSize(ctx, src)
			totalB += sizeB
			disks = append(disks, driver.DiskInfo{
				Key:             idx,
				Label:           fmt.Sprintf("%s (%s)", target, path.Base(src)),
				FileName:        src,
				CapacityBytes:   sizeB,
				ThinProvisioned: true,
				DiskMode:        target,
			})
			idx++
		}

		moref := uuid
		if moref == "" {
			moref = name
		}
		vms = append(vms, driver.VMInfo{
			MoRef:        moref,
			Name:         name,
			InstanceUUID: uuid,
			GuestOS:      "KVM/libvirt",
			PowerState:   state,
			HostMoRef:    d.host,
			TotalDiskB:   totalB,
			Disks:        disks,
		})
	}

	sort.Slice(vms, func(i, j int) bool { return vms[i].Name < vms[j].Name })
	return vms, nil
}

func (d *Driver) probeRemoteSize(ctx context.Context, src string) int64 {
	out, err := d.runner.Run(ctx, "virsh domblkinfo "+shellQuote(src)+" 2>/dev/null || stat -c %s "+shellQuote(src)+" 2>/dev/null || echo 0")
	if err != nil {
		return 0
	}
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(line)), "capacity:") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				if n, err := strconv.ParseInt(fields[1], 10, 64); err == nil {
					return n
				}
			}
		}
		if n, err := strconv.ParseInt(strings.TrimSpace(line), 10, 64); err == nil && n > 0 {
			return n
		}
	}
	return 0
}

// Inventory returns KVM host info and libvirt VM inventory.
func (d *Driver) Inventory(ctx context.Context) (driver.InventoryReport, error) {
	caps, _ := d.Capabilities(ctx)
	verOut, _ := d.runner.Run(ctx, "virsh version --daemon || virsh --version")
	vms, err := d.ListVMs(ctx)
	if err != nil {
		return driver.InventoryReport{}, err
	}
	ver := strings.TrimSpace(strings.Split(verOut, "\n")[0])
	return driver.InventoryReport{
		APIType:      "KVM-Libvirt",
		APIVersion:   ver,
		ProductName:  fmt.Sprintf("KVM/libvirt (%s)", d.host),
		Capabilities: caps,
		Hosts: []driver.HostInfo{{
			Name:            d.host,
			MoRef:           d.host,
			Product:         "KVM / QEMU / libvirt",
			Version:         ver,
			ConnectionState: "connected",
		}},
		VMs: vms,
	}, nil
}

// ListTargetResources enumerates libvirt storage pools and virtual networks.
func (d *Driver) ListTargetResources(ctx context.Context) (vadp.TargetResources, error) {
	var res vadp.TargetResources
	poolOut, _ := d.runner.Run(ctx, "virsh pool-list --name")
	for _, p := range strings.Split(poolOut, "\n") {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		res.Datastores = append(res.Datastores, vadp.TargetDatastore{
			Name:          p,
			Type:          "libvirt-pool",
			CapacityBytes: 1024 * 1024 * 1024 * 1024,
			FreeBytes:     1024 * 1024 * 1024 * 1024,
		})
	}
	if len(res.Datastores) == 0 {
		res.Datastores = append(res.Datastores, vadp.TargetDatastore{
			Name:          "/var/lib/libvirt/images",
			Type:          "kvm-dir",
			CapacityBytes: 1024 * 1024 * 1024 * 1024,
			FreeBytes:     1024 * 1024 * 1024 * 1024,
		})
	}
	netOut, _ := d.runner.Run(ctx, "virsh net-list --name")
	for _, n := range strings.Split(netOut, "\n") {
		n = strings.TrimSpace(n)
		if n != "" {
			res.Networks = append(res.Networks, n)
		}
	}
	if len(res.Networks) == 0 {
		res.Networks = []string{"default"}
	}
	return res, nil
}

// ResolveVM finds a KVM domain by UUID or Name.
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
	return driver.VMInfo{}, fmt.Errorf("KVM VM %q not found", ident)
}

// StreamVMBackup freezes disks with a disk-only snapshot (when running), streams backing disk files
// over SSH into FastCDC/Zstd/AES-GCM, and pivots/cleans up the temporary snapshot overlay.
func (d *Driver) StreamVMBackup(
	ctx context.Context,
	vm driver.VMInfo,
	quiesce bool,
	r *repo.Repo,
	wrapProgress func(src io.Reader, idx int, label string, baseOff, totalB int64) io.Reader,
) (repo.BackupManifest, repo.BackupStats, error) {
	if len(vm.Disks) == 0 {
		return repo.BackupManifest{}, repo.BackupStats{}, fmt.Errorf("KVM VM %s has no disks", vm.Name)
	}

	snapName := "dxvault-" + time.Now().UTC().Format("20060102T150405Z")
	snapCreated := false
	if strings.EqualFold(vm.PowerState, "poweredOn") {
		qFlag := ""
		if quiesce {
			qFlag = " --quiesce"
		}
		cmd := fmt.Sprintf("virsh snapshot-create-as %s %s --disk-only --atomic --no-metadata%s",
			shellQuote(vm.Name), shellQuote(snapName), qFlag)
		if _, err := d.runner.Run(ctx, cmd); err == nil {
			snapCreated = true
		} else if quiesce {
			// Retry without guest-agent quiesce if qemu-guest-agent isn't installed inside VM.
			cmdFallback := fmt.Sprintf("virsh snapshot-create-as %s %s --disk-only --atomic --no-metadata",
				shellQuote(vm.Name), shellQuote(snapName))
			if _, err2 := d.runner.Run(ctx, cmdFallback); err2 == nil {
				snapCreated = true
			}
		}
	}

	cleanupSnapshot := func() {
		if !snapCreated {
			return
		}
		for _, disk := range vm.Disks {
			target := disk.DiskMode
			if target == "" {
				target = "vda"
			}
			_, _ = d.runner.Run(context.Background(), fmt.Sprintf("virsh blockcommit %s %s --active --pivot --delete",
				shellQuote(vm.Name), shellQuote(target)))
		}
	}
	defer cleanupSnapshot()

	session, err := r.BeginBackup(vm.Name, vm.MoRef, d.endpoint, snapName)
	if err != nil {
		return repo.BackupManifest{}, repo.BackupStats{}, err
	}
	session.SetChainMetadata("full", "", "kvm-qcow2")
	committed := false
	defer func() {
		if !committed {
			session.Abort()
		}
	}()

	for idx, disk := range vm.Disks {
		rc, err := d.runner.OpenReadStream(ctx, disk.FileName)
		if err != nil {
			return repo.BackupManifest{}, repo.BackupStats{}, fmt.Errorf("stream disk %s: %w", disk.FileName, err)
		}
		var src io.Reader = rc
		if wrapProgress != nil {
			src = wrapProgress(rc, idx, disk.Label, 0, disk.CapacityBytes)
		}
		_, err = session.WriteDisk(disk.Key, disk.Label, path.Base(disk.FileName), disk.CapacityBytes, src)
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

// RestoreBackupDirect uploads backed-up disk images to the KVM host and registers a VM with virt-install --import.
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
	destDir := "/var/lib/libvirt/images"
	if ds := strings.TrimSpace(spec.DatastoreName); strings.HasPrefix(ds, "/") {
		destDir = strings.TrimRight(ds, "/")
	}

	var diskArgs []string
	for idx, disk := range manifest.Disks {
		fn := path.Base(disk.FileName)
		if fn == "" || fn == "." {
			fn = fmt.Sprintf("disk-%d.qcow2", idx)
		}
		remoteDisk := fmt.Sprintf("%s/%s-%d-%s", destDir, sanitizeID(vmName), idx, fn)
		vd, err := r.OpenVirtualDisk(manifest.BackupID, idx)
		if err != nil {
			return vadp.DirectRestoreResult{}, err
		}
		upErr := d.runner.WriteFileStream(ctx, remoteDisk, vd.NewStreamReader())
		_ = vd.Close()
		if upErr != nil {
			return vadp.DirectRestoreResult{}, upErr
		}
		diskArgs = append(diskArgs, fmt.Sprintf("--disk path=%s,bus=virtio", shellQuote(remoteDisk)))
	}

	vcpus := spec.NumCPUs
	if vcpus < 1 {
		vcpus = 2
	}
	mem := spec.MemoryMB
	if mem < 256 {
		mem = 2048
	}
	netArg := "default"
	if strings.TrimSpace(spec.NetworkName) != "" {
		netArg = strings.TrimSpace(spec.NetworkName)
	}
	noStart := " --noreboot"
	if !spec.PowerOn {
		noStart = " --noreboot"
	}
	cmd := fmt.Sprintf("virt-install --name %s --memory %d --vcpus %d %s --network network=%s --os-variant generic --import --noautoconsole%s",
		shellQuote(vmName), mem, vcpus, strings.Join(diskArgs, " "), shellQuote(netArg), noStart)
	if _, err := d.runner.Run(ctx, cmd); err != nil {
		return vadp.DirectRestoreResult{}, fmt.Errorf("virt-install failed: %w", err)
	}
	if !spec.PowerOn {
		_, _ = d.runner.Run(ctx, "virsh destroy "+shellQuote(vmName)+" 2>/dev/null || true")
	}

	return vadp.DirectRestoreResult{
		VMName:        vmName,
		VMMoRef:       vmName,
		DatastoreName: destDir,
		DiskCount:     len(manifest.Disks),
		PoweredOn:     spec.PowerOn,
	}, nil
}

// --- SSH Runner ---

type sshRunner struct {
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

func (s *sshRunner) Run(ctx context.Context, cmd string) (string, error) {
	sess, err := s.client.NewSession()
	if err != nil {
		return "", err
	}
	defer sess.Close()
	var stdout, stderr bytes.Buffer
	sess.Stdout = &stdout
	sess.Stderr = &stderr
	done := make(chan error, 1)
	go func() {
		done <- sess.Run(cmd)
	}()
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

func (s *sshRunner) OpenReadStream(ctx context.Context, remotePath string) (io.ReadCloser, error) {
	sess, err := s.client.NewSession()
	if err != nil {
		return nil, err
	}
	stdout, err := sess.StdoutPipe()
	if err != nil {
		_ = sess.Close()
		return nil, err
	}
	if err := sess.Start("cat " + shellQuote(remotePath)); err != nil {
		_ = sess.Close()
		return nil, err
	}
	return &sshReadCloser{r: stdout, sess: sess}, nil
}

type sshReadCloser struct {
	r    io.Reader
	sess *ssh.Session
}

func (c *sshReadCloser) Read(p []byte) (int, error) { return c.r.Read(p) }
func (c *sshReadCloser) Close() error {
	err := c.sess.Wait()
	_ = c.sess.Close()
	return err
}

func (s *sshRunner) WriteFileStream(ctx context.Context, remotePath string, r io.Reader) error {
	sess, err := s.client.NewSession()
	if err != nil {
		return err
	}
	defer sess.Close()
	sess.Stdin = r
	var stderr bytes.Buffer
	sess.Stderr = &stderr
	if err := sess.Run("cat > " + shellQuote(remotePath)); err != nil {
		return fmt.Errorf("%w: %s", err, strings.TrimSpace(stderr.String()))
	}
	return nil
}

func (s *sshRunner) Close() error { return s.client.Close() }

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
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
	return strings.Trim(b.String(), "-")
}
