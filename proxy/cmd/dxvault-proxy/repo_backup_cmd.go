package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/devaxion/dxvault/proxy/internal/driver"
	"github.com/devaxion/dxvault/proxy/internal/driver/aws"
	"github.com/devaxion/dxvault/proxy/internal/driver/azure"
	"github.com/devaxion/dxvault/proxy/internal/driver/hyperv"
	"github.com/devaxion/dxvault/proxy/internal/driver/kvm"
	"github.com/devaxion/dxvault/proxy/internal/driver/proxmox"
	sshdriver "github.com/devaxion/dxvault/proxy/internal/driver/ssh"
	"github.com/devaxion/dxvault/proxy/internal/driver/vadp"
	"github.com/devaxion/dxvault/proxy/internal/driver/vddk"
	"github.com/devaxion/dxvault/proxy/internal/repo"
)

func runRepoInit(args []string) error {
	fs := flag.NewFlagSet("repo-init", flag.ContinueOnError)
	repoPath := fs.String("repo", os.Getenv("DXVAULT_REPO"), "repository directory path")
	passphrase := fs.String("passphrase", os.Getenv("DXVAULT_REPO_PASSPHRASE"), "repository encryption passphrase")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*repoPath) == "" || strings.TrimSpace(*passphrase) == "" {
		return errors.New("--repo and --passphrase (or DXVAULT_REPO / DXVAULT_REPO_PASSPHRASE) are required")
	}

	r, err := repo.Init(*repoPath, *passphrase)
	if err != nil {
		return err
	}
	defer r.Close()
	fmt.Printf("Repository initialized at %s\n", *repoPath)
	return nil
}

func runBackupsList(args []string) error {
	fs := flag.NewFlagSet("backups", flag.ContinueOnError)
	repoPath := fs.String("repo", os.Getenv("DXVAULT_REPO"), "repository directory path")
	passphrase := fs.String("passphrase", os.Getenv("DXVAULT_REPO_PASSPHRASE"), "repository encryption passphrase")
	asJSON := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*repoPath) == "" || strings.TrimSpace(*passphrase) == "" {
		return errors.New("--repo and --passphrase are required")
	}

	r, err := repo.Open(*repoPath, *passphrase)
	if err != nil {
		return err
	}
	defer r.Close()

	list, err := r.ListBackups()
	if err != nil {
		return err
	}
	if *asJSON {
		repo.StripFileCatalogs(list) // file-share catalogs can hold millions of entries; browse them with fileshare-browse
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(list)
	}

	w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(w, "BACKUP_ID\tTYPE\tFORMAT\tCREATED_UTC\tVM\tDISKS\tSTREAM_BYTES")
	for _, b := range list {
		var total int64
		for _, d := range b.Disks {
			total += d.StreamBytes
		}
		bType := b.BackupType
		if bType == "" {
			bType = "full"
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%d\t%s\n",
			b.BackupID,
			bType,
			b.DiskFormat,
			b.CreatedUTC.Format(time.RFC3339),
			b.VMName,
			len(b.Disks),
			formatBytes(total),
		)
	}
	return w.Flush()
}

func runBackup(args []string) error {
	fs := flag.NewFlagSet("backup", flag.ContinueOnError)
	endpoint := fs.String("endpoint", os.Getenv("DXVAULT_ENDPOINT"), "vCenter/ESXi endpoint")
	user := fs.String("user", os.Getenv("DXVAULT_USER"), "vSphere username")
	password := fs.String("password", os.Getenv("DXVAULT_PASSWORD"), "vSphere password")
	insecure := fs.Bool("insecure", envBool("DXVAULT_INSECURE"), "skip TLS verification")
	drvFlag := fs.String("driver", "auto", "driver type: auto, vmware, or proxmox")
	vmIdent := fs.String("vm", "", "VM name or MoRef (e.g. 5 or \"My VM\")")
	repoPath := fs.String("repo", os.Getenv("DXVAULT_REPO"), "repository directory path")
	passphrase := fs.String("passphrase", os.Getenv("DXVAULT_REPO_PASSPHRASE"), "repository encryption passphrase")
	mode := fs.String("mode", "cbt", "backup mode: cbt, full, ssh, or auto")
	transport := fs.String("transport", os.Getenv("DXVAULT_TRANSPORT"), "VMware transport: auto (san:hotadd:nbdssl:nbd), san, hotadd, nbdssl, nbd")
	sshPort := fs.Int("ssh-port", 22, "SSH port for Free ESXi / Proxmox")
	quiesce := fs.Bool("quiesce", false, "quiesce guest filesystem (requires VMware Tools)")
	timeout := fs.Duration("timeout", 180*time.Minute, "backup timeout")
	asJSON := fs.Bool("json", false, "output JSON")

	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*endpoint) == "" || strings.TrimSpace(*user) == "" || strings.TrimSpace(*vmIdent) == "" {
		return errors.New("--endpoint, --user and --vm are required")
	}
	if strings.TrimSpace(*repoPath) == "" || strings.TrimSpace(*passphrase) == "" {
		return errors.New("--repo and --passphrase are required")
	}

	r, err := repo.Open(*repoPath, *passphrase)
	if err != nil {
		return err
	}
	defer r.Close()

	baseCtx, baseCancel := context.WithTimeout(context.Background(), *timeout)
	defer baseCancel()

	ctrl := newJobController(baseCtx)
	defer ctrl.cancel()
	ctrl.startStdinListener()
	ctx := ctrl.ctx

	if hyperv.IsHyperVConfig(*drvFlag, *endpoint, *user) {
		hv := hyperv.New()
		if err := hv.Connect(ctx, driver.ConnectionConfig{
			Endpoint: *endpoint, Username: *user, Password: *password, Insecure: *insecure,
		}); err != nil {
			return err
		}
		defer func() { _ = hv.Close(context.Background()) }()

		vmInfo, err := hv.ResolveVM(ctx, *vmIdent)
		if err != nil {
			return err
		}
		fmt.Fprintf(os.Stderr, "[1/2] Streaming Hyper-V %s (%s) VHDX -> FastCDC -> Zstd -> AES-GCM...\n", vmInfo.Name, vmInfo.MoRef)
		manifest, stats, err := hv.StreamVMBackup(ctx, vmInfo, r, func(src io.Reader, idx int, label string, baseOff, totalB int64) io.Reader {
			return newControlledProgressReader(src, ctrl, idx, label, baseOff, totalB)
		})
		if err != nil {
			return err
		}
		return printBackupOutput(manifest, stats, *asJSON)
	}

	if aws.IsAWSConfig(*drvFlag, *endpoint, *user) {
		aw := aws.New()
		if err := aw.Connect(ctx, driver.ConnectionConfig{
			Endpoint: *endpoint, Username: *user, Password: *password, Insecure: *insecure,
		}); err != nil {
			return err
		}
		defer func() { _ = aw.Close(context.Background()) }()

		vmInfo, err := aw.ResolveVM(ctx, *vmIdent)
		if err != nil {
			return err
		}
		fmt.Fprintf(os.Stderr, "[1/2] Streaming AWS EC2 %s (%s) EBS Direct -> FastCDC -> Zstd -> AES-GCM...\n", vmInfo.Name, vmInfo.MoRef)
		manifest, stats, err := aw.StreamVMBackup(ctx, vmInfo, r, func(src io.Reader, idx int, label string, baseOff, totalB int64) io.Reader {
			return newControlledProgressReader(src, ctrl, idx, label, baseOff, totalB)
		})
		if err != nil {
			return err
		}
		return printBackupOutput(manifest, stats, *asJSON)
	}

	if kvm.IsKVMConfig(*drvFlag, *endpoint, *user) {
		kv := kvm.New()
		if err := kv.Connect(ctx, driver.ConnectionConfig{
			Endpoint: *endpoint, Username: *user, Password: *password, Insecure: *insecure,
		}); err != nil {
			return err
		}
		defer func() { _ = kv.Close(context.Background()) }()

		vmInfo, err := kv.ResolveVM(ctx, *vmIdent)
		if err != nil {
			return err
		}
		fmt.Fprintf(os.Stderr, "[1/2] Streaming KVM/libvirt %s (%s) -> FastCDC -> Zstd -> AES-GCM...\n", vmInfo.Name, vmInfo.MoRef)
		manifest, stats, err := kv.StreamVMBackup(ctx, vmInfo, *quiesce, r, func(src io.Reader, idx int, label string, baseOff, totalB int64) io.Reader {
			return newControlledProgressReader(src, ctrl, idx, label, baseOff, totalB)
		})
		if err != nil {
			return err
		}
		return printBackupOutput(manifest, stats, *asJSON)
	}

	if azure.IsAzureConfig(*drvFlag, *endpoint, *user) {
		az := azure.New()
		if err := az.Connect(ctx, driver.ConnectionConfig{
			Endpoint: *endpoint, Username: *user, Password: *password, Insecure: *insecure,
		}); err != nil {
			return err
		}
		defer func() { _ = az.Close(context.Background()) }()

		vmInfo, err := az.ResolveVM(ctx, *vmIdent)
		if err != nil {
			return err
		}
		fmt.Fprintf(os.Stderr, "[1/2] Streaming Azure %s (%s) Managed Disks -> FastCDC -> Zstd -> AES-GCM...\n", vmInfo.Name, vmInfo.MoRef)
		manifest, stats, err := az.StreamVMBackup(ctx, vmInfo, r, func(src io.Reader, idx int, label string, baseOff, totalB int64) io.Reader {
			return newControlledProgressReader(src, ctrl, idx, label, baseOff, totalB)
		})
		if err != nil {
			return err
		}
		return printBackupOutput(manifest, stats, *asJSON)
	}

	if proxmox.IsProxmoxConfig(*drvFlag, *endpoint, *user) {
		pve := proxmox.New()
		if err := pve.Connect(ctx, driver.ConnectionConfig{
			Endpoint: *endpoint, Username: *user, Password: *password, Insecure: *insecure,
		}); err != nil {
			return err
		}
		defer func() { _ = pve.Close(context.Background()) }()

		vmInfo, err := pve.ResolveVM(ctx, *vmIdent)
		if err != nil {
			return err
		}
		fmt.Fprintf(os.Stderr, "[1/2] Streaming Proxmox %s (%s) via vzdump -> FastCDC -> Zstd -> AES-GCM...\n", vmInfo.Name, vmInfo.MoRef)
		manifest, stats, err := pve.StreamVzdumpBackup(ctx, *sshPort, vmInfo, r, *mode, func(src io.Reader, label string, totalBytes int64) io.Reader {
			return newControlledProgressReader(src, ctrl, 0, label, 0, totalBytes)
		})
		if err != nil {
			return err
		}
		return printBackupOutput(manifest, stats, *asJSON)
	}

	drv := vadp.New()
	if err := drv.Connect(ctx, driver.ConnectionConfig{
		Endpoint: *endpoint,
		Username: *user,
		Password: *password,
		Insecure: *insecure,
	}); err != nil {
		return err
	}
	defer func() { _ = drv.Close(context.Background()) }()

	caps, err := drv.Capabilities(ctx)
	if err != nil {
		return err
	}

	_, vmInfo, err := drv.ResolveVM(ctx, *vmIdent)
	if err != nil {
		return err
	}

	useSSH := strings.EqualFold(*mode, "ssh")
	if !caps.SupportsAPIWrite {
		if strings.EqualFold(*mode, "full") {
			return errors.New("target host API is read-only (Free ESXi); use --mode ssh or auto")
		}
		fmt.Fprintf(os.Stderr, "  Target host API is read-only (Free ESXi); switching to SSH driver...\n")
		useSSH = true
	}

	if useSSH {
		manifest, stats, sshErr := runSSHBackup(ctx, drv, ctrl, *endpoint, *sshPort, *user, *password, vmInfo, *quiesce, r)
		if sshErr != nil {
			return sshErr
		}
		return printBackupOutput(manifest, stats, *asJSON)
	}

	forceFullCBT := strings.EqualFold(*mode, "cbt-full")
	useCBT := strings.EqualFold(*mode, "cbt") || strings.EqualFold(*mode, "auto") || forceFullCBT
	if useCBT && vmInfo.HasSnapshot {
		fmt.Fprintf(os.Stderr, "  VM has pre-existing user snapshots; using full stream-vmdk mode.\n")
		useCBT = false
	}

	var prevCBT *repo.BackupManifest
	if useCBT {
		changed, cbtErr := drv.EnsureCBTEnabled(ctx, vmInfo.MoRef)
		if cbtErr != nil {
			fmt.Fprintf(os.Stderr, "  Warning: could not enable CBT (%v); falling back to full stream-vmdk.\n", cbtErr)
			useCBT = false
		} else {
			if changed {
				fmt.Fprintf(os.Stderr, "  CBT enabled on %s.\n", vmInfo.Name)
			}
			if !forceFullCBT {
				prevCBT, _ = r.FindLatestCBTBackup(vmInfo.MoRef)
			} else {
				fmt.Fprintf(os.Stderr, "  Mode cbt-full requested: forcing standalone CBT Full backup.\n")
			}
		}
	}

	snapName := "dxvault-" + time.Now().UTC().Format("20060102-150405")
	fmt.Fprintf(os.Stderr, "[1/4] Creating snapshot %s for %s (%s)...\n", snapName, vmInfo.Name, vmInfo.MoRef)
	snap, err := drv.CreateSnapshot(ctx, vmInfo.MoRef, snapName, *quiesce)
	if err != nil {
		return err
	}
	defer func() {
		fmt.Fprintf(os.Stderr, "[4/4] Removing snapshot %s...\n", snap.Name)
		delCtx, delCancel := context.WithTimeout(context.Background(), 5*time.Minute)
		defer delCancel()
		if delErr := drv.DeleteSnapshot(delCtx, vmInfo.MoRef, snap); delErr != nil {
			fmt.Fprintf(os.Stderr, "warning: failed to remove snapshot %s: %v\n", snap.Name, delErr)
		}
	}()

	session, err := r.BeginBackup(vmInfo.Name, vmInfo.MoRef, *endpoint, snap.Name)
	if err != nil {
		return err
	}
	session.SetVMHardwareMetadata(vmInfo.GuestID, vmInfo.Firmware, vmInfo.Controller)
	committed := false
	defer func() {
		if !committed {
			session.Abort()
		}
	}()

	if useCBT {
		okCBT, cbtErr := tryCBTBackup(ctx, drv, ctrl, *endpoint, *user, *password, *transport, vmInfo, snap, prevCBT, session)
		if cbtErr != nil {
			return cbtErr
		}
		if !okCBT {
			useCBT = false
		}
	}

	if !useCBT {
		if err := runStreamFullBackup(ctx, drv, ctrl, vmInfo, snap, session); err != nil {
			return err
		}
	}

	fmt.Fprintf(os.Stderr, "[3/4] Committing pack & encrypted manifest...\n")
	manifest, stats, err := session.Commit()
	if err != nil {
		return err
	}
	committed = true

	if *asJSON {
		return printBackupOutput(manifest, stats, true)
	}
	return printBackupOutput(manifest, stats, false)
}

func printBackupOutput(manifest repo.BackupManifest, stats repo.BackupStats, asJSON bool) error {
	if asJSON {
		out := struct {
			Manifest repo.BackupManifest `json:"manifest"`
			Stats    repo.BackupStats    `json:"stats"`
		}{Manifest: manifest, Stats: stats}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(out)
	}

	fmt.Printf("Backup ID     : %s\n", stats.BackupID)
	fmt.Printf("Type / Format : %s (%s)\n", manifest.BackupType, manifest.DiskFormat)
	fmt.Printf("VM            : %s (%s)\n", manifest.VMName, manifest.VMMoRef)
	fmt.Printf("Raw Stream    : %s (%d chunks)\n", formatBytes(stats.RawBytes), stats.TotalChunks)
	fmt.Printf("Stored Packs  : %s (%d unique, %d deduped)\n",
		formatBytes(stats.StoredBytes), stats.UniqueChunks, stats.DedupedChunks)
	return nil
}

func runSSHBackup(
	ctx context.Context,
	vadpDrv *vadp.Driver,
	ctrl *jobController,
	endpoint string,
	sshPort int,
	user string,
	password string,
	vmInfo driver.VMInfo,
	quiesce bool,
	r *repo.Repo,
) (repo.BackupManifest, repo.BackupStats, error) {
	if vmInfo.HasSnapshot {
		return repo.BackupManifest{}, repo.BackupStats{}, errors.New("SSH driver requires VM to have no pre-existing snapshots so base -flat.vmdk can be read safely")
	}

	sshDrv := sshdriver.New()
	if err := sshDrv.Connect(ctx, endpoint, sshPort, user, password); err != nil {
		return repo.BackupManifest{}, repo.BackupStats{}, err
	}
	defer func() { _ = sshDrv.Close() }()

	vmRec, err := sshDrv.ResolveVMID(ctx, vmInfo.MoRef)
	if err != nil {
		vmRec, err = sshDrv.ResolveVMID(ctx, vmInfo.Name)
		if err != nil {
			return repo.BackupManifest{}, repo.BackupStats{}, err
		}
	}

	snapName := "dxvault-" + time.Now().UTC().Format("20060102-150405")
	fmt.Fprintf(os.Stderr, "[1/4] Creating SSH snapshot %s for %s (Vmid=%s)...\n", snapName, vmInfo.Name, vmRec.Vmid)
	snapID, err := sshDrv.CreateSnapshot(ctx, vmRec.Vmid, snapName, quiesce)
	if err != nil {
		return repo.BackupManifest{}, repo.BackupStats{}, err
	}
	defer func() {
		fmt.Fprintf(os.Stderr, "[4/4] Removing SSH snapshot id=%s...\n", snapID)
		delCtx, delCancel := context.WithTimeout(context.Background(), 5*time.Minute)
		defer delCancel()
		if delErr := sshDrv.DeleteSnapshot(delCtx, vmRec.Vmid, snapID); delErr != nil {
			fmt.Fprintf(os.Stderr, "warning: failed to remove SSH snapshot %s: %v\n", snapID, delErr)
		}
	}()

	session, err := r.BeginBackup(vmInfo.Name, vmInfo.MoRef, endpoint, snapName)
	if err != nil {
		return repo.BackupManifest{}, repo.BackupStats{}, err
	}
	session.SetChainMetadata("full", "", "raw-ssh")
	session.SetVMHardwareMetadata(vmInfo.GuestID, vmInfo.Firmware, vmInfo.Controller)
	committed := false
	defer func() {
		if !committed {
			session.Abort()
		}
	}()

	var totalCapacity int64
	for _, d := range vmInfo.Disks {
		totalCapacity += d.CapacityBytes
	}
	var processedOffset int64

	fmt.Fprintf(os.Stderr, "[2/4] Free ESXi SSH/HTTPS streaming (%s total)...\n", formatBytes(totalCapacity))
	for idx, d := range vmInfo.Disks {
		dsName, relDesc, ok := parseDatastoreVMDK(d.FileName)
		if !ok {
			return repo.BackupManifest{}, repo.BackupStats{}, fmt.Errorf("cannot parse datastore path %q", d.FileName)
		}
		flatPath := strings.TrimSuffix(relDesc, ".vmdk") + "-flat.vmdk"

		var rc io.ReadCloser
		var streamErr error
		rc, _, streamErr = vadpDrv.OpenDatastoreFile(ctx, dsName, flatPath)
		if streamErr != nil {
			fmt.Fprintf(os.Stderr, "  HTTPS datastore download unavailable (%v); streaming over SSH...\n", streamErr)
			rc, streamErr = sshDrv.OpenDiskStream(ctx, dsName, flatPath)
			if streamErr != nil {
				return repo.BackupManifest{}, repo.BackupStats{}, streamErr
			}
		}

		wrapped := newControlledProgressReader(rc, ctrl, idx, d.Label, processedOffset, max(totalCapacity, 1))
		diskMeta, wErr := session.WriteDisk(d.Key, d.Label, d.FileName, d.CapacityBytes, wrapped)
		closeErr := rc.Close()
		if wErr != nil {
			return repo.BackupManifest{}, repo.BackupStats{}, wErr
		}
		if closeErr != nil {
			return repo.BackupManifest{}, repo.BackupStats{}, closeErr
		}
		processedOffset += diskMeta.StreamBytes
	}

	fmt.Fprintf(os.Stderr, "[3/4] Committing pack & encrypted manifest...\n")
	manifest, stats, err := session.Commit()
	if err != nil {
		return repo.BackupManifest{}, repo.BackupStats{}, err
	}
	committed = true
	return manifest, stats, nil
}

func tryCBTBackup(
	ctx context.Context,
	drv *vadp.Driver,
	ctrl *jobController,
	endpoint string,
	username string,
	password string,
	transportMode string,
	vmInfo driver.VMInfo,
	snap driver.SnapshotRef,
	prevCBT *repo.BackupManifest,
	session *repo.BackupSession,
) (bool, error) {
	snapDisks, err := drv.GetSnapshotDiskInfo(ctx, snap)
	if err != nil {
		return false, err
	}

	// Verify all disks have an active CBT ChangeId on the snapshot and are FlatVer2 files.
	for _, d := range vmInfo.Disks {
		sd, ok := snapDisks[d.Key]
		if !ok || sd.ChangeID == "" {
			fmt.Fprintf(os.Stderr, "  CBT ChangeId not yet active on snapshot (first stun cycle); falling back to full stream-vmdk.\n")
			return false, nil
		}
	}

	canIncremental := prevCBT != nil && len(prevCBT.Disks) == len(vmInfo.Disks)
	type diskPlan struct {
		disk       driver.DiskInfo
		newChange  string
		dsName     string
		flatPath   string
		extents    []driver.DiskExtent
		isInc      bool
		totalBytes int64
	}

	plans := make([]diskPlan, 0, len(vmInfo.Disks))
	var grandTotal int64
	allInc := canIncremental

	for i, d := range vmInfo.Disks {
		sd := snapDisks[d.Key]
		dsName, relDesc, ok := parseDatastoreVMDK(d.FileName)
		if !ok {
			fmt.Fprintf(os.Stderr, "  Cannot parse datastore path %q; falling back to stream-vmdk.\n", d.FileName)
			return false, nil
		}
		flatPath := strings.TrimSuffix(relDesc, ".vmdk") + "-flat.vmdk"

		queryID := "*"
		diskIsInc := false
		if canIncremental && prevCBT.Disks[i].Key == d.Key && prevCBT.Disks[i].ChangeID != "" {
			queryID = prevCBT.Disks[i].ChangeID
			diskIsInc = true
		} else {
			allInc = false
		}

		extents, qErr := drv.QueryCBTExtents(ctx, vmInfo.MoRef, snap, d.Key, d.CapacityBytes, queryID)
		if qErr != nil && errors.Is(qErr, vadp.ErrCBTResetRequired) {
			fmt.Fprintf(os.Stderr, "  CBT ChangeId reset for %s; switching to CBT Full (*).\n", d.Label)
			allInc = false
			diskIsInc = false
			extents, qErr = drv.QueryCBTExtents(ctx, vmInfo.MoRef, snap, d.Key, d.CapacityBytes, "*")
		}
		if qErr != nil {
			fmt.Fprintf(os.Stderr, "  CBT query unavailable (%v); falling back to stream-vmdk.\n", qErr)
			return false, nil
		}

		var diskBytes int64
		for _, ext := range extents {
			diskBytes += ext.Length
		}
		grandTotal += diskBytes

		plans = append(plans, diskPlan{
			disk:       d,
			newChange:  sd.ChangeID,
			dsName:     dsName,
			flatPath:   flatPath,
			extents:    extents,
			isInc:      diskIsInc,
			totalBytes: diskBytes,
		})
	}

	if allInc {
		session.SetChainMetadata("incremental", prevCBT.BackupID, "raw-cbt")
		fmt.Fprintf(os.Stderr, "[2/4] CBT Incremental backup (parent=%s, changed=%s)...\n",
			prevCBT.BackupID, formatBytes(grandTotal))
	} else {
		session.SetChainMetadata("full", "", "raw-cbt")
		fmt.Fprintf(os.Stderr, "[2/4] CBT Full backup (allocated=%s)...\n", formatBytes(grandTotal))
	}

	var processedOffset int64
	for idx, p := range plans {
		mDisk := repo.ManifestDisk{
			Key:           p.disk.Key,
			Label:         p.disk.Label,
			FileName:      p.disk.FileName,
			CapacityBytes: p.disk.CapacityBytes,
			ChangeID:      p.newChange,
		}
		fmt.Fprintf(os.Stderr, "  -> %s: %d CBT extent(s), %s (changeId=%s)\n",
			p.disk.Label, len(p.extents), formatBytes(p.totalBytes), p.newChange)

		reqTransport := strings.ToLower(strings.TrimSpace(transportMode))
		if reqTransport == "" {
			reqTransport = "auto"
		}
		strictSanOrHotAdd := reqTransport == "san" || reqTransport == "hotadd"
		if strictSanOrHotAdd && !vddk.Available() {
			return true, fmt.Errorf(
				"seçilmiş %s transport rejimi üçün Linux Proxy -tags vddk və VMware VDDK SDK (libvixDiskLib.so) ilə qurulmalıdır",
				strings.ToUpper(reqTransport))
		}

		var vddkReader vddk.DiskReader
		if vddk.Available() {
			chain := vddk.ResolveTransportChain(reqTransport)
			if vr, vErr := vddk.Open(ctx, vddk.Config{
				Endpoint:      endpoint,
				Username:      username,
				Password:      password,
				VMMoRef:       vmInfo.MoRef,
				SnapshotMoRef: snap.MoRef,
				DiskVMDKPath:  p.disk.FileName,
				TransportMode: chain,
			}); vErr == nil {
				vddkReader = vr
				fmt.Fprintf(os.Stderr, "     Using VDDK transport (chain=%s, active=%s) for %s\n",
					chain, vr.ActiveTransport(), p.disk.Label)
			} else if strictSanOrHotAdd {
				return true, fmt.Errorf("VMware %s transport açılmadı: %w (SAN LUN zoning / ESXi VM HotAdd proxy yoxlayın)",
					strings.ToUpper(reqTransport), vErr)
			} else {
				fmt.Fprintf(os.Stderr, "     VDDK fallback to Datastore HTTP (%v)\n", vErr)
			}
		}

		for _, ext := range p.extents {
			var rc io.ReadCloser
			var err error
			if vddkReader != nil {
				rc, err = vddkReader.OpenRange(ctx, ext.Offset, ext.Length)
			} else {
				rc, err = drv.OpenDatastoreRange(ctx, p.dsName, p.flatPath, ext.Offset, ext.Length)
			}
			if err != nil {
				if vddkReader != nil {
					_ = vddkReader.Close()
				}
				return true, err
			}
			wrapped := newControlledProgressReader(rc, ctrl, idx, p.disk.Label, processedOffset, max(grandTotal, 1))
			n, wErr := session.WriteExtent(&mDisk, ext.Offset, wrapped)
			closeErr := rc.Close()
			if wErr != nil {
				if vddkReader != nil {
					_ = vddkReader.Close()
				}
				return true, wErr
			}
			if closeErr != nil {
				if vddkReader != nil {
					_ = vddkReader.Close()
				}
				return true, closeErr
			}
			processedOffset += n
		}
		if vddkReader != nil {
			_ = vddkReader.Close()
		}
		session.AddDiskRecord(mDisk)
	}

	return true, nil
}

func runStreamFullBackup(
	ctx context.Context,
	drv *vadp.Driver,
	ctrl *jobController,
	vmInfo driver.VMInfo,
	snap driver.SnapshotRef,
	session *repo.BackupSession,
) error {
	session.SetChainMetadata("full", "", "stream-vmdk")
	estimatedTotal := vmInfo.CommittedB
	if estimatedTotal <= 0 {
		estimatedTotal = vmInfo.TotalDiskB
	}
	var processedOffset int64

	fmt.Fprintf(os.Stderr, "[2/4] Streaming disks via HttpNfcLease -> FastCDC -> Zstd -> AES-GCM...\n")
	return drv.ExportSnapshotDisks(ctx, vmInfo.MoRef, snap, func(idx int, itemPath string, reportedBytes int64, body io.Reader) error {
		var diskKey int32
		var label, fileName string
		var capBytes int64
		if idx < len(vmInfo.Disks) {
			diskKey = vmInfo.Disks[idx].Key
			label = vmInfo.Disks[idx].Label
			fileName = vmInfo.Disks[idx].FileName
			capBytes = vmInfo.Disks[idx].CapacityBytes
		} else {
			label = fmt.Sprintf("Disk %d", idx+1)
			fileName = itemPath
			capBytes = reportedBytes
		}

		totalForBar := estimatedTotal
		if totalForBar <= 0 {
			totalForBar = reportedBytes
		}
		wrappedBody := newControlledProgressReader(body, ctrl, idx, label, processedOffset, totalForBar)

		fmt.Fprintf(os.Stderr, "  -> Streaming %s (%s, stream est %s)...\n", label, itemPath, formatBytes(reportedBytes))
		diskMeta, wErr := session.WriteDisk(diskKey, label, fileName, capBytes, wrappedBody)
		if wErr != nil {
			return wErr
		}
		processedOffset += diskMeta.StreamBytes
		fmt.Fprintf(os.Stderr, "     Done: %s (%d chunks, sha256=%s...)\n",
			formatBytes(diskMeta.StreamBytes), len(diskMeta.Chunks), diskMeta.StreamSHA256[:12])
		return nil
	})
}

func parseDatastoreVMDK(vmdkPath string) (dsName, relPath string, ok bool) {
	if !strings.HasPrefix(vmdkPath, "[") {
		return "", "", false
	}
	end := strings.Index(vmdkPath, "]")
	if end <= 1 {
		return "", "", false
	}
	dsName = vmdkPath[1:end]
	relPath = strings.TrimSpace(vmdkPath[end+1:])
	relPath = strings.TrimPrefix(relPath, "/")
	return dsName, relPath, relPath != ""
}

func runRestore(args []string) error {
	fs := flag.NewFlagSet("restore", flag.ContinueOnError)
	repoPath := fs.String("repo", os.Getenv("DXVAULT_REPO"), "repository directory path")
	passphrase := fs.String("passphrase", os.Getenv("DXVAULT_REPO_PASSPHRASE"), "repository encryption passphrase")
	backupID := fs.String("backup-id", "", "backup ID to restore")
	outDir := fs.String("out", "", "output directory for restored VMDK files")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*repoPath) == "" || strings.TrimSpace(*passphrase) == "" ||
		strings.TrimSpace(*backupID) == "" || strings.TrimSpace(*outDir) == "" {
		return errors.New("--repo, --passphrase, --backup-id and --out are required")
	}

	r, err := repo.Open(*repoPath, *passphrase)
	if err != nil {
		return err
	}
	defer r.Close()

	manifest, err := r.FindBackup(*backupID)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(*outDir, 0o750); err != nil {
		return err
	}

	for idx, d := range manifest.Disks {
		outName := restoredFileName(manifest.DiskFormat, idx)
		outPath := filepath.Join(*outDir, outName)

		restored, err := r.RestoreDiskToFile(*backupID, idx, outPath)
		if err != nil {
			return err
		}
		fmt.Printf("Restored %s -> %s (format=%s, data=%s, capacity=%s verified)\n",
			d.Label, outPath, manifest.DiskFormat, formatBytes(restored.StreamBytes), formatBytes(restored.CapacityBytes))
	}
	return nil
}

func restoredFileName(diskFormat string, idx int) string {
	switch diskFormat {
	case "raw-cbt", "raw-ssh":
		return fmt.Sprintf("disk-%d-flat.vmdk", idx)
	case "agent-tar", "agent-system", "proxmox-lxc":
		return fmt.Sprintf("volume-%d.tar", idx)
	case "agent-raw":
		return fmt.Sprintf("volume-%d.img", idx)
	case "proxmox-qemu":
		return fmt.Sprintf("vm-%d.vma", idx)
	case "azure-vhd":
		return fmt.Sprintf("disk-%d.vhd", idx)
	default:
		return fmt.Sprintf("disk-%d.vmdk", idx)
	}
}

func envBool(key string) bool {
	v := os.Getenv(key)
	return strings.EqualFold(v, "true") || v == "1"
}

func runCleanupVM(args []string) error {
	fs := flag.NewFlagSet("cleanup-vm", flag.ContinueOnError)
	endpoint := fs.String("endpoint", os.Getenv("DXVAULT_ENDPOINT"), "vCenter/ESXi endpoint, or Azure subscription ID")
	user := fs.String("user", os.Getenv("DXVAULT_USER"), "vSphere username, or Azure '<tenantId>/<clientId>'")
	password := fs.String("password", os.Getenv("DXVAULT_PASSWORD"), "vSphere password or Azure client secret")
	insecure := fs.Bool("insecure", envBool("DXVAULT_INSECURE"), "skip TLS verification")
	drvFlag := fs.String("driver", "auto", "auto | vmware | azure")
	vmIdent := fs.String("vm", "", "VM name or MoRef")
	timeout := fs.Duration("timeout", 2*time.Minute, "cleanup timeout")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*endpoint) == "" || strings.TrimSpace(*user) == "" || strings.TrimSpace(*vmIdent) == "" {
		return errors.New("--endpoint, --user and --vm are required")
	}

	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()
	cfg := driver.ConnectionConfig{Endpoint: *endpoint, Username: *user, Password: *password, Insecure: *insecure}

	var actions []string
	if azure.IsAzureConfig(*drvFlag, *endpoint, *user) {
		az := azure.New()
		if err := az.Connect(ctx, cfg); err != nil {
			return err
		}
		defer func() { _ = az.Close(context.Background()) }()
		var err error
		actions, err = az.CleanupVM(ctx, *vmIdent)
		for _, a := range actions {
			fmt.Println(a)
		}
		return err
	}

	drv := vadp.New()
	if err := drv.Connect(ctx, cfg); err != nil {
		return err
	}
	defer func() { _ = drv.Close(context.Background()) }()

	_, vmInfo, err := drv.ResolveVM(ctx, *vmIdent)
	if err != nil {
		return err
	}

	actions, err = drv.CleanupVM(ctx, vmInfo.MoRef)
	for _, a := range actions {
		fmt.Println(a)
	}
	return err
}

func runDeleteBackup(args []string) error {
	fs := flag.NewFlagSet("delete-backup", flag.ContinueOnError)
	repoPath := fs.String("repo", os.Getenv("DXVAULT_REPO"), "repository directory path")
	passphrase := fs.String("passphrase", os.Getenv("DXVAULT_REPO_PASSPHRASE"), "repository encryption passphrase")
	backupID := fs.String("backup-id", "", "backup ID to delete")
	backupIDs := fs.String("backup-ids", "", "comma separated backup IDs to delete in one pass (chains: children first)")
	runGC := fs.Bool("gc", true, "run garbage collection after deletion")
	asJSON := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	ids := splitList(*backupIDs)
	if strings.TrimSpace(*backupID) != "" {
		ids = append(ids, strings.TrimSpace(*backupID))
	}
	if strings.TrimSpace(*repoPath) == "" || strings.TrimSpace(*passphrase) == "" || len(ids) == 0 {
		return errors.New("--repo, --passphrase and --backup-id/--backup-ids are required")
	}

	r, err := repo.Open(*repoPath, *passphrase)
	if err != nil {
		return err
	}
	defer r.Close()

	deleted, failed, err := r.DeleteBackups(ids)
	if err != nil {
		return err
	}
	// Single-ID calls keep the old contract: fail when nothing was deleted.
	if len(ids) == 1 && len(failed) == 1 {
		return errors.New(failed[0].Error)
	}
	var gcStats *repo.GCStats
	if *runGC && len(deleted) > 0 {
		s, err := r.GC()
		if err != nil {
			return err
		}
		gcStats = &s
	}
	if *asJSON {
		out := map[string]any{"deleted_ids": deleted, "failed": failed, "gc": gcStats}
		if len(ids) == 1 {
			out["deleted"] = ids[0]
		}
		return json.NewEncoder(os.Stdout).Encode(out)
	}
	for _, id := range deleted {
		fmt.Printf("Deleted backup %s\n", id)
	}
	for _, f := range failed {
		fmt.Printf("NOT deleted %s: %s\n", f.BackupID, f.Error)
	}
	if gcStats != nil {
		fmt.Printf("GC reclaimed %s (%d dead chunks, %d packs deleted, %d repacked)\n",
			formatBytes(gcStats.BytesReclaimed), gcStats.DeadChunksRemoved, gcStats.PacksDeleted, gcStats.PacksRepacked)
	}
	return nil
}

func runRetention(args []string) error {
	fs := flag.NewFlagSet("retention", flag.ContinueOnError)
	repoPath := fs.String("repo", os.Getenv("DXVAULT_REPO"), "repository directory path")
	passphrase := fs.String("passphrase", os.Getenv("DXVAULT_REPO_PASSPHRASE"), "repository encryption passphrase")
	vmMoRef := fs.String("vm", "", "optional VM MoRef filter")
	keepLast := fs.Int("keep-last", 3, "keep newest N backups")
	keepDaily := fs.Int("keep-daily", 7, "keep daily backups")
	keepWeekly := fs.Int("keep-weekly", 4, "keep weekly backups")
	keepMonthly := fs.Int("keep-monthly", 6, "keep monthly backups")
	keepYearly := fs.Int("keep-yearly", 0, "keep yearly backups (newest backup of each year)")
	keepWithin := fs.Int("keep-within-days", 0, "keep every backup taken within N days of the newest one")
	runGC := fs.Bool("gc", true, "run GC after deleting expired backups")
	asJSON := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*repoPath) == "" || strings.TrimSpace(*passphrase) == "" {
		return errors.New("--repo and --passphrase are required")
	}

	r, err := repo.Open(*repoPath, *passphrase)
	if err != nil {
		return err
	}
	defer r.Close()

	res, err := r.ApplyRetention(repo.RetentionPolicy{
		KeepLast:       *keepLast,
		KeepDaily:      *keepDaily,
		KeepWeekly:     *keepWeekly,
		KeepMonthly:    *keepMonthly,
		KeepYearly:     *keepYearly,
		KeepWithinDays: *keepWithin,
	}, *vmMoRef, *runGC)
	if err != nil {
		return err
	}
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(res)
	}
	fmt.Printf("Kept: %d, Protected ancestors: %d, Deleted: %d\n",
		len(res.KeptBackupIDs), len(res.SkippedProtected), len(res.DeletedBackupIDs))
	if res.GC != nil {
		fmt.Printf("GC reclaimed %s (%d dead chunks)\n",
			formatBytes(res.GC.BytesReclaimed), res.GC.DeadChunksRemoved)
	}
	return nil
}

func runSynthFull(args []string) error {
	fs := flag.NewFlagSet("synth-full", flag.ContinueOnError)
	repoPath := fs.String("repo", os.Getenv("DXVAULT_REPO"), "repository directory path")
	passphrase := fs.String("passphrase", os.Getenv("DXVAULT_REPO_PASSPHRASE"), "repository encryption passphrase")
	backupID := fs.String("backup-id", "", "source incremental backup id to synthesize into a standalone full")
	asJSON := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*repoPath) == "" || strings.TrimSpace(*passphrase) == "" || strings.TrimSpace(*backupID) == "" {
		return errors.New("--repo, --passphrase, and --backup-id are required")
	}

	r, err := repo.Open(*repoPath, *passphrase)
	if err != nil {
		return err
	}
	defer r.Close()

	manifest, stats, err := r.CreateSyntheticFull(*backupID)
	if err != nil {
		return err
	}
	return printBackupOutput(manifest, stats, *asJSON)
}

func runGC(args []string) error {
	fs := flag.NewFlagSet("gc", flag.ContinueOnError)
	repoPath := fs.String("repo", os.Getenv("DXVAULT_REPO"), "repository directory path")
	passphrase := fs.String("passphrase", os.Getenv("DXVAULT_REPO_PASSPHRASE"), "repository encryption passphrase")
	asJSON := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*repoPath) == "" || strings.TrimSpace(*passphrase) == "" {
		return errors.New("--repo and --passphrase are required")
	}

	r, err := repo.Open(*repoPath, *passphrase)
	if err != nil {
		return err
	}
	defer r.Close()

	stats, err := r.GC()
	if err != nil {
		return err
	}
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(stats)
	}
	fmt.Printf("Manifests: %d | Live chunks: %d | Dead removed: %d | Reclaimed: %s\n",
		stats.ManifestsScanned, stats.LiveChunks, stats.DeadChunksRemoved, formatBytes(stats.BytesReclaimed))
	return nil
}

func runLockBackup(args []string) error {
	fs := flag.NewFlagSet("lock-backup", flag.ContinueOnError)
	repoPath := fs.String("repo", os.Getenv("DXVAULT_REPO"), "repository directory path")
	passphrase := fs.String("passphrase", os.Getenv("DXVAULT_REPO_PASSPHRASE"), "repository encryption passphrase")
	backupID := fs.String("backup-id", "", "backup ID to lock as immutable")
	days := fs.Int("days", 14, "number of days to lock backup against deletion")
	asJSON := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*repoPath) == "" || strings.TrimSpace(*passphrase) == "" || strings.TrimSpace(*backupID) == "" {
		return errors.New("--repo, --passphrase and --backup-id are required")
	}
	if *days < 1 {
		*days = 1
	}

	r, err := repo.Open(*repoPath, *passphrase)
	if err != nil {
		return err
	}
	defer r.Close()

	until := time.Now().UTC().Add(time.Duration(*days) * 24 * time.Hour)
	m, err := r.LockBackup(*backupID, until)
	if err != nil {
		return err
	}
	if *asJSON {
		return json.NewEncoder(os.Stdout).Encode(m)
	}
	fmt.Printf("Locked backup %s until %s\n", m.BackupID, until.Format(time.RFC3339))
	return nil
}

func runVerify(args []string) error {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	repoPath := fs.String("repo", os.Getenv("DXVAULT_REPO"), "repository directory path")
	passphrase := fs.String("passphrase", os.Getenv("DXVAULT_REPO_PASSPHRASE"), "repository encryption passphrase")
	quick := fs.Bool("quick", false, "only check manifests, chains and index (do not read chunk data)")
	asJSON := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*repoPath) == "" || strings.TrimSpace(*passphrase) == "" {
		return errors.New("--repo and --passphrase are required")
	}
	r, err := repo.Open(*repoPath, *passphrase)
	if err != nil {
		return err
	}
	defer r.Close()

	res, err := r.Verify(!*quick, func(done, total int) {
		fmt.Fprintf(os.Stderr, "verify: %d/%d chunks\n", done, total)
	})
	if err != nil {
		return err
	}
	if *asJSON {
		if err := json.NewEncoder(os.Stdout).Encode(res); err != nil {
			return err
		}
	} else {
		fmt.Printf("Mode=%s OK=%v manifests=%d chunks=%d missing=%d corrupt=%d broken_chains=%d (%s verified, %.0fs)\n",
			res.Mode, res.OK, res.Manifests, res.ChunksChecked, res.MissingChunks, res.CorruptChunks, res.BrokenChains,
			formatBytes(res.BytesVerified), res.DurationSeconds)
		for _, e := range res.Errors {
			fmt.Println("  -", e)
		}
	}
	if !res.OK && !*asJSON {
		os.Exit(3) // integrity problem (distinct from usage/IO errors); JSON callers read res.OK
	}
	return nil
}
