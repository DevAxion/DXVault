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
	"github.com/devaxion/dxvault/proxy/internal/driver/vadp"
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
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(list)
	}

	w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(w, "BACKUP_ID\tCREATED_UTC\tVM\tDISKS\tSTREAM_BYTES")
	for _, b := range list {
		var total int64
		for _, d := range b.Disks {
			total += d.StreamBytes
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%d\t%s\n",
			b.BackupID,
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
	vmIdent := fs.String("vm", "", "VM name or MoRef (e.g. 5 or \"My VM\")")
	repoPath := fs.String("repo", os.Getenv("DXVAULT_REPO"), "repository directory path")
	passphrase := fs.String("passphrase", os.Getenv("DXVAULT_REPO_PASSPHRASE"), "repository encryption passphrase")
	quiesce := fs.Bool("quiesce", false, "quiesce guest filesystem (requires VMware Tools)")
	timeout := fs.Duration("timeout", 60*time.Minute, "backup timeout")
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
	if !caps.SupportsAPIWrite {
		return errors.New("target host API is read-only (Free ESXi); VADP snapshot backup is not permitted by license")
	}

	_, vmInfo, err := drv.ResolveVM(ctx, *vmIdent)
	if err != nil {
		return err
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
	committed := false
	defer func() {
		if !committed {
			session.Abort()
		}
	}()

	estimatedTotal := vmInfo.CommittedB
	if estimatedTotal <= 0 {
		estimatedTotal = vmInfo.TotalDiskB
	}
	var processedOffset int64

	fmt.Fprintf(os.Stderr, "[2/4] Streaming disks via HttpNfcLease -> FastCDC -> Zstd -> AES-GCM...\n")
	err = drv.ExportSnapshotDisks(ctx, vmInfo.MoRef, snap, func(idx int, itemPath string, reportedBytes int64, body io.Reader) error {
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
	if err != nil {
		return err
	}

	fmt.Fprintf(os.Stderr, "[3/4] Committing pack & encrypted manifest...\n")
	manifest, stats, err := session.Commit()
	if err != nil {
		return err
	}
	committed = true

	if *asJSON {
		out := struct {
			Manifest repo.BackupManifest `json:"manifest"`
			Stats    repo.BackupStats    `json:"stats"`
		}{Manifest: manifest, Stats: stats}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(out)
	}

	fmt.Printf("Backup ID     : %s\n", stats.BackupID)
	fmt.Printf("VM            : %s (%s)\n", manifest.VMName, manifest.VMMoRef)
	fmt.Printf("Raw Stream    : %s (%d chunks)\n", formatBytes(stats.RawBytes), stats.TotalChunks)
	fmt.Printf("Stored Packs  : %s (%d unique, %d deduped)\n",
		formatBytes(stats.StoredBytes), stats.UniqueChunks, stats.DedupedChunks)
	return nil
}

func runRestore(args []string) error {
	fs := flag.NewFlagSet("restore", flag.ContinueOnError)
	repoPath := fs.String("repo", os.Getenv("DXVAULT_REPO"), "repository directory path")
	passphrase := fs.String("passphrase", os.Getenv("DXVAULT_REPO_PASSPHRASE"), "repository encryption passphrase")
	backupID := fs.String("backup-id", "", "backup ID to restore")
	outDir := fs.String("out", "", "output directory for restored VMDK stream files")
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
		outName := fmt.Sprintf("disk-%d.vmdk", idx)
		outPath := filepath.Join(*outDir, outName)
		f, err := os.OpenFile(outPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o640)
		if err != nil {
			return err
		}

		restored, err := r.RestoreDisk(*backupID, idx, f)
		closeErr := f.Close()
		if err != nil {
			return err
		}
		if closeErr != nil {
			return closeErr
		}
		fmt.Printf("Restored %s -> %s (%s, sha256=%s... verified)\n",
			d.Label, outPath, formatBytes(restored.StreamBytes), restored.StreamSHA256[:12])
	}
	return nil
}

func envBool(key string) bool {
	v := os.Getenv(key)
	return strings.EqualFold(v, "true") || v == "1"
}

func runCleanupVM(args []string) error {
	fs := flag.NewFlagSet("cleanup-vm", flag.ContinueOnError)
	endpoint := fs.String("endpoint", os.Getenv("DXVAULT_ENDPOINT"), "vCenter/ESXi endpoint")
	user := fs.String("user", os.Getenv("DXVAULT_USER"), "vSphere username")
	password := fs.String("password", os.Getenv("DXVAULT_PASSWORD"), "vSphere password")
	insecure := fs.Bool("insecure", envBool("DXVAULT_INSECURE"), "skip TLS verification")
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

	_, vmInfo, err := drv.ResolveVM(ctx, *vmIdent)
	if err != nil {
		return err
	}

	actions, err := drv.CleanupVM(ctx, vmInfo.MoRef)
	for _, a := range actions {
		fmt.Println(a)
	}
	return err
}
