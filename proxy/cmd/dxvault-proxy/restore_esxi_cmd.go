package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/devaxion/dxvault/proxy/internal/driver"
	"github.com/devaxion/dxvault/proxy/internal/driver/aws"
	"github.com/devaxion/dxvault/proxy/internal/driver/azure"
	"github.com/devaxion/dxvault/proxy/internal/driver/hyperv"
	"github.com/devaxion/dxvault/proxy/internal/driver/kvm"
	"github.com/devaxion/dxvault/proxy/internal/driver/proxmox"
	"github.com/devaxion/dxvault/proxy/internal/driver/vadp"
	"github.com/devaxion/dxvault/proxy/internal/repo"
)

func runResources(args []string) error {
	fs := flag.NewFlagSet("resources", flag.ContinueOnError)
	endpoint := fs.String("endpoint", os.Getenv("DXVAULT_ENDPOINT"), "vCenter/ESXi endpoint")
	user := fs.String("user", os.Getenv("DXVAULT_USER"), "vSphere username")
	password := fs.String("password", os.Getenv("DXVAULT_PASSWORD"), "vSphere password")
	insecure := fs.Bool("insecure", envBool("DXVAULT_INSECURE"), "skip TLS verification")
	drvFlag := fs.String("driver", "auto", "driver type: auto, vmware, or proxmox")
	asJSON := fs.Bool("json", false, "output JSON")
	timeout := fs.Duration("timeout", 30*time.Second, "API timeout")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*endpoint) == "" || strings.TrimSpace(*user) == "" {
		return errors.New("--endpoint and --user are required")
	}

	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()

	res, err := fetchResourcesByDriver(ctx, *drvFlag, driver.ConnectionConfig{
		Endpoint: *endpoint,
		Username: *user,
		Password: *password,
		Insecure: *insecure,
	})
	if err != nil {
		return err
	}
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(res)
	}

	w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(w, "DATASTORE\tTYPE\tCAPACITY\tFREE")
	for _, ds := range res.Datastores {
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", ds.Name, ds.Type, formatBytes(ds.CapacityBytes), formatBytes(ds.FreeBytes))
	}
	_ = w.Flush()
	fmt.Printf("\nNetworks: %v\n", res.Networks)
	return nil
}

func runRestoreESXi(args []string) error {
	fs := flag.NewFlagSet("restore-esxi", flag.ContinueOnError)
	endpoint := fs.String("endpoint", os.Getenv("DXVAULT_ENDPOINT"), "target vCenter/ESXi endpoint")
	user := fs.String("user", os.Getenv("DXVAULT_USER"), "vSphere username")
	password := fs.String("password", os.Getenv("DXVAULT_PASSWORD"), "vSphere password")
	insecure := fs.Bool("insecure", envBool("DXVAULT_INSECURE"), "skip TLS verification")
	drvFlag := fs.String("driver", "auto", "driver type: auto, vmware, or proxmox")
	sshPort := fs.Int("ssh-port", 22, "SSH port for Proxmox restore")
	repoPath := fs.String("repo", os.Getenv("DXVAULT_REPO"), "repository directory path")
	passphrase := fs.String("passphrase", os.Getenv("DXVAULT_REPO_PASSPHRASE"), "repository passphrase")
	backupID := fs.String("backup-id", "", "backup ID to restore")
	vmName := fs.String("vm-name", "", "new VM name on ESXi")
	hostName := fs.String("host", "", "optional target ESXi host name")
	datastore := fs.String("datastore", "", "target ESXi datastore name")
	network := fs.String("network", "", "optional target network name")
	cpus := fs.Int("cpus", 2, "vCPU count")
	memMB := fs.Int64("memory-mb", 4096, "memory in MiB")
	guestID := fs.String("guest-id", "otherGuest64", "VMware guestId")
	powerOn := fs.Bool("power-on", false, "power on VM after restore")
	timeout := fs.Duration("timeout", 180*time.Minute, "restore timeout")
	asJSON := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*endpoint) == "" || strings.TrimSpace(*user) == "" ||
		strings.TrimSpace(*repoPath) == "" || strings.TrimSpace(*passphrase) == "" ||
		strings.TrimSpace(*backupID) == "" || strings.TrimSpace(*vmName) == "" ||
		strings.TrimSpace(*datastore) == "" {
		return errors.New("--endpoint, --user, --repo, --passphrase, --backup-id, --vm-name and --datastore are required")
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

	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()

	startedAt := time.Now()
	res, err := restoreHypervisorByDriver(ctx, *drvFlag, *sshPort, driver.ConnectionConfig{
		Endpoint: *endpoint,
		Username: *user,
		Password: *password,
		Insecure: *insecure,
	}, r, manifest, vadp.DirectRestoreSpec{
		VMName:        *vmName,
		HostName:      *hostName,
		DatastoreName: *datastore,
		NetworkName:   *network,
		NumCPUs:       int32(*cpus),
		MemoryMB:      *memMB,
		GuestID:       *guestID,
		PowerOn:       *powerOn,
		OnProgress: func(diskIdx int, label string, doneBytes, totalBytes int64) {
			elapsed := time.Since(startedAt).Seconds()
			var speed float64
			if elapsed > 0.1 {
				speed = float64(doneBytes) / (1024 * 1024) / elapsed
			}
			var pct float64
			if totalBytes > 0 {
				pct = min(float64(doneBytes)/float64(totalBytes)*100.0, 100.0)
			}
			line, _ := json.Marshal(progressPayload{
				DiskIndex:      diskIdx,
				DiskLabel:      label,
				BytesProcessed: doneBytes,
				TotalBytes:     totalBytes,
				Percent:        pct,
				SpeedMBs:       speed,
			})
			fmt.Fprintf(os.Stderr, "PROGRESS %s\n", line)
		},
	})
	if err != nil {
		return err
	}

	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(res)
	}
	fmt.Printf("Restored VM %q (MoRef=%s) on datastore %q (%d disk(s), poweredOn=%v)\n",
		res.VMName, res.VMMoRef, res.DatastoreName, res.DiskCount, res.PoweredOn)
	return nil
}

func fetchResourcesByDriver(ctx context.Context, drvFlag string, cfg driver.ConnectionConfig) (vadp.TargetResources, error) {
	if hyperv.IsHyperVConfig(drvFlag, cfg.Endpoint, cfg.Username) {
		drv := hyperv.New()
		if err := drv.Connect(ctx, cfg); err != nil {
			return vadp.TargetResources{}, err
		}
		defer func() { _ = drv.Close(context.Background()) }()
		return drv.ListTargetResources(ctx)
	}
	if aws.IsAWSConfig(drvFlag, cfg.Endpoint, cfg.Username) {
		drv := aws.New()
		if err := drv.Connect(ctx, cfg); err != nil {
			return vadp.TargetResources{}, err
		}
		defer func() { _ = drv.Close(context.Background()) }()
		return drv.ListTargetResources(ctx)
	}
	if kvm.IsKVMConfig(drvFlag, cfg.Endpoint, cfg.Username) {
		drv := kvm.New()
		if err := drv.Connect(ctx, cfg); err != nil {
			return vadp.TargetResources{}, err
		}
		defer func() { _ = drv.Close(context.Background()) }()
		return drv.ListTargetResources(ctx)
	}
	if azure.IsAzureConfig(drvFlag, cfg.Endpoint, cfg.Username) {
		drv := azure.New()
		if err := drv.Connect(ctx, cfg); err != nil {
			return vadp.TargetResources{}, err
		}
		defer func() { _ = drv.Close(context.Background()) }()
		return drv.ListTargetResources(ctx)
	}
	if proxmox.IsProxmoxConfig(drvFlag, cfg.Endpoint, cfg.Username) {
		drv := proxmox.New()
		if err := drv.Connect(ctx, cfg); err != nil {
			return vadp.TargetResources{}, err
		}
		defer func() { _ = drv.Close(context.Background()) }()
		return drv.ListTargetResources(ctx)
	}
	drv := vadp.New()
	if err := drv.Connect(ctx, cfg); err != nil {
		return vadp.TargetResources{}, err
	}
	defer func() { _ = drv.Close(context.Background()) }()
	return drv.ListTargetResources(ctx)
}

func restoreHypervisorByDriver(
	ctx context.Context,
	drvFlag string,
	sshPort int,
	cfg driver.ConnectionConfig,
	r *repo.Repo,
	manifest repo.BackupManifest,
	spec vadp.DirectRestoreSpec,
) (vadp.DirectRestoreResult, error) {
	if hyperv.IsHyperVConfig(drvFlag, cfg.Endpoint, cfg.Username) {
		drv := hyperv.New()
		if err := drv.Connect(ctx, cfg); err != nil {
			return vadp.DirectRestoreResult{}, err
		}
		defer func() { _ = drv.Close(context.Background()) }()
		return drv.RestoreBackupDirect(ctx, r, manifest, spec)
	}
	if aws.IsAWSConfig(drvFlag, cfg.Endpoint, cfg.Username) {
		drv := aws.New()
		if err := drv.Connect(ctx, cfg); err != nil {
			return vadp.DirectRestoreResult{}, err
		}
		defer func() { _ = drv.Close(context.Background()) }()
		return drv.RestoreBackupDirect(ctx, r, manifest, spec)
	}
	if kvm.IsKVMConfig(drvFlag, cfg.Endpoint, cfg.Username) {
		drv := kvm.New()
		if err := drv.Connect(ctx, cfg); err != nil {
			return vadp.DirectRestoreResult{}, err
		}
		defer func() { _ = drv.Close(context.Background()) }()
		return drv.RestoreBackupDirect(ctx, r, manifest, spec)
	}
	if azure.IsAzureConfig(drvFlag, cfg.Endpoint, cfg.Username) {
		drv := azure.New()
		if err := drv.Connect(ctx, cfg); err != nil {
			return vadp.DirectRestoreResult{}, err
		}
		defer func() { _ = drv.Close(context.Background()) }()
		return drv.RestoreBackupDirect(ctx, r, manifest, spec)
	}
	if proxmox.IsProxmoxConfig(drvFlag, cfg.Endpoint, cfg.Username) {
		drv := proxmox.New()
		if err := drv.Connect(ctx, cfg); err != nil {
			return vadp.DirectRestoreResult{}, err
		}
		defer func() { _ = drv.Close(context.Background()) }()
		return drv.RestoreBackupDirect(ctx, sshPort, r, manifest, spec)
	}
	drv := vadp.New()
	if err := drv.Connect(ctx, cfg); err != nil {
		return vadp.DirectRestoreResult{}, err
	}
	defer func() { _ = drv.Close(context.Background()) }()
	return drv.RestoreBackupToESXi(ctx, r, manifest, spec)
}
