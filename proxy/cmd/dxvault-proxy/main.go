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
)

const version = "0.2.0-phase2"

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(2)
	}

	var err error
	switch os.Args[1] {
	case "inventory":
		err = runInventory(os.Args[2:])
	case "repo-init":
		err = runRepoInit(os.Args[2:])
	case "backup":
		err = runBackup(os.Args[2:])
	case "backups":
		err = runBackupsList(os.Args[2:])
	case "restore":
		err = runRestore(os.Args[2:])
	case "restore-esxi":
		err = runRestoreESXi(os.Args[2:])
	case "resources":
		err = runResources(os.Args[2:])
	case "delete-backup":
		err = runDeleteBackup(os.Args[2:])
	case "lock-backup":
		err = runLockBackup(os.Args[2:])
	case "retention":
		err = runRetention(os.Args[2:])
	case "synth-full":
		err = runSynthFull(os.Args[2:])
	case "gc":
		err = runGC(os.Args[2:])
	case "verify":
		err = runVerify(os.Args[2:])
	case "cleanup-vm":
		err = runCleanupVM(os.Args[2:])
	case "cloud-sync":
		err = runCloudSync(os.Args[2:])
	case "cloud-pull":
		err = runCloudPull(os.Args[2:])
	case "flr-list":
		err = runFLRList(os.Args[2:])
	case "flr-extract":
		err = runFLRExtract(os.Args[2:])
	case "live-mount":
		err = runLiveMount(os.Args[2:])
	case "vpower-nfs":
		err = runVPowerNFS(os.Args[2:])
	case "esxi-live-mount":
		err = runEsxiLiveMount(os.Args[2:])
	case "deploy-agent":
		err = runDeployAgent(os.Args[2:])
	case "agent-backup":
		err = runAgentBackup(os.Args[2:])
	case "agent-restore":
		err = runAgentRestore(os.Args[2:])
	case "fileshare-shares":
		err = runFileShareShares(os.Args[2:])
	case "fileshare-backup":
		err = runFileShareBackup(os.Args[2:])
	case "fileshare-browse":
		err = runFileShareBrowse(os.Args[2:])
	case "fileshare-versions":
		err = runFileShareVersions(os.Args[2:])
	case "fileshare-restore":
		err = runFileShareRestore(os.Args[2:])
	case "fileshare-zip":
		err = runFileShareZip(os.Args[2:])
	case "serve":
		err = runServe(os.Args[2:])
	case "install-service":
		err = runInstallProxyService(os.Args[2:])
	case "uninstall-service":
		err = runUninstallProxyService(os.Args[2:])
	case "version":
		fmt.Printf("dxvault-proxy %s\n", version)
		return
	case "-h", "--help", "help":
		printUsage()
		return
	default:
		fmt.Fprintf(os.Stderr, "unknown command: %s\n", os.Args[1])
		printUsage()
		os.Exit(2)
	}

	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

func printUsage() {
	fmt.Fprintf(os.Stderr, `dxvault-proxy %s

Usage:
  dxvault-proxy inventory [flags]
  dxvault-proxy repo-init --repo <dir> --passphrase <secret>
  dxvault-proxy backup    --endpoint <host> --user <u> --vm <name|moref> --repo <dir> [flags]
  dxvault-proxy backups   --repo <dir> [--json]
  dxvault-proxy restore       --repo <dir> --backup-id <id> --out <dir>
  dxvault-proxy restore-esxi  --endpoint <host> --user <u> --repo <dir> --backup-id <id> --vm-name <name> --datastore <ds>
  dxvault-proxy resources     --endpoint <host> --user <u> [--json]
  dxvault-proxy delete-backup --repo <dir> --backup-id <id>
  dxvault-proxy lock-backup   --repo <dir> --backup-id <id> --days 14
  dxvault-proxy retention     --repo <dir> --keep-last 3 --keep-daily 7 --keep-weekly 4 --keep-monthly 6 [--keep-yearly 3]
  dxvault-proxy synth-full    --repo <dir> --backup-id <id> [--json]
  dxvault-proxy gc            --repo <dir>
  dxvault-proxy verify        --repo <dir> [--quick] [--json]
  dxvault-proxy cleanup-vm    --endpoint <host|subscription> --user <u|tenant/client> --vm <name|moref> [--driver azure]
  dxvault-proxy cloud-sync    --repo <dir> [--json]   (reads DXVAULT_CLOUD_CONFIG)
  dxvault-proxy cloud-pull    --repo <dir> [--json]   (reads DXVAULT_CLOUD_CONFIG)
  dxvault-proxy flr-list      --repo <dir> --backup-id <id> [--disk-index 0] [--json]
  dxvault-proxy flr-extract   --repo <dir> --backup-id <id> --path <entry> --out <file|->
  dxvault-proxy live-mount        --repo <dir> --backup-id <id> [--listen-http :18080] [--listen-nbd :10809]
  dxvault-proxy deploy-agent      --os <linux|windows> --host <ip> --user <u> --agent-bin <file> --token <t>
  dxvault-proxy agent-backup      --agent-url <url> --agent-token <t> --repo <dir> --scope <path|system|system-raw> [--path <dir>]
  dxvault-proxy agent-restore     --agent-url <url> --agent-token <t> --repo <dir> --backup-id <id> --out <dir>
  dxvault-proxy fileshare-shares  --agent-url <url> --agent-token <t>
  dxvault-proxy fileshare-backup  --agent-url <url> --repo <dir> --path <share dir> --share-key <id> [--include/--exclude masks] [--acl] [--json]
  dxvault-proxy fileshare-browse  --repo <dir> --backup <id> [--dir <path>] [--search <text>]
  dxvault-proxy fileshare-versions --repo <dir> --share-key <id> --path <file>
  dxvault-proxy fileshare-restore --agent-url <url> --repo <dir> --backup <id> --mode files|share|rollback [--paths a,b] [--root dir] [--conflict overwrite|keepboth|ifolder|skip] [--delete-new] [--dry-run]
  dxvault-proxy fileshare-zip     --repo <dir> --backup <id> [--paths a,b] --out <file|->
  dxvault-proxy serve             --listen :8443 --token <secret> [--tls-cert c --tls-key k]
  dxvault-proxy install-service   --listen :8443 --token <secret> [--service-name DXVaultProxy]
  dxvault-proxy uninstall-service [--service-name DXVaultProxy]
  dxvault-proxy version

Environment fallbacks:
  DXVAULT_ENDPOINT, DXVAULT_USER, DXVAULT_PASSWORD, DXVAULT_INSECURE
  DXVAULT_REPO, DXVAULT_REPO_PASSPHRASE
`, version)
}

func runInventory(args []string) error {
	fs := flag.NewFlagSet("inventory", flag.ContinueOnError)
	endpoint := fs.String("endpoint", os.Getenv("DXVAULT_ENDPOINT"), "vCenter/ESXi endpoint")
	user := fs.String("user", os.Getenv("DXVAULT_USER"), "vSphere username")
	password := fs.String("password", os.Getenv("DXVAULT_PASSWORD"), "vSphere password")
	insecureDefault := strings.EqualFold(os.Getenv("DXVAULT_INSECURE"), "true") || os.Getenv("DXVAULT_INSECURE") == "1"
	insecure := fs.Bool("insecure", insecureDefault, "skip TLS verification")
	drvFlag := fs.String("driver", "auto", "driver type: auto, vmware, or proxmox")
	asJSON := fs.Bool("json", false, "output JSON")
	timeout := fs.Duration("timeout", 30*time.Second, "API timeout")

	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*endpoint) == "" || strings.TrimSpace(*user) == "" {
		return errors.New("--endpoint and --user (or DXVAULT_ENDPOINT / DXVAULT_USER) are required")
	}

	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()

	report, err := fetchInventoryByDriver(ctx, *drvFlag, driver.ConnectionConfig{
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
		return enc.Encode(report)
	}

	printReport(report)
	return nil
}

func printReport(r driver.InventoryReport) {
	fmt.Printf("Target      : %s (%s API %s)\n", r.ProductName, r.APIType, r.APIVersion)
	fmt.Printf("API Write   : %v (CBT: %v, Transports: %v)\n\n",
		r.Capabilities.SupportsAPIWrite,
		r.Capabilities.SupportsCBT,
		r.Capabilities.TransportModes,
	)

	fmt.Println("=== HOSTS & LICENSING ===")
	hw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(hw, "HOST\tMOREF\tSTATE\tAPI_READ_ONLY\tLICENSE / REASON")
	for _, h := range r.Hosts {
		licDesc := h.ReadOnlyReason
		if licDesc == "" && len(h.Licenses) > 0 {
			licDesc = fmt.Sprintf("%s (%s)", h.Licenses[0].Name, h.Licenses[0].EditionKey)
		}
		fmt.Fprintf(hw, "%s\t%s\t%s\t%v\t%s\n",
			h.Name, h.MoRef, h.ConnectionState, h.APIReadOnly, licDesc)
	}
	_ = hw.Flush()

	fmt.Printf("\n=== VMs (%d) ===\n", len(r.VMs))
	vw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(vw, "NAME\tMOREF\tPOWER\tCBT\tSNAP\tDISKS\tPROVISIONED\tCOMMITTED")
	for _, vm := range r.VMs {
		fmt.Fprintf(vw, "%s\t%s\t%s\t%v\t%v\t%d\t%s\t%s\n",
			vm.Name,
			vm.MoRef,
			vm.PowerState,
			vm.CBTEnabled,
			vm.HasSnapshot,
			len(vm.Disks),
			formatBytes(vm.TotalDiskB),
			formatBytes(vm.CommittedB),
		)
	}
	_ = vw.Flush()

	fmt.Println("\n=== DISK DETAILS ===")
	dw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(dw, "VM\tDISK\tSIZE\tTHIN\tCBT_CHANGE_ID\tFILE")
	for _, vm := range r.VMs {
		for _, d := range vm.Disks {
			cid := d.ChangeID
			if cid == "" {
				cid = "-"
			}
			fmt.Fprintf(dw, "%s\t%s\t%s\t%v\t%s\t%s\n",
				vm.Name, d.Label, formatBytes(d.CapacityBytes), d.ThinProvisioned, cid, d.FileName)
		}
	}
	_ = dw.Flush()
}

func fetchInventoryByDriver(ctx context.Context, drvFlag string, cfg driver.ConnectionConfig) (driver.InventoryReport, error) {
	if hyperv.IsHyperVConfig(drvFlag, cfg.Endpoint, cfg.Username) {
		drv := hyperv.New()
		if err := drv.Connect(ctx, cfg); err != nil {
			return driver.InventoryReport{}, err
		}
		defer func() { _ = drv.Close(context.Background()) }()
		return drv.Inventory(ctx)
	}
	if aws.IsAWSConfig(drvFlag, cfg.Endpoint, cfg.Username) {
		drv := aws.New()
		if err := drv.Connect(ctx, cfg); err != nil {
			return driver.InventoryReport{}, err
		}
		defer func() { _ = drv.Close(context.Background()) }()
		return drv.Inventory(ctx)
	}
	if kvm.IsKVMConfig(drvFlag, cfg.Endpoint, cfg.Username) {
		drv := kvm.New()
		if err := drv.Connect(ctx, cfg); err != nil {
			return driver.InventoryReport{}, err
		}
		defer func() { _ = drv.Close(context.Background()) }()
		return drv.Inventory(ctx)
	}
	if azure.IsAzureConfig(drvFlag, cfg.Endpoint, cfg.Username) {
		drv := azure.New()
		if err := drv.Connect(ctx, cfg); err != nil {
			return driver.InventoryReport{}, err
		}
		defer func() { _ = drv.Close(context.Background()) }()
		return drv.Inventory(ctx)
	}
	if proxmox.IsProxmoxConfig(drvFlag, cfg.Endpoint, cfg.Username) {
		drv := proxmox.New()
		if err := drv.Connect(ctx, cfg); err != nil {
			return driver.InventoryReport{}, err
		}
		defer func() { _ = drv.Close(context.Background()) }()
		return drv.Inventory(ctx)
	}
	drv := vadp.New()
	if err := drv.Connect(ctx, cfg); err != nil {
		return driver.InventoryReport{}, err
	}
	defer func() { _ = drv.Close(context.Background()) }()
	return drv.Inventory(ctx)
}

func formatBytes(b int64) string {
	const unit = 1024
	if b < unit {
		return fmt.Sprintf("%d B", b)
	}
	div, exp := int64(unit), 0
	for n := b / unit; n >= unit; n /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.2f %ciB", float64(b)/float64(div), "KMGTPE"[exp])
}
