package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/devaxion/dxvault/proxy/internal/driver"
	"github.com/devaxion/dxvault/proxy/internal/driver/vadp"
	"github.com/devaxion/dxvault/proxy/internal/repo"
	"github.com/devaxion/dxvault/proxy/internal/vpowernfs"
)

func runVPowerNFS(args []string) error {
	fs := flag.NewFlagSet("vpower-nfs", flag.ContinueOnError)
	ctrlListen := fs.String("ctrl-listen", "127.0.0.1:0", "local HTTP control bind address")
	ctrlToken := fs.String("ctrl-token", os.Getenv("DXVAULT_VPOWER_TOKEN"), "control API bearer token")
	nfsAddr := fs.String("nfs-addr", "0.0.0.0:2049", "NFSv3 bind address")
	mountAddr := fs.String("mount-addr", "0.0.0.0:20048", "MOUNTv3 bind address")
	portmapAddr := fs.String("portmap-addr", "0.0.0.0:111", "Portmap bind address")
	overlayRoot := fs.String("overlay-root", filepath.Join(os.TempDir(), "dxvault-vpower"), "temporary CoW overlay root")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*ctrlToken) == "" {
		return errors.New("--ctrl-token is required")
	}
	if err := os.MkdirAll(*overlayRoot, 0o700); err != nil {
		return err
	}

	srv, err := vpowernfs.StartServer(vpowernfs.ServerConfig{
		PortmapAddr: *portmapAddr,
		MountAddr:   *mountAddr,
		NFSAddr:     *nfsAddr,
	})
	if err != nil {
		return err
	}
	defer srv.Close()

	ctrlLn, err := net.Listen("tcp", *ctrlListen)
	if err != nil {
		return fmt.Errorf("listen control API: %w", err)
	}
	defer ctrlLn.Close()

	mux := http.NewServeMux()
	auth := func(next http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Authorization") != "Bearer "+*ctrlToken {
				writeJSONError(w, http.StatusUnauthorized, "unauthorized")
				return
			}
			next(w, r)
		}
	}

	mux.HandleFunc("/health", auth(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"status": "ok", "nfs_port": srv.NFSPort, "mount_port": srv.MountPort})
	}))

	mux.HandleFunc("/exports", auth(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSONError(w, http.StatusMethodNotAllowed, "POST required")
			return
		}
		var req struct {
			MountID        string `json:"mount_id"`
			RepoPath       string `json:"repo_path"`
			Passphrase     string `json:"passphrase"`
			BackupID       string `json:"backup_id"`
			VmName         string `json:"vm_name"`
			NetworkName    string `json:"network_name"`
			NumCPUs        int32  `json:"num_cpus"`
			MemoryMB       int64  `json:"memory_mb"`
			TargetEndpoint string `json:"target_endpoint"`
			TargetUser     string `json:"target_user"`
			TargetPassword string `json:"target_password"`
			TargetInsecure bool   `json:"target_insecure"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		if strings.TrimSpace(req.MountID) == "" || strings.TrimSpace(req.RepoPath) == "" || strings.TrimSpace(req.BackupID) == "" {
			writeJSONError(w, http.StatusBadRequest, "mount_id, repo_path, and backup_id are required")
			return
		}

		rp, err := repo.Open(req.RepoPath, req.Passphrase)
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		man, err := rp.FindBackup(req.BackupID)
		if err != nil {
			_ = rp.Close()
			writeJSONError(w, http.StatusNotFound, err.Error())
			return
		}
		if man.DiskFormat != "raw-cbt" && man.DiskFormat != "raw-ssh" && man.DiskFormat != "agent-raw" && man.DiskFormat != "aws-ebs-raw" {
			_ = rp.Close()
			writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("ESXi Instant NFS Mount yalnız RAW blok backup-ları (raw-cbt / raw-ssh) dəstəkləyir (bu backup: %s). Full stream-vmdk üçün 'ESXi-yə Restore' istifadə edin.", man.DiskFormat))
			return
		}

		var vdisks []*repo.VirtualDisk
		var diskSizes []int64
		var totalSize int64
		for idx := range man.Disks {
			vd, vErr := rp.OpenVirtualDisk(req.BackupID, idx)
			if vErr != nil {
				for _, prev := range vdisks {
					_ = prev.Close()
				}
				_ = rp.Close()
				writeJSONError(w, http.StatusBadRequest, vErr.Error())
				return
			}
			vdisks = append(vdisks, vd)
			diskSizes = append(diskSizes, vd.Size())
			totalSize += vd.Size()
		}

		vmName := strings.TrimSpace(req.VmName)
		if vmName == "" {
			base := strings.TrimSpace(man.VMName)
			if base == "" {
				base = "dxvault-vm"
			}
			vmName = base + "-live"
		}

		guestID := strings.TrimSpace(man.GuestID)
		firmware := strings.TrimSpace(man.Firmware)
		controller := strings.TrimSpace(man.Controller)
		if (controller == "" || firmware == "" || guestID == "") &&
			strings.TrimSpace(req.TargetEndpoint) != "" && strings.TrimSpace(req.TargetUser) != "" && strings.TrimSpace(man.VMMoRef) != "" {
			inspectCtx, inspectCancel := context.WithTimeout(r.Context(), 15*time.Second)
			srcDrv := vadp.New()
			if cErr := srcDrv.Connect(inspectCtx, driver.ConnectionConfig{
				Endpoint: req.TargetEndpoint,
				Username: req.TargetUser,
				Password: req.TargetPassword,
				Insecure: req.TargetInsecure,
			}); cErr == nil {
				sg, sf, sc := srcDrv.InspectSourceVMHardware(inspectCtx, man.VMMoRef)
				if guestID == "" {
					guestID = sg
				}
				if firmware == "" {
					firmware = sf
				}
				if controller == "" {
					controller = sc
				}
				_ = srcDrv.Close(context.Background())
			}
			inspectCancel()
		}
		if firmware == "" && len(vdisks) > 0 {
			firmware = vdisks[0].DetectBootFirmware()
		}
		ctrlType, vmdkAdapter := vadp.NormalizeController(controller, guestID)

		exportPath := "/dxvault/" + req.MountID
		overlayDir := filepath.Join(*overlayRoot, req.MountID)

		_, err = srv.AddExport(vpowernfs.ExportSpec{
			ExportPath:  exportPath,
			MountID:     req.MountID,
			VMName:      vmName,
			NetworkName: req.NetworkName,
			NumCPUs:     req.NumCPUs,
			MemoryMB:    req.MemoryMB,
			AdapterType: vmdkAdapter,
			OverlayDir:  overlayDir,
			Repo:        rp,
			Disks:       vdisks,
		})
		if err != nil {
			for _, d := range vdisks {
				_ = d.Close()
			}
			_ = rp.Close()
			writeJSONError(w, http.StatusInternalServerError, err.Error())
			return
		}

		suggestedIP := ""
		if strings.TrimSpace(req.TargetEndpoint) != "" {
			if ip, ipErr := vadp.ResolveOutboundIP(req.TargetEndpoint); ipErr == nil {
				suggestedIP = ip
			}
		}

		writeJSON(w, http.StatusOK, map[string]any{
			"mount_id":         req.MountID,
			"export_path":      exportPath,
			"vm_dir_name":      vmName,
			"vm_name":          vmName,
			"disk_format":      man.DiskFormat,
			"disk_count":       len(vdisks),
			"disk_sizes":       diskSizes,
			"firmware":         firmware,
			"guest_id":         guestID,
			"controller":       ctrlType,
			"source_vm_moref":  man.VMMoRef,
			"total_bytes":      totalSize,
			"suggested_nfs_ip": suggestedIP,
		})
	}))

	mux.HandleFunc("/exports/", auth(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodDelete {
			writeJSONError(w, http.StatusMethodNotAllowed, "DELETE required")
			return
		}
		id := strings.TrimPrefix(r.URL.Path, "/exports/")
		id = strings.Trim(id, "/")
		if id == "" {
			writeJSONError(w, http.StatusBadRequest, "mount id required")
			return
		}
		_ = srv.RemoveExport("/dxvault/" + id)
		writeJSON(w, http.StatusOK, map[string]string{"status": "removed", "mount_id": id})
	}))

	httpSrv := &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	go func() { _ = httpSrv.Serve(ctrlLn) }()

	fmt.Printf("VPOWER_NFS_READY ctrl=%s nfs=%d mount=%d\n", ctrlLn.Addr().String(), srv.NFSPort, srv.MountPort)
	_ = os.Stdout.Sync()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	<-ctx.Done()
	_ = httpSrv.Shutdown(context.Background())
	return nil
}

func runEsxiLiveMount(args []string) error {
	fs := flag.NewFlagSet("esxi-live-mount", flag.ContinueOnError)
	action := fs.String("action", "mount", "mount or unmount")
	endpoint := fs.String("endpoint", os.Getenv("DXVAULT_ENDPOINT"), "vCenter/ESXi endpoint")
	user := fs.String("user", os.Getenv("DXVAULT_USER"), "vSphere username")
	password := fs.String("password", os.Getenv("DXVAULT_PASSWORD"), "vSphere password")
	insecure := fs.Bool("insecure", envBool("DXVAULT_INSECURE"), "skip TLS verification")
	hostName := fs.String("host", "", "target ESXi host name")
	nfsIP := fs.String("nfs-ip", "", "DXVault NFS server IP")
	nfsPath := fs.String("nfs-path", "", "NFS export path")
	datastore := fs.String("datastore", "", "ESXi temporary datastore name")
	vmDir := fs.String("vm-dir", "", "VM directory inside NFS export")
	vmName := fs.String("vm-name", "", "Registered VM display name")
	networkName := fs.String("network", "", "Optional target ESXi network")
	cpus := fs.Int("cpus", 2, "vCPU count")
	memMB := fs.Int64("memory-mb", 4096, "Memory in MiB")
	guestID := fs.String("guest-id", "", "Optional VMware guestId")
	firmware := fs.String("firmware", "", "Optional VM firmware (bios|efi)")
	controller := fs.String("controller", "", "Optional storage controller (lsisas1068|pvscsi|lsilogic|sata|nvme)")
	sourceVmMoRef := fs.String("source-vm-moref", "", "Optional source VM MoRef")
	diskSizesCSV := fs.String("disk-sizes", "", "Comma-separated disk byte sizes")
	vmMoRef := fs.String("vm-moref", "", "Registered VM MoRef for unmount")
	powerOn := fs.Bool("power-on", false, "Power on registered instant VM")
	asJSON := fs.Bool("json", true, "output JSON")
	timeout := fs.Duration("timeout", 5*time.Minute, "operation timeout")
	if err := fs.Parse(args); err != nil {
		return err
	}

	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()

	drv := vadp.New()
	if err := drv.Connect(ctx, driver.ConnectionConfig{
		Endpoint: *endpoint, Username: *user, Password: *password, Insecure: *insecure,
	}); err != nil {
		return err
	}
	defer func() { _ = drv.Close(context.Background()) }()

	switch strings.ToLower(strings.TrimSpace(*action)) {
	case "mount":
		var diskSizes []int64
		for _, tok := range strings.Split(*diskSizesCSV, ",") {
			tok = strings.TrimSpace(tok)
			if tok == "" {
				continue
			}
			if sz, pErr := strconv.ParseInt(tok, 10, 64); pErr == nil && sz > 0 {
				diskSizes = append(diskSizes, sz)
			}
		}
		res, err := drv.MountInstantNFS(ctx, vadp.InstantMountSpec{
			HostName:      *hostName,
			NfsServerIP:   *nfsIP,
			NfsExportPath: *nfsPath,
			DatastoreName: *datastore,
			VmDirName:     *vmDir,
			VmName:        *vmName,
			NetworkName:   *networkName,
			NumCPUs:       int32(*cpus),
			MemoryMB:      *memMB,
			GuestID:       *guestID,
			Firmware:      *firmware,
			Controller:    *controller,
			SourceVMMoRef: *sourceVmMoRef,
			DiskSizes:     diskSizes,
			PowerOn:       *powerOn,
		})
		if err != nil {
			return err
		}
		if *asJSON {
			return json.NewEncoder(os.Stdout).Encode(res)
		}
		fmt.Printf("Mounted %s -> %s (VM=%s)\n", res.DatastoreName, res.HostName, res.VMMoRef)
		return nil

	case "unmount":
		if err := drv.UnmountInstantNFS(ctx, *hostName, *datastore, *vmMoRef); err != nil {
			return err
		}
		if *asJSON {
			return json.NewEncoder(os.Stdout).Encode(map[string]string{"status": "unmounted", "datastore": *datastore})
		}
		return nil

	default:
		return fmt.Errorf("unknown action %q (expected mount or unmount)", *action)
	}
}
