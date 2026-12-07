package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"text/tabwriter"

	"github.com/devaxion/dxvault/proxy/internal/repo"
)

func runFLRList(args []string) error {
	fs := flag.NewFlagSet("flr-list", flag.ContinueOnError)
	repoPath := fs.String("repo", os.Getenv("DXVAULT_REPO"), "repository directory path")
	passphrase := fs.String("passphrase", os.Getenv("DXVAULT_REPO_PASSPHRASE"), "repository passphrase")
	backupID := fs.String("backup-id", "", "backup ID")
	diskIdx := fs.Int("disk-index", 0, "disk index")
	prefix := fs.String("prefix", "", "optional path filter prefix")
	limit := fs.Int("limit", 500, "maximum entries")
	asJSON := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*repoPath) == "" || strings.TrimSpace(*passphrase) == "" || strings.TrimSpace(*backupID) == "" {
		return errors.New("--repo, --passphrase, and --backup-id are required")
	}
	rp, err := repo.Open(*repoPath, *passphrase)
	if err != nil {
		return err
	}
	defer rp.Close()

	entries, sourceKind, err := rp.InspectBackupEntries(*backupID, *diskIdx, *prefix, *limit)
	if err != nil {
		return err
	}
	if *asJSON {
		return json.NewEncoder(os.Stdout).Encode(map[string]any{
			"backup_id":   *backupID,
			"disk_index":  *diskIdx,
			"source_kind": sourceKind,
			"entries":     entries,
		})
	}
	tw := tabwriter.NewWriter(os.Stdout, 0, 8, 2, ' ', 0)
	fmt.Fprintf(tw, "KIND\tSIZE\tMODIFIED_UTC\tPATH\n")
	for _, e := range entries {
		ts := "-"
		if !e.ModTimeUTC.IsZero() {
			ts = e.ModTimeUTC.Format("2006-01-02 15:04:05")
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", e.Kind, formatBytes(e.Size), ts, e.Path)
	}
	return tw.Flush()
}

func runFLRExtract(args []string) error {
	fs := flag.NewFlagSet("flr-extract", flag.ContinueOnError)
	repoPath := fs.String("repo", os.Getenv("DXVAULT_REPO"), "repository directory path")
	passphrase := fs.String("passphrase", os.Getenv("DXVAULT_REPO_PASSPHRASE"), "repository passphrase")
	backupID := fs.String("backup-id", "", "backup ID")
	diskIdx := fs.Int("disk-index", 0, "disk index")
	entryPath := fs.String("path", "", "entry path inside backup")
	outFile := fs.String("out", "", "output file path (or '-' for stdout)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*repoPath) == "" || strings.TrimSpace(*passphrase) == "" ||
		strings.TrimSpace(*backupID) == "" || strings.TrimSpace(*entryPath) == "" || strings.TrimSpace(*outFile) == "" {
		return errors.New("--repo, --passphrase, --backup-id, --path, and --out are required")
	}

	rp, err := repo.Open(*repoPath, *passphrase)
	if err != nil {
		return err
	}
	defer rp.Close()

	if *outFile == "-" {
		_, err = rp.ExtractBackupEntry(*backupID, *diskIdx, *entryPath, os.Stdout)
		return err
	}
	if err := os.MkdirAll(filepath.Dir(*outFile), 0o755); err != nil {
		return err
	}
	f, err := os.OpenFile(*outFile, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o640)
	if err != nil {
		return err
	}
	defer f.Close()

	n, err := rp.ExtractBackupEntry(*backupID, *diskIdx, *entryPath, f)
	if err != nil {
		return err
	}
	fmt.Printf("FLR extracted %s (%s) -> %s\n", *entryPath, formatBytes(n), *outFile)
	return nil
}

func runLiveMount(args []string) error {
	fs := flag.NewFlagSet("live-mount", flag.ContinueOnError)
	repoPath := fs.String("repo", os.Getenv("DXVAULT_REPO"), "repository directory path")
	passphrase := fs.String("passphrase", os.Getenv("DXVAULT_REPO_PASSPHRASE"), "repository passphrase")
	backupID := fs.String("backup-id", "", "backup ID")
	diskIdx := fs.Int("disk-index", 0, "disk index")
	httpAddr := fs.String("listen-http", "127.0.0.1:18080", "HTTP Range endpoint (empty to disable)")
	nbdAddr := fs.String("listen-nbd", "127.0.0.1:10809", "NBD TCP endpoint (empty to disable)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*repoPath) == "" || strings.TrimSpace(*passphrase) == "" || strings.TrimSpace(*backupID) == "" {
		return errors.New("--repo, --passphrase, and --backup-id are required")
	}

	rp, err := repo.Open(*repoPath, *passphrase)
	if err != nil {
		return err
	}
	defer rp.Close()

	vd, err := rp.OpenVirtualDisk(*backupID, *diskIdx)
	if err != nil {
		return err
	}
	defer vd.Close()

	diskName := liveMountFileName(vd.DiskFormat())
	if vd.DiskFormat() == "agent-tar" || vd.DiskFormat() == "agent-system" || vd.DiskFormat() == "proxmox-lxc" || strings.HasPrefix(vd.DiskFormat(), "db-") {
		return fmt.Errorf("backup formatı (%s) fayl/arxiv formatındadır — blok disk Live Mount yerinə 'Fayllar (FLR)' istifadə edin", vd.DiskFormat())
	}
	if *httpAddr == "" && *nbdAddr == "" {
		return errors.New("at least one of --listen-http or --listen-nbd must be set")
	}

	var httpLn net.Listener
	if strings.TrimSpace(*httpAddr) != "" {
		httpLn, err = net.Listen("tcp", *httpAddr)
		if err != nil {
			return fmt.Errorf("listen HTTP live mount: %w", err)
		}
	}

	var nbdLn net.Listener
	if strings.TrimSpace(*nbdAddr) != "" {
		nbdLn, err = net.Listen("tcp", *nbdAddr)
		if err != nil {
			if httpLn != nil {
				_ = httpLn.Close()
			}
			return fmt.Errorf("listen NBD live mount: %w", err)
		}
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	var wg sync.WaitGroup
	errCh := make(chan error, 2)

	if httpLn != nil {
		fmt.Printf("Instant Live Mount (HTTP Range): http://%s/%s (size=%s, format=%s)\n", httpLn.Addr().String(), diskName, formatBytes(vd.Size()), vd.DiskFormat())
		wg.Add(1)
		go func() {
			defer wg.Done()
			if sErr := repo.ServeHTTPRange(ctx, httpLn, diskName, vd); sErr != nil {
				errCh <- sErr
			}
		}()
	}

	if nbdLn != nil {
		fmt.Printf("Instant Live Mount (NBD TCP):    nbd://%s (size=%s, read-only)\n", nbdLn.Addr().String(), formatBytes(vd.Size()))
		wg.Add(1)
		go func() {
			defer wg.Done()
			if sErr := repo.ServeNBD(ctx, nbdLn, vd); sErr != nil {
				errCh <- sErr
			}
		}()
	}

	httpStr := ""
	if httpLn != nil {
		httpStr = httpLn.Addr().String()
	}
	nbdStr := ""
	if nbdLn != nil {
		nbdStr = nbdLn.Addr().String()
	}
	fmt.Printf("LIVE_MOUNT_READY http=%s nbd=%s file=%s format=%s size=%d\n", httpStr, nbdStr, diskName, vd.DiskFormat(), vd.Size())
	_ = os.Stdout.Sync()

	wg.Wait()
	close(errCh)
	for e := range errCh {
		if e != nil {
			return e
		}
	}
	return nil
}

func liveMountFileName(diskFormat string) string {
	switch diskFormat {
	case "stream-vmdk", "":
		return "disk.vmdk"
	case "kvm-qcow2":
		return "disk.qcow2"
	case "hyperv-vhdx":
		return "disk.vhdx"
	case "proxmox-qemu":
		return "disk.vma"
	default:
		return "disk.raw"
	}
}
