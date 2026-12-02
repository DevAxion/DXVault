package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/devaxion/dxvault/proxy/internal/cloud"
)

func runCloudSync(args []string) error {
	return runCloudOp("cloud-sync", args, false)
}

func runCloudPull(args []string) error {
	return runCloudOp("cloud-pull", args, true)
}

func runCloudOp(name string, args []string, isPull bool) error {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	repoPath := fs.String("repo", os.Getenv("DXVAULT_REPO"), "local repository path")
	timeout := fs.Duration("timeout", 180*time.Minute, "cloud sync timeout")
	asJSON := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(*repoPath) == "" {
		return errors.New("--repo is required")
	}

	rawCfg := os.Getenv("DXVAULT_CLOUD_CONFIG")
	if strings.TrimSpace(rawCfg) == "" {
		return errors.New("DXVAULT_CLOUD_CONFIG environment variable is required")
	}
	var cfg cloud.Config
	if err := json.Unmarshal([]byte(rawCfg), &cfg); err != nil {
		return fmt.Errorf("parse DXVAULT_CLOUD_CONFIG: %w", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()

	var stats cloud.SyncStats
	var err error
	if isPull {
		stats, err = cloud.PullRepo(ctx, *repoPath, cfg)
	} else {
		stats, err = cloud.SyncRepo(ctx, *repoPath, cfg)
	}
	if err != nil {
		return err
	}

	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(stats)
	}
	fmt.Printf("Scanned: %d | Transferred: %d (%s) | Skipped: %d (%s)\n",
		stats.FilesScanned,
		stats.FilesUploaded, formatBytes(stats.BytesUploaded),
		stats.FilesSkipped, formatBytes(stats.BytesSkipped))
	return nil
}
