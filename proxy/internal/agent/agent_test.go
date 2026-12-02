package agent

import (
	"bytes"
	"context"
	"crypto/rand"
	"os"
	"path/filepath"
	"testing"

	"github.com/devaxion/dxvault/proxy/internal/repo"
)

func TestAgentBackupDedupAndRestore(t *testing.T) {
	srcDir := filepath.Join(t.TempDir(), "src")
	repoDir := filepath.Join(t.TempDir(), "repo")
	restoreDir := filepath.Join(t.TempDir(), "restored")

	if err := os.MkdirAll(filepath.Join(srcDir, "sub"), 0o750); err != nil {
		t.Fatal(err)
	}
	payload := make([]byte, 400*1024)
	_, _ = rand.Read(payload)
	if err := os.WriteFile(filepath.Join(srcDir, "data.bin"), payload, 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "sub", "hello.txt"), []byte("DXVault In-Guest Agent"), 0o640); err != nil {
		t.Fatal(err)
	}

	r, err := repo.Init(repoDir, "AgentPass!123")
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()

	// Backup #1 (direct path in unit test so no admin VSS needed)
	m1, stats1, _, err := BackupPath(context.Background(), nil, r, "guest01", srcDir, false, nil)
	if err != nil {
		t.Fatalf("BackupPath #1 failed: %v", err)
	}
	if m1.DiskFormat != "agent-tar" || stats1.UniqueChunks == 0 {
		t.Fatalf("unexpected manifest/stats: %+v %+v", m1, stats1)
	}

	// Backup #2 identical -> 100% deduplicated!
	_, stats2, _, err := BackupPath(context.Background(), nil, r, "guest01", srcDir, false, nil)
	if err != nil {
		t.Fatalf("BackupPath #2 failed: %v", err)
	}
	if stats2.UniqueChunks != 0 || stats2.DedupedChunks != stats2.TotalChunks {
		t.Fatalf("expected 100%% dedup on second backup, got %+v", stats2)
	}

	// Restore and verify file bytes
	if _, err := RestoreToDir(r, m1.BackupID, restoreDir); err != nil {
		t.Fatalf("RestoreToDir failed: %v", err)
	}
	gotBin, err := os.ReadFile(filepath.Join(restoreDir, "data.bin"))
	if err != nil || !bytes.Equal(gotBin, payload) {
		t.Fatalf("restored data.bin mismatch: err=%v", err)
	}
	gotTxt, err := os.ReadFile(filepath.Join(restoreDir, "sub", "hello.txt"))
	if err != nil || string(gotTxt) != "DXVault In-Guest Agent" {
		t.Fatalf("restored hello.txt mismatch: %q err=%v", string(gotTxt), err)
	}
}

func TestAgentMultiVolumeSystemBackupAndRestore(t *testing.T) {
	volC := filepath.Join(t.TempDir(), "volC")
	volD := filepath.Join(t.TempDir(), "volD")
	repoDir := filepath.Join(t.TempDir(), "sysrepo")
	restoreDir := filepath.Join(t.TempDir(), "sysrestored")

	_ = os.MkdirAll(volC, 0o750)
	_ = os.MkdirAll(volD, 0o750)
	_ = os.WriteFile(filepath.Join(volC, "boot.ini"), []byte("win-boot"), 0o640)
	_ = os.WriteFile(filepath.Join(volC, "pagefile.sys"), []byte("skip-me"), 0o640)
	_ = os.WriteFile(filepath.Join(volD, "db.dat"), []byte("sql-data"), 0o640)

	r, err := repo.Init(repoDir, "SysPass!123")
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()

	vols := []VolumeInfo{
		{Path: volC, Label: "SystemC"},
		{Path: volD, Label: "DataD"},
	}
	man, _, _, err := BackupVolumes(context.Background(), nil, r, "sys01", vols, "agent-system", false, nil)
	if err != nil {
		t.Fatalf("BackupVolumes failed: %v", err)
	}
	if man.DiskFormat != "agent-system" || len(man.Disks) != 2 {
		t.Fatalf("unexpected manifest: format=%s disks=%d", man.DiskFormat, len(man.Disks))
	}

	if _, err := RestoreToDir(r, man.BackupID, restoreDir); err != nil {
		t.Fatalf("RestoreToDir failed: %v", err)
	}

	entries, err := os.ReadDir(restoreDir)
	if err != nil || len(entries) != 2 {
		t.Fatalf("expected 2 volume restore folders, got %d err=%v", len(entries), err)
	}
	gotBoot, err := os.ReadFile(filepath.Join(restoreDir, entries[0].Name(), "boot.ini"))
	if err != nil || string(gotBoot) != "win-boot" {
		t.Fatalf("restored boot.ini mismatch: %q err=%v", string(gotBoot), err)
	}
	gotDB, err := os.ReadFile(filepath.Join(restoreDir, entries[1].Name(), "db.dat"))
	if err != nil || string(gotDB) != "sql-data" {
		t.Fatalf("restored db.dat mismatch: %q err=%v", string(gotDB), err)
	}
}

func TestAgentRawRestoreToTarget(t *testing.T) {
	repoDir := filepath.Join(t.TempDir(), "bmrrepo")
	outImg := filepath.Join(t.TempDir(), "restored-vol.img")
	payload := bytes.Repeat([]byte("DXVAULT-BMR-SECTOR-DATA-"), 4096)

	r, err := repo.Init(repoDir, "BmrPass!123")
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()

	s, err := r.BeginBackup("bmr-host", "agent-bmr-host", "agent://bmr", "VSS")
	if err != nil {
		t.Fatal(err)
	}
	s.SetChainMetadata("full", "", "agent-raw")
	if _, err := s.WriteDisk(0, `C:\ (Raw)`, `C:\`, int64(len(payload)), bytes.NewReader(payload)); err != nil {
		t.Fatal(err)
	}
	man, _, err := s.Commit()
	if err != nil {
		t.Fatal(err)
	}

	disk, err := RestoreRawVolume(r, man.BackupID, 0, outImg)
	if err != nil {
		t.Fatalf("RestoreRawVolume failed: %v", err)
	}
	if disk.StreamBytes != int64(len(payload)) {
		t.Fatalf("expected %d bytes restored, got %d", len(payload), disk.StreamBytes)
	}
	got, err := os.ReadFile(outImg)
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("raw volume payload mismatch after BMR restore (err=%v)", err)
	}
}
