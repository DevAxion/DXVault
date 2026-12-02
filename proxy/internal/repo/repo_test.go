package repo

import (
	"bytes"
	"crypto/rand"
	"os"
	"path/filepath"
	"testing"
)

func TestRepoBackupDedupAndRestore(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "dxrepo")
	r, err := Init(dir, "TestPassphrase!123")
	if err != nil {
		t.Fatalf("Init failed: %v", err)
	}
	defer r.Close()

	// Build a 3.5 MiB synthetic disk image: random block + repeated zero block + random tail.
	partA := make([]byte, 1200*1024)
	if _, err := rand.Read(partA); err != nil {
		t.Fatal(err)
	}
	partZero := make([]byte, 1500*1024) // highly compressible + dedupable
	partB := make([]byte, 800*1024)
	if _, err := rand.Read(partB); err != nil {
		t.Fatal(err)
	}
	diskData := append(append(append([]byte(nil), partA...), partZero...), partB...)

	// Backup #1
	s1, err := r.BeginBackup("vm-test", "vm-10", "10.30.11.12", "snap-1")
	if err != nil {
		t.Fatal(err)
	}
	d1, err := s1.WriteDisk(2000, "Hard disk 1", "[ds1] vm-test/disk0.vmdk", int64(len(diskData)), bytes.NewReader(diskData))
	if err != nil {
		t.Fatal(err)
	}
	m1, stats1, err := s1.Commit()
	if err != nil {
		t.Fatal(err)
	}
	if stats1.RawBytes != int64(len(diskData)) || stats1.UniqueChunks == 0 {
		t.Fatalf("unexpected stats1: %+v", stats1)
	}
	if d1.StreamBytes != int64(len(diskData)) {
		t.Fatalf("stream bytes mismatch: %d vs %d", d1.StreamBytes, len(diskData))
	}

	// Backup #2 with identical data -> 100% deduplicated!
	s2, err := r.BeginBackup("vm-test", "vm-10", "10.30.11.12", "snap-2")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s2.WriteDisk(2000, "Hard disk 1", "[ds1] vm-test/disk0.vmdk", int64(len(diskData)), bytes.NewReader(diskData)); err != nil {
		t.Fatal(err)
	}
	_, stats2, err := s2.Commit()
	if err != nil {
		t.Fatal(err)
	}
	if stats2.UniqueChunks != 0 || stats2.DedupedChunks != stats2.TotalChunks {
		t.Fatalf("expected full dedup on second backup, got: %+v", stats2)
	}

	// Re-open with wrong passphrase must fail
	if _, err := Open(dir, "WrongPass"); err == nil {
		t.Fatal("expected Open with wrong passphrase to fail")
	}

	// Re-open with correct passphrase and restore + verify byte-for-byte
	r2, err := Open(dir, "TestPassphrase!123")
	if err != nil {
		t.Fatalf("re-open failed: %v", err)
	}
	defer r2.Close()

	backups, err := r2.ListBackups()
	if err != nil || len(backups) != 2 {
		t.Fatalf("ListBackups got %d err=%v", len(backups), err)
	}

	var restored bytes.Buffer
	if _, err := r2.RestoreDisk(m1.BackupID, 0, &restored); err != nil {
		t.Fatalf("RestoreDisk failed: %v", err)
	}
	if !bytes.Equal(restored.Bytes(), diskData) {
		t.Fatalf("restored bytes mismatch: len %d vs %d", restored.Len(), len(diskData))
	}

	// Verify repo.json does not leak passphrase
	rawCfg, _ := os.ReadFile(filepath.Join(dir, "repo.json"))
	if bytes.Contains(rawCfg, []byte("TestPassphrase!123")) {
		t.Fatal("passphrase leaked in repo.json")
	}
}

func TestRepoCBTIncrementalChainAndRestore(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "cbtrepo")
	r, err := Init(dir, "ChainPass!123")
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()

	// Base 2 MiB disk image: first 512 KiB populated, middle zeros, last 512 KiB populated.
	fullImg := make([]byte, 2*1024*1024)
	copy(fullImg[0:512*1024], bytes.Repeat([]byte("B"), 512*1024))
	copy(fullImg[1536*1024:], bytes.Repeat([]byte("T"), 512*1024))

	s1, err := r.BeginBackup("vm-cbt", "vm-5", "10.30.11.12", "snap-1")
	if err != nil {
		t.Fatal(err)
	}
	s1.SetChainMetadata("full", "", "raw-cbt")
	d1 := ManifestDisk{
		Key:           2000,
		Label:         "Hard disk 1",
		FileName:      "[ds1] vm/vm.vmdk",
		CapacityBytes: int64(len(fullImg)),
		ChangeID:      "52 00 00 00/1",
	}
	if _, err := s1.WriteExtent(&d1, 0, bytes.NewReader(fullImg[0:512*1024])); err != nil {
		t.Fatal(err)
	}
	if _, err := s1.WriteExtent(&d1, 1536*1024, bytes.NewReader(fullImg[1536*1024:])); err != nil {
		t.Fatal(err)
	}
	s1.AddDiskRecord(d1)
	m1, _, err := s1.Commit()
	if err != nil {
		t.Fatal(err)
	}

	// Incremental #2 modifies ONLY 64 KiB at offset 1024 KiB!
	patch := bytes.Repeat([]byte("I"), 64*1024)
	expectedFinal := append([]byte(nil), fullImg...)
	copy(expectedFinal[1024*1024:1024*1024+len(patch)], patch)

	latest, err := r.FindLatestCBTBackup("vm-5")
	if err != nil || latest == nil || latest.BackupID != m1.BackupID {
		t.Fatalf("FindLatestCBTBackup failed: %+v err=%v", latest, err)
	}

	s2, err := r.BeginBackup("vm-cbt", "vm-5", "10.30.11.12", "snap-2")
	if err != nil {
		t.Fatal(err)
	}
	s2.SetChainMetadata("incremental", m1.BackupID, "raw-cbt")
	d2 := ManifestDisk{
		Key:           2000,
		Label:         "Hard disk 1",
		FileName:      "[ds1] vm/vm.vmdk",
		CapacityBytes: int64(len(fullImg)),
		ChangeID:      "52 00 00 00/2",
	}
	if _, err := s2.WriteExtent(&d2, 1024*1024, bytes.NewReader(patch)); err != nil {
		t.Fatal(err)
	}
	s2.AddDiskRecord(d2)
	m2, stats2, err := s2.Commit()
	if err != nil {
		t.Fatal(err)
	}
	if stats2.RawBytes != int64(len(patch)) {
		t.Fatalf("expected incremental raw bytes=%d, got %d", len(patch), stats2.RawBytes)
	}

	// Restore incremental m2 and verify exact 2 MiB byte match!
	outFile := filepath.Join(t.TempDir(), "restored-flat.vmdk")
	if _, err := r.RestoreDiskToFile(m2.BackupID, 0, outFile); err != nil {
		t.Fatalf("RestoreDiskToFile failed: %v", err)
	}
	got, err := os.ReadFile(outFile)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, expectedFinal) {
		t.Fatalf("restored incremental disk mismatch (len=%d vs %d)", len(got), len(expectedFinal))
	}
}
