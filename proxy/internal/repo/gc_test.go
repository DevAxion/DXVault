package repo

import (
	"bytes"
	"crypto/rand"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestRepoRetentionChainProtectionAndGC(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "gcrepo")
	r, err := Init(dir, "GcSecret!123")
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()

	// Backup #1: Full base with unique random payload
	buf1 := make([]byte, 512*1024)
	_, _ = rand.Read(buf1)
	s1, _ := r.BeginBackup("vm-a", "vm-1", "10.0.0.1", "snap-1")
	s1.SetChainMetadata("full", "", "raw-cbt")
	d1 := ManifestDisk{Key: 2000, Label: "Hard disk 1", CapacityBytes: int64(len(buf1)), ChangeID: "c1"}
	_, _ = s1.WriteExtent(&d1, 0, bytes.NewReader(buf1))
	s1.AddDiskRecord(d1)
	m1, _, err := s1.Commit()
	if err != nil {
		t.Fatal(err)
	}

	// Backup #2: Standalone full backup (old, will be deleted by retention)
	buf2 := make([]byte, 512*1024)
	_, _ = rand.Read(buf2)
	s2, _ := r.BeginBackup("vm-a", "vm-1", "10.0.0.1", "snap-2")
	s2.manifest.CreatedUTC = time.Now().UTC().Add(-48 * time.Hour)
	s2.SetChainMetadata("full", "", "raw-cbt")
	d2 := ManifestDisk{Key: 2000, Label: "Hard disk 1", CapacityBytes: int64(len(buf2)), ChangeID: "c2"}
	_, _ = s2.WriteExtent(&d2, 0, bytes.NewReader(buf2))
	s2.AddDiskRecord(d2)
	m2, _, err := s2.Commit()
	if err != nil {
		t.Fatal(err)
	}

	// Backup #3: Incremental child of m1 (newest!)
	buf3 := make([]byte, 256*1024)
	_, _ = rand.Read(buf3)
	s3, _ := r.BeginBackup("vm-a", "vm-1", "10.0.0.1", "snap-3")
	s3.manifest.CreatedUTC = time.Now().UTC().Add(1 * time.Hour)
	s3.SetChainMetadata("incremental", m1.BackupID, "raw-cbt")
	d3 := ManifestDisk{Key: 2000, Label: "Hard disk 1", CapacityBytes: int64(len(buf1)), ChangeID: "c3"}
	_, _ = s3.WriteExtent(&d3, 0, bytes.NewReader(buf3))
	s3.AddDiskRecord(d3)
	m3, _, err := s3.Commit()
	if err != nil {
		t.Fatal(err)
	}

	// Deleting m1 directly must fail because m3 depends on it.
	if err := r.DeleteBackup(m1.BackupID); err == nil {
		t.Fatal("expected DeleteBackup(m1) to fail due to dependent incremental m3")
	}

	// Retention keep-last=1: keeps m3, protects ancestor m1, deletes m2, and GC reclaims m2's chunk!
	res, err := r.ApplyRetention(RetentionPolicy{KeepLast: 1}, "vm-1", true)
	if err != nil {
		t.Fatalf("ApplyRetention failed: %v", err)
	}
	if len(res.DeletedBackupIDs) != 1 || res.DeletedBackupIDs[0] != m2.BackupID {
		t.Fatalf("expected only %s deleted, got %+v", m2.BackupID, res)
	}
	if len(res.SkippedProtected) != 1 || res.SkippedProtected[0] != m1.BackupID {
		t.Fatalf("expected %s protected as ancestor, got %+v", m1.BackupID, res)
	}
	if res.GC == nil || res.GC.DeadChunksRemoved != 1 || res.GC.BytesReclaimed == 0 {
		t.Fatalf("expected GC to reclaim m2 chunk, got %+v", res.GC)
	}

	// Verify m3 still restores cleanly after pack compaction/GC!
	outFile := filepath.Join(t.TempDir(), "restored.vmdk")
	if _, err := r.RestoreDiskToFile(m3.BackupID, 0, outFile); err != nil {
		t.Fatalf("RestoreDiskToFile after GC failed: %v", err)
	}
	got, _ := os.ReadFile(outFile)
	if !bytes.Equal(got[:len(buf3)], buf3) {
		t.Fatal("restored incremental bytes mismatch after GC")
	}
}
