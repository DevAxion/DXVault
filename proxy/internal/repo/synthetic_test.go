package repo

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestCreateSyntheticFullMergesChainAndLetsGFSPrune(t *testing.T) {
	r, err := Init(t.TempDir(), "synth-pass")
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()

	// Base Full: 256 KiB of 'A'
	base := bytes.Repeat([]byte("A"), 256*1024)
	s1, err := r.BeginBackup("TINDA-TEST", "vm-4894", "vc01", "snap-1")
	if err != nil {
		t.Fatal(err)
	}
	s1.SetChainMetadata("full", "", "raw-cbt")
	s1.SetVMHardwareMetadata("windows2019srv_64Guest", "efi", "lsisas1068")
	d1 := ManifestDisk{Key: 2000, Label: "Hard disk 1", FileName: "disk.vmdk", CapacityBytes: int64(len(base)), ChangeID: "cbt-1"}
	if _, err := s1.WriteExtent(&d1, 0, bytes.NewReader(base)); err != nil {
		t.Fatal(err)
	}
	s1.AddDiskRecord(d1)
	m1, _, err := s1.Commit()
	if err != nil {
		t.Fatal(err)
	}

	// Incremental 1: patch offset 4096 with 8192 bytes of 'B'
	patch1 := bytes.Repeat([]byte("B"), 8192)
	s2, _ := r.BeginBackup("TINDA-TEST", "vm-4894", "vc01", "snap-2")
	s2.SetChainMetadata("incremental", m1.BackupID, "raw-cbt")
	d2 := ManifestDisk{Key: 2000, Label: "Hard disk 1", FileName: "disk.vmdk", CapacityBytes: int64(len(base)), ChangeID: "cbt-2"}
	if _, err := s2.WriteExtent(&d2, 4096, bytes.NewReader(patch1)); err != nil {
		t.Fatal(err)
	}
	s2.AddDiskRecord(d2)
	m2, _, err := s2.Commit()
	if err != nil {
		t.Fatal(err)
	}

	// Incremental 2: patch offset 100000 with 4096 bytes of 'C'
	patch2 := bytes.Repeat([]byte("C"), 4096)
	s3, _ := r.BeginBackup("TINDA-TEST", "vm-4894", "vc01", "snap-3")
	s3.SetChainMetadata("incremental", m2.BackupID, "raw-cbt")
	d3 := ManifestDisk{Key: 2000, Label: "Hard disk 1", FileName: "disk.vmdk", CapacityBytes: int64(len(base)), ChangeID: "cbt-3"}
	if _, err := s3.WriteExtent(&d3, 100000, bytes.NewReader(patch2)); err != nil {
		t.Fatal(err)
	}
	s3.AddDiskRecord(d3)
	m3, _, err := s3.Commit()
	if err != nil {
		t.Fatal(err)
	}

	synth, _, err := r.CreateSyntheticFull(m3.BackupID)
	if err != nil {
		t.Fatalf("CreateSyntheticFull failed: %v", err)
	}
	if synth.BackupType != "full" || synth.ParentBackupID != "" {
		t.Fatalf("expected standalone full, got type=%s parent=%s", synth.BackupType, synth.ParentBackupID)
	}
	if synth.Controller != "lsisas1068" || synth.Firmware != "efi" || synth.GuestID != "windows2019srv_64Guest" {
		t.Fatalf("expected hardware metadata preserved, got ctrl=%s fw=%s gid=%s", synth.Controller, synth.Firmware, synth.GuestID)
	}
	if len(synth.Disks) != 1 || synth.Disks[0].ChangeID != "cbt-3" {
		t.Fatalf("expected ChangeID cbt-3 preserved, got %+v", synth.Disks)
	}

	// Apply KeepLast=1 retention: because synth has ParentBackupID="", m1/m2/m3 should ALL be deleted cleanly!
	ret, err := r.ApplyRetention(RetentionPolicy{KeepLast: 1}, "vm-4894", true)
	if err != nil {
		t.Fatalf("ApplyRetention failed: %v", err)
	}
	if len(ret.DeletedBackupIDs) != 3 {
		t.Fatalf("expected all 3 old backups deleted after synthetic full, got deleted=%v kept=%v", ret.DeletedBackupIDs, ret.KeptBackupIDs)
	}

	// Restore synthesized full after GC and verify exact byte-for-byte contents!
	out := filepath.Join(t.TempDir(), "restored.raw")
	if _, err := r.RestoreDiskToFile(synth.BackupID, 0, out); err != nil {
		t.Fatalf("RestoreDiskToFile after synth+GC: %v", err)
	}
	got, _ := os.ReadFile(out)
	want := append([]byte(nil), base...)
	copy(want[4096:], patch1)
	copy(want[100000:], patch2)
	if !bytes.Equal(got, want) {
		t.Fatalf("restored synthetic full bytes mismatch (len got=%d want=%d)", len(got), len(want))
	}
}
