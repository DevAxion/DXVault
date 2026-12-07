package repo

import (
	"bytes"
	"crypto/rand"
	"path/filepath"
	"testing"
	"time"
)

func commitTestBackup(t *testing.T, r *Repo, parent string, age time.Duration) BackupManifest {
	t.Helper()
	buf := make([]byte, 64*1024)
	_, _ = rand.Read(buf)
	s, _ := r.BeginBackup("vm-a", "vm-1", "10.0.0.1", "snap")
	s.manifest.CreatedUTC = time.Now().UTC().Add(-age)
	kind := "full"
	if parent != "" {
		kind = "incremental"
	}
	s.SetChainMetadata(kind, parent, "raw-cbt")
	d := ManifestDisk{Key: 2000, Label: "Hard disk 1", CapacityBytes: int64(len(buf))}
	if _, err := s.WriteExtent(&d, 0, bytes.NewReader(buf)); err != nil {
		t.Fatal(err)
	}
	s.AddDiskRecord(d)
	m, _, err := s.Commit()
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func TestDeleteBackupsBatchHandlesChains(t *testing.T) {
	r, err := Init(filepath.Join(t.TempDir(), "repo"), "BatchSecret!123")
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()

	full := commitTestBackup(t, r, "", 4*time.Hour)
	inc1 := commitTestBackup(t, r, full.BackupID, 3*time.Hour)
	inc2 := commitTestBackup(t, r, inc1.BackupID, 2*time.Hour)
	other := commitTestBackup(t, r, "", time.Hour)

	// Parent selected without its child: parent must survive, the rest goes.
	del, failed, err := r.DeleteBackups([]string{inc1.BackupID, other.BackupID, "nope"})
	if err != nil {
		t.Fatal(err)
	}
	if len(del) != 1 || del[0] != other.BackupID || len(failed) != 2 {
		t.Fatalf("deleted=%v failed=%v", del, failed)
	}

	// Whole chain selected in any order: children are removed first, so all succeed.
	del, failed, err = r.DeleteBackups([]string{full.BackupID, inc1.BackupID, inc2.BackupID})
	if err != nil || len(failed) != 0 || len(del) != 3 {
		t.Fatalf("deleted=%v failed=%v err=%v", del, failed, err)
	}
	if left, _ := r.ListBackups(); len(left) != 0 {
		t.Fatalf("left %d backups", len(left))
	}
}
