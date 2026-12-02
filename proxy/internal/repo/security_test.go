package repo

import (
	"bytes"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestRansomwareEntropyAlertAndImmutableLock(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "secrepo")
	t.Cleanup(func() {
		_ = filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
			if err != nil {
				return nil
			}
			if d.IsDir() {
				_ = os.Chmod(p, 0o750)
			} else {
				_ = os.Chmod(p, 0o640)
			}
			return nil
		})
	})
	r, err := Init(dir, "SecTest!123")
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()

	// 1. Healthy compressible backup -> EntropyAlert must be false.
	healthy := bytes.Repeat([]byte("Normal OS & SQL logs data\n"), 120*1024) // ~3 MiB
	s1, _ := r.BeginBackup("vm-sec", "vm-10", "10.0.0.1", "snap-1")
	if _, err := s1.WriteDisk(2000, "Hard disk 1", "[ds] vm/vm.vmdk", int64(len(healthy)), bytes.NewReader(healthy)); err != nil {
		t.Fatal(err)
	}
	m1, st1, err := s1.Commit()
	if err != nil {
		t.Fatal(err)
	}
	if st1.EntropyAlert {
		t.Fatalf("did not expect EntropyAlert on healthy compressible data: %+v", st1)
	}

	// Lock healthy backup for 7 days (Immutable WORM).
	locked, err := r.LockBackup(m1.BackupID, time.Now().UTC().Add(7*24*time.Hour))
	if err != nil {
		t.Fatalf("LockBackup failed: %v", err)
	}
	if locked.LockedUntilUTC == nil {
		t.Fatal("expected LockedUntilUTC to be set")
	}

	// Manual DeleteBackup on locked backup must fail with ErrBackupLocked.
	if err := r.DeleteBackup(m1.BackupID); !errors.Is(err, ErrBackupLocked) {
		t.Fatalf("expected ErrBackupLocked, got %v", err)
	}

	// 2. Simulated ransomware-encrypted backup (3 MiB pure random high-entropy data).
	encryptedNoise := make([]byte, 3*1024*1024)
	_, _ = rand.Read(encryptedNoise)
	s2, _ := r.BeginBackup("vm-sec", "vm-10", "10.0.0.1", "snap-2")
	s2.manifest.CreatedUTC = time.Now().UTC().Add(time.Hour)
	if _, err := s2.WriteDisk(2000, "Hard disk 1", "[ds] vm/vm.vmdk", int64(len(encryptedNoise)), bytes.NewReader(encryptedNoise)); err != nil {
		t.Fatal(err)
	}
	m2, st2, err := s2.Commit()
	if err != nil {
		t.Fatal(err)
	}
	if !st2.EntropyAlert || st2.EntropyScore < 7.90 {
		t.Fatalf("expected EntropyAlert=true and EntropyScore>=7.90, got %+v", st2)
	}

	// Retention keep-last=1 (would normally keep only m2 and delete m1) MUST keep locked m1!
	retRes, err := r.ApplyRetention(RetentionPolicy{KeepLast: 1}, "vm-10", false)
	if err != nil {
		t.Fatal(err)
	}
	for _, delID := range retRes.DeletedBackupIDs {
		if delID == m1.BackupID {
			t.Fatalf("retention deleted immutable locked backup %s!", m1.BackupID)
		}
	}
	if _, err := r.FindBackup(m2.BackupID); err != nil {
		t.Fatal(err)
	}
}
