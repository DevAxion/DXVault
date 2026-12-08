package repo

import (
	"bytes"
	"math/rand"
	"os"
	"path/filepath"
	"testing"
)

// Parallel sealing must keep the repository byte-exact: in-session dedup, many pack
// rotations, full verify (decrypt every chunk) and a restore identical to the source.
func TestParallelSealKeepsRepositoryExact(t *testing.T) {
	r, err := Init(t.TempDir(), "pass-1234567890")
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	r.cfg.PackTargetBytes = 3 << 20 // force many pack rotations

	rnd := rand.New(rand.NewSource(42))
	block := make([]byte, 6<<20)
	rnd.Read(block[:3<<20]) // half random, half zeros (compressible)
	src := append(append([]byte(nil), block...), block...) // second half repeats the first: dedup inside the session

	s, err := r.BeginBackup("vm", "vm-1", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.WriteDisk(0, "d0", "d0", int64(len(src)), bytes.NewReader(src)); err != nil {
		t.Fatal(err)
	}
	m, st, err := s.Commit()
	if err != nil {
		t.Fatal(err)
	}
	if st.DedupedChunks == 0 || st.UniqueChunks == 0 || st.UniqueChunks+st.DedupedChunks != st.TotalChunks {
		t.Fatalf("dedup stats: %+v", st)
	}
	packs, _ := filepath.Glob(filepath.Join(r.root, "packs", "*.dxp"))
	if len(packs) < 2 {
		t.Fatalf("expected several packs, got %d", len(packs))
	}

	v, err := r.Verify(true, nil)
	if err != nil || !v.OK || v.CorruptChunks != 0 || v.MissingChunks != 0 {
		t.Fatalf("verify: %+v %v", v, err)
	}
	out := filepath.Join(t.TempDir(), "restored.img")
	if _, err := r.RestoreDiskToFile(m.BackupID, 0, out); err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(out)
	if !bytes.Equal(got, src) {
		t.Fatal("restored data differs from source")
	}

	// A second backup of the same data stores nothing new.
	s2, _ := r.BeginBackup("vm", "vm-1", "", "")
	if _, err := s2.WriteDisk(0, "d0", "d0", int64(len(src)), bytes.NewReader(src)); err != nil {
		t.Fatal(err)
	}
	if _, st2, err := s2.Commit(); err != nil || st2.UniqueChunks != 0 || st2.StoredBytes != 0 {
		t.Fatalf("second backup: %+v %v", st2, err)
	}
}

func TestAbortedSessionLeavesNoTempPack(t *testing.T) {
	r, err := Init(t.TempDir(), "pass-1234567890")
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	s, _ := r.BeginBackup("vm", "vm-1", "", "")
	data := make([]byte, 5<<20)
	rand.New(rand.NewSource(1)).Read(data)
	if _, err := s.WriteDisk(0, "d0", "d0", int64(len(data)), bytes.NewReader(data)); err != nil {
		t.Fatal(err)
	}
	s.Abort()
	tmp, _ := filepath.Glob(filepath.Join(r.root, "packs", "*.tmp"))
	if len(tmp) != 0 {
		t.Fatalf("temp packs left: %v", tmp)
	}
}
