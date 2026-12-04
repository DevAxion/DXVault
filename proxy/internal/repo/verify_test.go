package repo

import (
	"bytes"
	"crypto/rand"
	"os"
	"path/filepath"
	"testing"
)

func TestVerifyDetectsCorruptPack(t *testing.T) {
	dir := t.TempDir()
	r, err := Init(dir, "VerifySecret!1")
	if err != nil {
		t.Fatal(err)
	}
	data := make([]byte, 3<<20)
	_, _ = rand.Read(data)
	s, err := r.BeginBackup("vm1", "vm-1", "esxi", "snap")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.WriteDisk(0, "disk0", "disk0.vmdk", int64(len(data)), bytes.NewReader(data)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.Commit(); err != nil {
		t.Fatal(err)
	}

	res, err := r.Verify(true, nil)
	if err != nil || !res.OK || res.ChunksChecked == 0 || res.BytesVerified != int64(len(data)) {
		t.Fatalf("clean repo should verify: %+v err=%v", res, err)
	}

	packs, _ := filepath.Glob(filepath.Join(dir, "packs", "*.dxp"))
	if len(packs) == 0 {
		t.Fatal("no packs")
	}
	_ = os.Chmod(packs[0], 0o644)
	b, _ := os.ReadFile(packs[0])
	b[len(b)/2] ^= 0xFF
	if err := os.WriteFile(packs[0], b, 0o644); err != nil {
		t.Fatal(err)
	}

	quick, _ := r.Verify(false, nil)
	if !quick.OK {
		t.Fatalf("quick mode does not read data and should pass: %+v", quick)
	}
	full, _ := r.Verify(true, nil)
	if full.OK || full.CorruptChunks == 0 || len(full.Errors) == 0 {
		t.Fatalf("full verify must detect corruption: %+v", full)
	}
}
