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
