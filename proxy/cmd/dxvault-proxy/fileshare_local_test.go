package main

import (
	"bytes"
	"context"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/devaxion/dxvault/proxy/internal/repo"
)

func TestLocalShareAgentBacksUpIncrementallyAndStaysInRoot(t *testing.T) {
	mount := t.TempDir() // stands in for a mounted SMB share
	share := filepath.Join(mount, "milla")
	t0 := time.Now().Add(-48 * time.Hour).Truncate(time.Second)
	writeT(t, filepath.Join(share, "a.txt"), "aaa", t0)
	writeT(t, filepath.Join(share, "sub", "b.txt"), "bbbb", t0)

	a, err := startLocalShareAgent(mount)
	if err != nil {
		t.Fatal(err)
	}
	r, err := repo.Init(t.TempDir(), "pass-1234567890")
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	ctx := context.Background()
	ctrl := newJobController(ctx)
	p := fileShareParams{Path: share, Key: "fs-smb", Name: "milla"}

	m1, _, err := fileShareBackup(ctx, ctrl, r, a, p)
	if err != nil {
		t.Fatal(err)
	}
	if m1.FileShare.Files != 2 || m1.SnapshotName != "smb" {
		t.Fatalf("first: %+v snap=%q", m1.FileShare, m1.SnapshotName)
	}
	writeT(t, filepath.Join(share, "a.txt"), "changed!", t0.Add(time.Hour))
	m2, _, err := fileShareBackup(ctx, ctrl, r, a, p)
	if err != nil {
		t.Fatal(err)
	}
	if m2.FileShare.ChangedFiles != 1 || m2.FileShare.Unchanged != 1 || m2.FileShare.ReadBytes != int64(len("changed!")) {
		t.Fatalf("incremental: %+v", m2.FileShare)
	}

	// Anything outside the mounted root is refused (backup source and restore target).
	outside := t.TempDir()
	if _, _, err := fileShareBackup(ctx, ctrl, r, a, fileShareParams{Path: outside, Key: "fs-x"}); err == nil || !strings.Contains(err.Error(), "xaricindədir") {
		t.Fatalf("outside backup not refused: %v", err)
	}
	if _, err := a.do(ctx, http.MethodPost, "/v1/fs/restore?root="+outside, bytes.NewReader(nil), "application/x-tar"); err == nil {
		t.Fatal("restore outside root not refused")
	}
	if _, err := os.Stat(filepath.Join(share, "a.txt")); err != nil {
		t.Fatal(err)
	}

	// Wrong token is rejected.
	bad := &agentConn{client: a.client, baseURL: a.baseURL, token: "nope"}
	if err := bad.postJSON(ctx, "/v1/fs/scan", map[string]any{"path": share}, nil); err == nil {
		t.Fatal("bad token accepted")
	}
}
