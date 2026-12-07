package main

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/devaxion/dxvault/proxy/internal/agent"
	"github.com/devaxion/dxvault/proxy/internal/repo"
)

// fakeFSAgent serves the /v1/fs/* protocol with the real agent package (no VSS).
func fakeFSAgent(t *testing.T) *httptest.Server {
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/fs/scan", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Path string `json:"path"`
			agent.FileMasks
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		e, err := agent.ScanTree(r.Context(), req.Path, req.FileMasks)
		if err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"entries": e})
	})
	mux.HandleFunc("/v1/fs/backup", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Path  string                     `json:"path"`
			Known map[string]agent.KnownFile `json:"known"`
			agent.FileMasks
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		w.Header().Add("Trailer", "X-DXVault-Stream-Status")
		if err := agent.StreamFileShare(nil, req.Path, agent.FileShareStreamOptions{Masks: req.FileMasks, Known: req.Known}, w); err != nil {
			w.Header().Set("X-DXVault-Stream-Status", "error")
			return
		}
		w.Header().Set("X-DXVault-Stream-Status", "ok")
	})
	mux.HandleFunc("/v1/fs/restore", func(w http.ResponseWriter, r *http.Request) {
		rep, err := agent.ApplyRestoreTar(r.Body, r.URL.Query().Get("root"), r.URL.Query().Get("conflict"))
		if err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		_ = json.NewEncoder(w).Encode(rep)
	})
	mux.HandleFunc("/v1/fs/prune", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Root  string   `json:"root"`
			Paths []string `json:"paths"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		rep, _ := agent.PruneFiles(req.Root, req.Paths)
		_ = json.NewEncoder(w).Encode(rep)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func writeT(t *testing.T, p, content string, mt time.Time) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(p, mt, mt); err != nil {
		t.Fatal(err)
	}
}

func TestFileShareIncrementalBackupAndRestoreModes(t *testing.T) {
	share := t.TempDir()
	t0 := time.Now().Add(-48 * time.Hour).Truncate(time.Second)
	writeT(t, filepath.Join(share, "Finance", "budget.xlsx"), "budget-v1", t0)
	writeT(t, filepath.Join(share, "Finance", "report.pdf"), strings.Repeat("R", 300000), t0)
	writeT(t, filepath.Join(share, "HR", "staff.docx"), "staff-v1", t0)
	writeT(t, filepath.Join(share, "tmp", "cache.tmp"), "junk", t0)
	writeT(t, filepath.Join(share, "notes.tmp"), "junk2", t0)

	srv := fakeFSAgent(t)
	a := &agentConn{client: srv.Client(), baseURL: srv.URL, token: "x"}
	r, err := repo.Init(t.TempDir(), "pass-1234567890")
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	ctx := context.Background()
	ctrl := newJobController(ctx)
	p := fileShareParams{Path: share, Key: "fs-s1", Name: "Finance share", Masks: agent.FileMasks{Exclude: []string{"*.tmp", "tmp"}}}

	m1, _, err := fileShareBackup(ctx, ctrl, r, a, p)
	if err != nil {
		t.Fatal(err)
	}
	if m1.FileShare.Files != 3 || m1.FileShare.NewFiles != 3 {
		t.Fatalf("first backup stats: %+v", m1.FileShare)
	}
	for _, f := range m1.Files {
		if strings.Contains(f.Path, "tmp") {
			t.Fatalf("excluded file stored: %s", f.Path)
		}
	}

	// Change one file, add one, delete one.
	t1 := t0.Add(24 * time.Hour)
	writeT(t, filepath.Join(share, "Finance", "budget.xlsx"), "budget-v2-longer", t1)
	writeT(t, filepath.Join(share, "HR", "new.txt"), "brand new", t1)
	_ = os.Remove(filepath.Join(share, "HR", "staff.docx"))

	m2, _, err := fileShareBackup(ctx, ctrl, r, a, p)
	if err != nil {
		t.Fatal(err)
	}
	st := m2.FileShare
	if st.NewFiles != 1 || st.ChangedFiles != 1 || st.Unchanged != 1 || st.DeletedFiles != 1 {
		t.Fatalf("incremental stats: %+v", st)
	}
	if st.ReadBytes != int64(len("budget-v2-longer")+len("brand new")) {
		t.Fatalf("read bytes = %d, only changed files must be read", st.ReadBytes)
	}

	// Browse + versions.
	root := browseCatalog(m2.Files, "", "")
	if len(root) != 2 || root[0].Name != "Finance" || !root[0].Dir || root[0].Files != 2 {
		t.Fatalf("browse root: %+v", root)
	}
	vers := fileVersions([]repo.BackupManifest{m1, m2}, "Finance/budget.xlsx")
	if len(vers) != 2 || vers[0].State != "changed" || vers[1].State != "new" {
		t.Fatalf("versions: %+v", vers)
	}
	if v := fileVersions([]repo.BackupManifest{m1, m2}, "HR/staff.docx"); len(v) != 2 || v[0].State != "deleted" {
		t.Fatalf("deleted versions: %+v", v)
	}

	// Files & folders restore of the old budget with keep-both.
	sel := repo.SelectFiles(m1.Files, []string{"Finance/budget.xlsx"})
	rep, err := pushRestoreTar(ctx, a, r, sel, share, agent.ConflictKeepBoth)
	if err != nil || rep.Written != 1 || rep.Renamed != 1 {
		t.Fatalf("keepboth restore: %+v %v", rep, err)
	}
	if b, _ := os.ReadFile(filepath.Join(share, "Finance", "budget.xlsx")); string(b) != "budget-v2-longer" {
		t.Fatalf("keepboth must not overwrite, got %q", b)
	}
	matches, _ := filepath.Glob(filepath.Join(share, "Finance", "budget_RESTORED-*.xlsx"))
	if len(matches) != 1 {
		t.Fatalf("keepboth copy missing: %v", matches)
	}
	_ = os.Remove(matches[0])

	// Skip policy leaves existing file alone.
	if rep, _ := pushRestoreTar(ctx, a, r, sel, share, agent.ConflictSkip); rep.Skipped != 1 {
		t.Fatalf("skip: %+v", rep)
	}

	// Rollback to m1 with delete-new: budget back to v1, staff.docx back, new.txt quarantined.
	scanResp := struct {
		Entries []agent.ScanEntry `json:"entries"`
	}{}
	if err := a.postJSON(ctx, "/v1/fs/scan", map[string]any{"path": share, "exclude": p.Masks.Exclude}, &scanResp); err != nil {
		t.Fatal(err)
	}
	restore, newFiles, unchanged := rollbackPlan(m1.Files, scanResp.Entries)
	if unchanged != 1 || len(newFiles) != 1 || newFiles[0] != "HR/new.txt" {
		t.Fatalf("rollback plan: restore=%d new=%v unchanged=%d", len(restore), newFiles, unchanged)
	}
	if _, err := pushRestoreTar(ctx, a, r, restore, share, agent.ConflictOverwrite); err != nil {
		t.Fatal(err)
	}
	var prune agent.RestoreReport
	if err := a.postJSON(ctx, "/v1/fs/prune", map[string]any{"root": share, "paths": newFiles}, &prune); err != nil || prune.Moved != 1 {
		t.Fatalf("prune: %+v %v", prune, err)
	}
	if b, _ := os.ReadFile(filepath.Join(share, "Finance", "budget.xlsx")); string(b) != "budget-v1" {
		t.Fatalf("rollback budget = %q", b)
	}
	if st, err := os.Stat(filepath.Join(share, "Finance", "budget.xlsx")); err != nil || !st.ModTime().Equal(t0) {
		t.Fatalf("mtime not restored: %v", st.ModTime())
	}
	if b, _ := os.ReadFile(filepath.Join(share, "HR", "staff.docx")); string(b) != "staff-v1" {
		t.Fatalf("deleted file not restored: %q", b)
	}
	if _, err := os.Stat(filepath.Join(share, "HR", "new.txt")); !os.IsNotExist(err) {
		t.Fatalf("new file should be moved away")
	}
	if _, err := os.Stat(filepath.Join(prune.MovedTo, "HR", "new.txt")); err != nil {
		t.Fatalf("quarantined copy missing: %v", err)
	}
	// The quarantine folder must not be picked up by the next backup.
	m3, _, err := fileShareBackup(ctx, ctrl, r, a, p)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range m3.Files {
		if strings.Contains(f.Path, ".dxvault-rollback-") {
			t.Fatalf("quarantine folder backed up: %s", f.Path)
		}
	}

	// ZIP download.
	var buf bytes.Buffer
	if err := writeZip(r, repo.SelectFiles(m1.Files, []string{"Finance"}), &buf); err != nil {
		t.Fatal(err)
	}
	zr, err := zip.NewReader(bytes.NewReader(buf.Bytes()), int64(buf.Len()))
	if err != nil {
		t.Fatal(err)
	}
	names := map[string]bool{}
	for _, f := range zr.File {
		names[f.Name] = true
	}
	if !names["Finance/budget.xlsx"] || !names["Finance/report.pdf"] || names["HR/staff.docx"] {
		t.Fatalf("zip entries: %v", names)
	}

	// GC must keep chunks referenced only by file catalogs.
	if _, err := r.GC(); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := r.ReadFileTo(repo.SelectFiles(m1.Files, []string{"Finance/report.pdf"})[0], &out); err != nil || out.Len() != 300000 {
		t.Fatalf("after GC: %v len=%d", err, out.Len())
	}
	vr, err := r.Verify(true, nil)
	if err != nil || !vr.OK {
		t.Fatalf("verify: %+v %v", vr, err)
	}
}

func TestSafeJoinRejectsTraversal(t *testing.T) {
	root := t.TempDir()
	rep, err := agent.PruneFiles(root, []string{"../outside.txt", "C:/x"})
	if err != nil || rep.Moved != 0 || len(rep.Errors) != 2 {
		t.Fatalf("traversal not rejected: %+v %v", rep, err)
	}
}
