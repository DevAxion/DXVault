package main

import (
	"bufio"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/devaxion/dxvault/proxy/internal/agent"
	"github.com/devaxion/dxvault/proxy/internal/repo"
)

func TestAgentStreamBackupAndRestoreRoundTrip(t *testing.T) {
	srcDir := t.TempDir()
	restoreDir := t.TempDir()
	repoDir := filepath.Join(t.TempDir(), "vault")

	if err := os.MkdirAll(filepath.Join(srcDir, "nested"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(srcDir, "ignored"), 0o750); err != nil {
		t.Fatal(err)
	}
	wantPayload := []byte("dxvault in-guest streamed backup payload 1234567890")
	if err := os.WriteFile(filepath.Join(srcDir, "nested", "hello.txt"), wantPayload, 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "ignored", "skip.txt"), []byte("do not restore"), 0o640); err != nil {
		t.Fatal(err)
	}

	const token = "secret-test-token"
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/health", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+token {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_ = json.NewEncoder(w).Encode(agentHealthInfo{
			Status:       "ok",
			Hostname:     "ANT01-TEST",
			SnapshotTech: "mock-vss",
		})
	})
	mux.HandleFunc("/v1/backup/stream", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+token {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Add("Trailer", "X-DXVault-Stream-Status")
		w.Header().Add("Trailer", "X-DXVault-Stream-Error")
		w.Header().Set("X-DXVault-Disk-Format", "agent-tar")
		w.Header().Set("X-DXVault-File-Name", srcDir)
		w.Header().Set("X-DXVault-Label", "test-dir")
		w.Header().Set("X-DXVault-Estimated-Bytes", strconv.FormatInt(agent.EstimateTreeSize(r.Context(), srcDir), 10))
		w.WriteHeader(http.StatusOK)

		bw := bufio.NewWriterSize(w, 64*1024)
		ctrl := agent.NewController(r.Context())
		defer ctrl.Cancel()
		err := agent.StreamDirectoryAsTar(ctrl, srcDir, bw)
		if err == nil {
			err = bw.Flush()
		}
		if err != nil {
			w.Header().Set("X-DXVault-Stream-Status", "error")
			w.Header().Set("X-DXVault-Stream-Error", err.Error())
			return
		}
		w.Header().Set("X-DXVault-Stream-Status", "ok")
	})
	mux.HandleFunc("/v1/restore/stream", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+token {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		out := r.URL.Query().Get("out_dir")
		if err := agent.ExtractTarReader(r.Body, out); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"status": "ok", "out_dir": out})
	})

	srv := httptest.NewServer(mux)
	defer srv.Close()

	rp, err := repo.Init(repoDir, "Passphrase!1")
	if err != nil {
		t.Fatalf("repo.Init: %v", err)
	}
	defer rp.Close()

	ctrl := newJobController(context.Background())
	defer ctrl.cancel()

	manifest, stats, err := streamBackupFromAgent(context.Background(), srv.Client(), ctrl, rp, srv.URL, token, agentBackupParams{
		Scope:       "path",
		SourcePath:  srcDir,
		UseSnapshot: false,
	})
	if err != nil {
		t.Fatalf("streamBackupFromAgent: %v", err)
	}
	if manifest.VMName != "ANT01-TEST" || manifest.DiskFormat != "agent-tar" || stats.RawBytes == 0 {
		t.Fatalf("unexpected manifest/stats: %+v %+v", manifest, stats)
	}

	if _, _, err := streamRestoreToAgent(context.Background(), srv.Client(), ctrl, rp, srv.URL, token, manifest.BackupID, restoreDir, -1, nil); err != nil {
		t.Fatalf("streamRestoreToAgent: %v", err)
	}

	got, err := os.ReadFile(filepath.Join(restoreDir, "nested", "hello.txt"))
	if err != nil {
		t.Fatalf("read restored file: %v", err)
	}
	if string(got) != string(wantPayload) {
		t.Fatalf("restored payload mismatch: got %q, want %q", got, wantPayload)
	}

	selectiveDir := t.TempDir()
	if _, _, err := streamRestoreToAgent(context.Background(), srv.Client(), ctrl, rp, srv.URL, token, manifest.BackupID, selectiveDir, 0, []string{"nested"}); err != nil {
		t.Fatalf("selective streamRestoreToAgent: %v", err)
	}
	if _, err := os.Stat(filepath.Join(selectiveDir, "nested", "hello.txt")); err != nil {
		t.Fatalf("expected selected nested/hello.txt: %v", err)
	}
	if _, err := os.Stat(filepath.Join(selectiveDir, "ignored", "skip.txt")); !os.IsNotExist(err) {
		t.Fatalf("did not expect ignored/skip.txt to be restored, err=%v", err)
	}
}
