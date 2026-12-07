package main

import (
	"bufio"
	"encoding/json"
	"net/http"
	"os"
	"strings"

	"github.com/devaxion/dxvault/proxy/internal/agent"
)

func (d *agentDaemon) handleFSShares(w http.ResponseWriter, r *http.Request) {
	shares, err := agent.ListShares(r.Context())
	if err != nil {
		writeJSONErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	host, _ := os.Hostname()
	writeJSON(w, http.StatusOK, map[string]any{"hostname": host, "shares": shares})
}

type fsScanReq struct {
	Path string `json:"path"`
	agent.FileMasks
}

func (d *agentDaemon) handleFSScan(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONErr(w, http.StatusMethodNotAllowed, "POST required")
		return
	}
	var req fsScanReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || strings.TrimSpace(req.Path) == "" {
		writeJSONErr(w, http.StatusBadRequest, "path is required")
		return
	}
	entries, err := agent.ScanTree(r.Context(), req.Path, req.FileMasks)
	if err != nil {
		writeJSONErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"entries": entries})
}

type fsBackupReq struct {
	Path        string                     `json:"path"`
	UseSnapshot bool                       `json:"use_snapshot"`
	ACL         bool                       `json:"acl"`
	Known       map[string]agent.KnownFile `json:"known"`
	agent.FileMasks
}

// handleFSBackup streams a change-aware tar of a share: unchanged files are header-only entries.
func (d *agentDaemon) handleFSBackup(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONErr(w, http.StatusMethodNotAllowed, "POST required")
		return
	}
	var req fsBackupReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSONErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if strings.TrimSpace(req.Path) == "" {
		writeJSONErr(w, http.StatusBadRequest, "path is required")
		return
	}
	if _, err := os.Stat(req.Path); err != nil {
		writeJSONErr(w, http.StatusBadRequest, err.Error())
		return
	}
	snap, err := agent.AcquireSnapshot(r.Context(), req.Path, req.UseSnapshot)
	if err != nil {
		writeJSONErr(w, http.StatusBadRequest, err.Error())
		return
	}
	defer func() { _ = snap.Cleanup() }()

	w.Header().Set("Content-Type", "application/x-tar")
	w.Header().Add("Trailer", "X-DXVault-Stream-Status")
	w.Header().Add("Trailer", "X-DXVault-Stream-Error")
	w.Header().Set("X-DXVault-Snapshot-Tech", snap.Tech)
	w.WriteHeader(http.StatusOK)

	ctrl := agent.NewController(r.Context())
	defer ctrl.Cancel()
	bw := bufio.NewWriterSize(w, 256*1024)
	streamErr := agent.StreamFileShare(ctrl, snap.SourcePath, agent.FileShareStreamOptions{
		Masks: req.FileMasks, Known: req.Known, ACL: req.ACL,
	}, bw)
	if streamErr == nil {
		streamErr = bw.Flush()
	}
	if streamErr != nil {
		w.Header().Set("X-DXVault-Stream-Status", "error")
		w.Header().Set("X-DXVault-Stream-Error", streamErr.Error())
		return
	}
	w.Header().Set("X-DXVault-Stream-Status", "ok")
}

// handleFSRestore extracts a restore tar into ?root= with ?conflict=overwrite|keepboth|ifolder|skip.
func (d *agentDaemon) handleFSRestore(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONErr(w, http.StatusMethodNotAllowed, "POST required")
		return
	}
	root := strings.TrimSpace(r.URL.Query().Get("root"))
	conflict := strings.TrimSpace(r.URL.Query().Get("conflict"))
	switch conflict {
	case agent.ConflictOverwrite, agent.ConflictKeepBoth, agent.ConflictIfOlder, agent.ConflictSkip:
	case "":
		conflict = agent.ConflictKeepBoth
	default:
		writeJSONErr(w, http.StatusBadRequest, "invalid conflict policy")
		return
	}
	if root == "" {
		writeJSONErr(w, http.StatusBadRequest, "root is required")
		return
	}
	rep, err := agent.ApplyRestoreTar(r.Body, root, conflict)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error(), "report": rep})
		return
	}
	writeJSON(w, http.StatusOK, rep)
}

type fsPruneReq struct {
	Root  string   `json:"root"`
	Paths []string `json:"paths"`
}

// handleFSPrune moves files created after a rollback point into a .dxvault-rollback-<date> folder.
func (d *agentDaemon) handleFSPrune(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONErr(w, http.StatusMethodNotAllowed, "POST required")
		return
	}
	var req fsPruneReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || strings.TrimSpace(req.Root) == "" {
		writeJSONErr(w, http.StatusBadRequest, "root is required")
		return
	}
	rep, err := agent.PruneFiles(req.Root, req.Paths)
	if err != nil {
		writeJSONErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, rep)
}
