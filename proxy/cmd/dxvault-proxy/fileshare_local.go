package main

import (
	"bufio"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/devaxion/dxvault/proxy/internal/agent"
)

// Agentless file shares: the share is an SMB/NFS folder already mounted on this host (a managed
// NAS mount). Instead of talking to an in-guest agent, the fileshare-* commands start the same
// /v1/fs/* protocol in-process on a loopback port, confined to --local-root. Backup, restore,
// rollback and prune then work exactly like with an agent, minus VSS.

// localRootFlag is registered by agentFlags; when set, newAgentConn serves the share locally.
var localRootFlag *string

type localShareServer struct {
	root  string
	token string
}

func startLocalShareAgent(root string) (*agentConn, error) {
	abs, err := filepath.Abs(strings.TrimSpace(root))
	if err != nil {
		return nil, err
	}
	st, err := os.Stat(abs)
	if err != nil {
		return nil, fmt.Errorf("SMB/NAS qovluğu əlçatan deyil (%s): %w — NAS mount-u yoxlayın", abs, err)
	}
	if !st.IsDir() {
		return nil, fmt.Errorf("%s qovluq deyil", abs)
	}
	tok := make([]byte, 24)
	if _, err := rand.Read(tok); err != nil {
		return nil, err
	}
	s := &localShareServer{root: filepath.Clean(abs), token: hex.EncodeToString(tok)}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/fs/shares", s.auth(s.handleShares))
	mux.HandleFunc("/v1/fs/scan", s.auth(s.handleScan))
	mux.HandleFunc("/v1/fs/backup", s.auth(s.handleBackup))
	mux.HandleFunc("/v1/fs/restore", s.auth(s.handleRestore))
	mux.HandleFunc("/v1/fs/prune", s.auth(s.handlePrune))
	go func() { _ = http.Serve(ln, mux) }() // lives as long as this CLI process

	return &agentConn{client: &http.Client{}, baseURL: "http://" + ln.Addr().String(), token: s.token}, nil
}

func (s *localShareServer) auth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+s.token {
			writeJSONError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		next(w, r)
	}
}

// confine resolves p and refuses anything outside the mounted share root.
func (s *localShareServer) confine(p string) (string, error) {
	p = strings.TrimSpace(p)
	if p == "" {
		return "", errors.New("path is required")
	}
	abs, err := filepath.Abs(p)
	if err != nil {
		return "", err
	}
	abs = filepath.Clean(abs)
	rel, err := filepath.Rel(s.root, abs)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return "", fmt.Errorf("%s SMB paylaşımının (%s) xaricindədir", p, s.root)
	}
	return abs, nil
}

func (s *localShareServer) handleShares(w http.ResponseWriter, _ *http.Request) {
	host, _ := os.Hostname()
	writeJSON(w, http.StatusOK, map[string]any{"hostname": host, "shares": []agent.ShareInfo{{Name: filepath.Base(s.root), Path: s.root}}})
}

func (s *localShareServer) handleScan(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Path string `json:"path"`
		agent.FileMasks
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	p, err := s.confine(req.Path)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	entries, err := agent.ScanTree(r.Context(), p, req.FileMasks)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"entries": entries})
}

func (s *localShareServer) handleBackup(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Path  string                     `json:"path"`
		ACL   bool                       `json:"acl"`
		Known map[string]agent.KnownFile `json:"known"`
		agent.FileMasks
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	p, err := s.confine(req.Path)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	if _, err := os.Stat(p); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/x-tar")
	w.Header().Add("Trailer", "X-DXVault-Stream-Status")
	w.Header().Add("Trailer", "X-DXVault-Stream-Error")
	w.Header().Set("X-DXVault-Snapshot-Tech", "smb")
	w.WriteHeader(http.StatusOK)

	ctrl := agent.NewController(r.Context())
	defer ctrl.Cancel()
	bw := bufio.NewWriterSize(w, 256*1024)
	streamErr := agent.StreamFileShare(ctrl, p, agent.FileShareStreamOptions{Masks: req.FileMasks, Known: req.Known, ACL: req.ACL}, bw)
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

func (s *localShareServer) handleRestore(w http.ResponseWriter, r *http.Request) {
	root, err := s.confine(r.URL.Query().Get("root"))
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	conflict := strings.TrimSpace(r.URL.Query().Get("conflict"))
	switch conflict {
	case agent.ConflictOverwrite, agent.ConflictKeepBoth, agent.ConflictIfOlder, agent.ConflictSkip:
	case "":
		conflict = agent.ConflictKeepBoth
	default:
		writeJSONError(w, http.StatusBadRequest, "invalid conflict policy")
		return
	}
	if err := os.MkdirAll(root, 0o755); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	rep, err := agent.ApplyRestoreTar(r.Body, root, conflict)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error(), "report": rep})
		return
	}
	writeJSON(w, http.StatusOK, rep)
}

func (s *localShareServer) handlePrune(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Root  string   `json:"root"`
		Paths []string `json:"paths"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	root, err := s.confine(req.Root)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	rep, err := agent.PruneFiles(root, req.Paths)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, rep)
}
