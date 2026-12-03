package deploy

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

type mockDeployRunner struct {
	mu       sync.Mutex
	cmds     []string
	uploads  map[string]string
}

func (m *mockDeployRunner) Run(_ context.Context, cmd string) (string, error) {
	m.mu.Lock()
	m.cmds = append(m.cmds, cmd)
	m.mu.Unlock()
	return "active\n", nil
}

func (m *mockDeployRunner) UploadFile(_ context.Context, localPath, remotePath string, _ bool) error {
	m.mu.Lock()
	m.uploads[remotePath] = localPath
	m.mu.Unlock()
	return nil
}

func (m *mockDeployRunner) Close() error { return nil }

func TestDeployOverSSH_LinuxSystemdAndWindowsService(t *testing.T) {
	dir := t.TempDir()
	linBin := filepath.Join(dir, "dxvault-agent-linux")
	winBin := filepath.Join(dir, "dxvault-agent.exe")
	_ = os.WriteFile(linBin, []byte("ELF"), 0o755)
	_ = os.WriteFile(winBin, []byte("MZ"), 0o755)

	// 1. Linux non-root sudo systemd + TLS deployment
	mrLin := &mockDeployRunner{uploads: map[string]string{}}
	resLin, err := DeployOverSSH(context.Background(), AgentDeploySpec{
		TargetOS:     "linux",
		Host:         "10.20.30.40",
		SSHPort:      22,
		Username:     "ubuntu",
		Password:     "sudopw",
		AgentBinPath: linBin,
		AgentPort:    8444,
		BearerToken:  "tok-linux",
		UseTLS:       true,
	}, mrLin)
	if err != nil {
		t.Fatalf("DeployOverSSH linux failed: %v", err)
	}
	if resLin.AgentURL != "https://10.20.30.40:8444" || resLin.ServiceName != "dxvault-agent" {
		t.Fatalf("unexpected linux result: %+v", resLin)
	}
	if len(mrLin.cmds) == 0 || !strings.Contains(mrLin.cmds[0], "sudo -S") || !strings.Contains(mrLin.cmds[0], "systemctl enable --now dxvault-agent.service") {
		t.Fatalf("expected sudo systemd unit script, got: %v", mrLin.cmds)
	}

	// 2. Windows native service SSH deployment
	mrWin := &mockDeployRunner{uploads: map[string]string{}}
	resWin, err := DeployOverSSH(context.Background(), AgentDeploySpec{
		TargetOS:     "windows",
		Host:         "10.20.30.50",
		SSHPort:      22,
		Username:     "Administrator",
		Password:     "winpw",
		AgentBinPath: winBin,
		AgentPort:    8444,
		BearerToken:  "tok-win",
	}, mrWin)
	if err != nil {
		t.Fatalf("DeployOverSSH windows failed: %v", err)
	}
	if resWin.AgentURL != "http://10.20.30.50:8444" || resWin.ServiceName != "DXVaultAgent" {
		t.Fatalf("unexpected windows result: %+v", resWin)
	}
	if mrWin.uploads[`C:\Program Files\DXVault\agent\dxvault-agent.exe`] != winBin {
		t.Fatalf("expected Windows agent binary upload, got: %+v", mrWin.uploads)
	}
}
