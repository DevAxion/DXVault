package deploy

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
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
	if len(mrLin.cmds) == 0 || !strings.Contains(mrLin.cmds[0], "sudo -S") || !strings.Contains(mrLin.cmds[0], "systemctl restart dxvault-agent.service") {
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

func TestDeployOverWinRM_NTLMChallengeAndDeploy(t *testing.T) {
	dir := t.TempDir()
	winBin := filepath.Join(dir, "dxvault-agent.exe")
	_ = os.WriteFile(winBin, []byte("MZ-WIN-BINARY"), 0o755)

	type2 := make([]byte, 48)
	copy(type2[0:8], "NTLMSSP\x00")
	binary.LittleEndian.PutUint32(type2[8:12], 2)
	binary.LittleEndian.PutUint32(type2[20:24], 0x00088205)
	copy(type2[24:32], []byte{1, 2, 3, 4, 5, 6, 7, 8})
	chalHdr := "NTLM " + base64.StdEncoding.EncodeToString(type2)

	var seenType3, seenCreate, seenCmd, seenDelete bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		if strings.HasPrefix(auth, "NTLM ") {
			raw, _ := base64.StdEncoding.DecodeString(strings.TrimPrefix(auth, "NTLM "))
			if len(raw) >= 12 && binary.LittleEndian.Uint32(raw[8:12]) == 1 {
				w.Header().Set("WWW-Authenticate", chalHdr)
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			if len(raw) >= 12 && binary.LittleEndian.Uint32(raw[8:12]) == 3 {
				seenType3 = true
			}
		} else {
			w.Header().Set("WWW-Authenticate", "Negotiate, NTLM")
			w.WriteHeader(http.StatusUnauthorized)
			return
		}

		bodyBytes, _ := io.ReadAll(r.Body)
		body := string(bodyBytes)
		w.Header().Set("Content-Type", "application/soap+xml;charset=UTF-8")
		switch {
		case strings.Contains(body, "transfer/Create"):
			seenCreate = true
			_, _ = io.WriteString(w, `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"><s:Body><rsp:Shell xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell"><rsp:ShellId>shell-123</rsp:ShellId></rsp:Shell></s:Body></s:Envelope>`)
		case strings.Contains(body, "windows/shell/Command"):
			seenCmd = true
			_, _ = io.WriteString(w, `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"><s:Body><rsp:CommandResponse xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell"><rsp:CommandId>cmd-456</rsp:CommandId></rsp:CommandResponse></s:Body></s:Envelope>`)
		case strings.Contains(body, "windows/shell/Receive"):
			outB64 := base64.StdEncoding.EncodeToString([]byte("SERVICE_RUNNING\n"))
			_, _ = io.WriteString(w, `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"><s:Body><rsp:ReceiveResponse xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell"><rsp:Stream Name="stdout" CommandId="cmd-456">`+outB64+`</rsp:Stream><rsp:CommandState CommandId="cmd-456" State="http://schemas.microsoft.com/wbem/wsman/1/windows/shell/CommandState/Done"><rsp:ExitCode>0</rsp:ExitCode></rsp:CommandState></rsp:ReceiveResponse></s:Body></s:Envelope>`)
		case strings.Contains(body, "transfer/Delete"):
			seenDelete = true
			_, _ = io.WriteString(w, `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"><s:Body/></s:Envelope>`)
		default:
			_, _ = io.WriteString(w, `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"><s:Body/></s:Envelope>`)
		}
	}))
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	port, _ := strconv.Atoi(u.Port())

	res, err := DeployOverWinRM(context.Background(), AgentDeploySpec{
		TargetOS:     "windows",
		Host:         u.Hostname(),
		SSHPort:      port,
		Username:     `WORKGROUP\Administrator`,
		Password:     "Secret123!",
		AgentBinPath: winBin,
		AgentPort:    8444,
		BearerToken:  "tok-winrm",
	})
	if err != nil {
		t.Fatalf("DeployOverWinRM failed: %v", err)
	}
	if !seenType3 || !seenCreate || !seenCmd || !seenDelete {
		t.Fatalf("expected NTLM Type3 + Create + Cmd + Delete, got t3=%v create=%v cmd=%v del=%v", seenType3, seenCreate, seenCmd, seenDelete)
	}
	if res.Transport != "winrm" || res.ServiceName != "DXVaultAgent" {
		t.Fatalf("unexpected winrm result: %+v", res)
	}
}
