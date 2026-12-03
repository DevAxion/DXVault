package deploy

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"

	"github.com/devaxion/dxvault/proxy/internal/driver/sshhostkey"
	"golang.org/x/crypto/ssh"
)

// AgentDeploySpec configures pushing and installing dxvault-agent silently onto a remote Linux or Windows VM over SSH.
type AgentDeploySpec struct {
	TargetOS      string // "linux" | "windows"
	Host          string
	SSHPort       int
	Username      string
	Password      string
	AgentBinPath  string
	AgentPort     int
	BearerToken   string
	UseTLS        bool
	ServiceName   string
	OnProgress    func(doneBytes, totalBytes int64, percent float64)
}

// AgentDeployResult describes the deployed silent background service endpoint.
type AgentDeployResult struct {
	Status      string `json:"status"`
	Host        string `json:"host"`
	TargetOS    string `json:"target_os"`
	Transport   string `json:"transport"`
	ServiceName string `json:"service_name"`
	AgentURL    string `json:"agent_url"`
	Token       string `json:"token"`
	Log         string `json:"log,omitempty"`
}

// Runner abstracts SSH execution & binary upload for unit testing.
type Runner interface {
	Run(ctx context.Context, cmd string) (string, error)
	UploadFile(ctx context.Context, localPath, remotePath string, isWindows bool) error
	Close() error
}

// DeployOverSSH pushes AgentBinPath to the target VM over SSH, configures firewall + TLS,
// and installs/starts a silent background service (systemd on Linux, DXVaultAgent Windows Service on Windows).
func DeployOverSSH(ctx context.Context, spec AgentDeploySpec, customRunner Runner) (AgentDeployResult, error) {
	osKind := strings.ToLower(strings.TrimSpace(spec.TargetOS))
	if osKind != "linux" && osKind != "windows" {
		return AgentDeployResult{}, fmt.Errorf("unsupported target OS %q (expected linux or windows)", spec.TargetOS)
	}
	host := strings.TrimSpace(spec.Host)
	if host == "" || strings.TrimSpace(spec.Username) == "" || strings.TrimSpace(spec.BearerToken) == "" {
		return AgentDeployResult{}, errors.New("host, username, and bearer token are required")
	}
	if _, err := os.Stat(spec.AgentBinPath); err != nil {
		return AgentDeployResult{}, fmt.Errorf("agent binary not found at %q: %w", spec.AgentBinPath, err)
	}
	sshPort := spec.SSHPort
	if sshPort <= 0 {
		sshPort = 22
	}
	agentPort := spec.AgentPort
	if agentPort <= 0 {
		agentPort = 8444
	}

	r := customRunner
	if r == nil {
		emitDeployProgress(spec.OnProgress, 0, 0, 5)
		cl, err := dialSSH(ctx, host, sshPort, spec.Username, spec.Password)
		if err != nil {
			return AgentDeployResult{}, err
		}
		r = &sshRunner{client: cl, onProgress: spec.OnProgress}
		defer r.Close()
	}

	if osKind == "linux" {
		return deployLinuxSystemd(ctx, r, spec, host, agentPort)
	}
	return deployWindowsService(ctx, r, spec, host, agentPort)
}

func emitDeployProgress(fn func(doneBytes, totalBytes int64, percent float64), done, total int64, pct float64) {
	if fn != nil {
		fn(done, total, pct)
	}
}

func deployLinuxSystemd(ctx context.Context, r Runner, spec AgentDeploySpec, host string, agentPort int) (AgentDeployResult, error) {
	svcName := strings.TrimSpace(spec.ServiceName)
	if svcName == "" {
		svcName = "dxvault-agent"
	}
	tmpBin := fmt.Sprintf("/tmp/dxvault-agent.upload.%d", time.Now().UnixNano())
	emitDeployProgress(spec.OnProgress, 0, 0, 15)
	if err := r.UploadFile(ctx, spec.AgentBinPath, tmpBin, false); err != nil {
		return AgentDeployResult{}, fmt.Errorf("upload Linux agent binary: %w", err)
	}
	emitDeployProgress(spec.OnProgress, 0, 0, 92)

	tlsFlags := ""
	scheme := "http"
	tlsSetup := ""
	if spec.UseTLS {
		scheme = "https"
		tlsSetup = `mkdir -p /opt/dxvault/certs
if [ ! -f /opt/dxvault/certs/dxvault.crt ] || [ ! -f /opt/dxvault/certs/dxvault.key ]; then
  openssl req -x509 -newkey rsa:2048 -nodes -days 1825 -keyout /opt/dxvault/certs/dxvault.key -out /opt/dxvault/certs/dxvault.crt -subj "/CN=$(hostname -f 2>/dev/null || hostname)" >/dev/null 2>&1
  chmod 600 /opt/dxvault/certs/dxvault.key
fi`
		tlsFlags = "--tls-cert /opt/dxvault/certs/dxvault.crt --tls-key /opt/dxvault/certs/dxvault.key"
	}

	script := fmt.Sprintf(`set -e
mkdir -p /opt/dxvault/bin
mv -f %s /opt/dxvault/bin/dxvault-agent
chmod 755 /opt/dxvault/bin/dxvault-agent
%s
cat > /etc/systemd/system/%s.service <<'UNIT'
[Unit]
Description=DXVault In-Guest Backup Agent
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=/opt/dxvault/bin/dxvault-agent serve --listen :%d --token %s %s
Restart=always
RestartSec=5
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
UNIT
if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q "Status: active"; then ufw allow %d/tcp >/dev/null 2>&1 || true; fi
if command -v firewall-cmd >/dev/null 2>&1 && systemctl is-active --quiet firewalld; then firewall-cmd --permanent --add-port=%d/tcp >/dev/null 2>&1 || true; firewall-cmd --reload >/dev/null 2>&1 || true; fi
systemctl daemon-reload
systemctl enable %s.service
systemctl restart %s.service
systemctl is-active %s.service
`, tmpBin, tlsSetup, svcName, agentPort, spec.BearerToken, tlsFlags, agentPort, agentPort, svcName, svcName, svcName)

	cmd := "sh -c " + shellQuote(script)
	if !strings.EqualFold(strings.TrimSpace(spec.Username), "root") && spec.Password != "" {
		cmd = fmt.Sprintf("printf '%%s\\n' %s | sudo -S -p '' sh -c %s", shellQuote(spec.Password), shellQuote(script))
	}
	out, err := r.Run(ctx, cmd)
	if err != nil {
		return AgentDeployResult{}, fmt.Errorf("install Linux systemd agent: %w (%s)", err, strings.TrimSpace(out))
	}
	emitDeployProgress(spec.OnProgress, 0, 0, 100)

	return AgentDeployResult{
		Status:      "ok",
		Host:        host,
		TargetOS:    "linux",
		Transport:   "ssh",
		ServiceName: svcName,
		AgentURL:    fmt.Sprintf("%s://%s:%d", scheme, host, agentPort),
		Token:       spec.BearerToken,
		Log:         strings.TrimSpace(out),
	}, nil
}

func deployWindowsService(ctx context.Context, r Runner, spec AgentDeploySpec, host string, agentPort int) (AgentDeployResult, error) {
	svcName := strings.TrimSpace(spec.ServiceName)
	if svcName == "" {
		svcName = "DXVaultAgent"
	}
	installDir := `C:\Program Files\DXVault\agent`
	remoteExe := installDir + `\dxvault-agent.exe`

	prepCmd := fmt.Sprintf("powershell -NoProfile -NonInteractive -EncodedCommand %s",
		encodePSCommand(fmt.Sprintf("Stop-Service -Name %s -Force -ErrorAction SilentlyContinue; New-Item -ItemType Directory -Force -Path %s | Out-Null", psQuote(svcName), psQuote(installDir))))
	if out, err := r.Run(ctx, prepCmd); err != nil {
		return AgentDeployResult{}, fmt.Errorf("create Windows agent dir: %w (%s)", err, strings.TrimSpace(out))
	}

	emitDeployProgress(spec.OnProgress, 0, 0, 15)
	if err := r.UploadFile(ctx, spec.AgentBinPath, remoteExe, true); err != nil {
		return AgentDeployResult{}, fmt.Errorf("upload Windows agent binary: %w", err)
	}
	emitDeployProgress(spec.OnProgress, 0, 0, 92)

	ps := fmt.Sprintf(`
$ErrorActionPreference = 'Stop'
$ruleName = "DXVault In-Guest Agent (%d)"
Remove-NetFirewallRule -DisplayName $ruleName -ErrorAction SilentlyContinue | Out-Null
New-NetFirewallRule -DisplayName $ruleName -Direction Inbound -Protocol TCP -LocalPort %d -Profile Any -Action Allow | Out-Null
& %s install-service --listen "0.0.0.0:%d" --token %s --service-name %s
`, agentPort, agentPort, psQuote(remoteExe), agentPort, psQuote(spec.BearerToken), psQuote(svcName))

	out, err := r.Run(ctx, "powershell -NoProfile -NonInteractive -EncodedCommand "+encodePSCommand(ps))
	if err != nil {
		return AgentDeployResult{}, fmt.Errorf("install Windows Service agent: %w (%s)", err, strings.TrimSpace(out))
	}
	emitDeployProgress(spec.OnProgress, 0, 0, 100)

	return AgentDeployResult{
		Status:      "ok",
		Host:        host,
		TargetOS:    "windows",
		Transport:   "ssh",
		ServiceName: svcName,
		AgentURL:    fmt.Sprintf("http://%s:%d", host, agentPort),
		Token:       spec.BearerToken,
		Log:         strings.TrimSpace(out),
	}, nil
}

// --- Real SSH Runner ---

type sshRunner struct {
	client     *ssh.Client
	onProgress func(doneBytes, totalBytes int64, percent float64)
}

func dialSSH(ctx context.Context, host string, port int, user, pass string) (*ssh.Client, error) {
	cfg := &ssh.ClientConfig{
		User: user,
		Auth: []ssh.AuthMethod{
			ssh.Password(pass),
			ssh.KeyboardInteractive(func(_, _ string, questions []string, _ []bool) ([]string, error) {
				ans := make([]string, len(questions))
				for i := range questions {
					ans[i] = pass
				}
				return ans, nil
			}),
		},
		HostKeyCallback: sshhostkey.Callback(""),
		Timeout:         20 * time.Second,
	}
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	conn, err := (&net.Dialer{Timeout: 20 * time.Second}).DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("SSH dial %s: %w", addr, err)
	}
	c, chans, reqs, err := ssh.NewClientConn(conn, addr, cfg)
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("SSH auth %s: %w", addr, err)
	}
	return ssh.NewClient(c, chans, reqs), nil
}

func (s *sshRunner) Run(ctx context.Context, cmd string) (string, error) {
	sess, err := s.client.NewSession()
	if err != nil {
		return "", err
	}
	defer sess.Close()
	var stdout, stderr bytes.Buffer
	sess.Stdout = &stdout
	sess.Stderr = &stderr
	done := make(chan error, 1)
	go func() { done <- sess.Run(cmd) }()
	select {
	case <-ctx.Done():
		_ = sess.Signal(ssh.SIGTERM)
		return "", ctx.Err()
	case err := <-done:
		combined := stdout.String() + "\n" + stderr.String()
		if err != nil {
			return combined, err
		}
		return combined, nil
	}
}

func (s *sshRunner) UploadFile(_ context.Context, localPath, remotePath string, isWindows bool) error {
	f, err := os.Open(localPath)
	if err != nil {
		return err
	}
	defer f.Close()
	var totalBytes int64
	if st, statErr := f.Stat(); statErr == nil {
		totalBytes = st.Size()
	}

	sess, err := s.client.NewSession()
	if err != nil {
		return err
	}
	defer sess.Close()

	var src io.Reader = &sshUploadProgressReader{src: f, total: totalBytes, onProgress: s.onProgress}
	var stdinReader io.Reader = src
	var cmd string
	if isWindows {
		pr, pw := io.Pipe()
		go func() {
			buf := make([]byte, 48*1024)
			for {
				n, rErr := src.Read(buf)
				if n > 0 {
					line := base64.StdEncoding.EncodeToString(buf[:n]) + "\n"
					if _, wErr := io.WriteString(pw, line); wErr != nil {
						_ = pw.CloseWithError(wErr)
						return
					}
				}
				if rErr == io.EOF {
					_ = pw.Close()
					return
				}
				if rErr != nil {
					_ = pw.CloseWithError(rErr)
					return
				}
			}
		}()
		stdinReader = pr
		ps := fmt.Sprintf("$in=[Console]::In;$out=[IO.File]::Create(%s);try{while(($l=$in.ReadLine()) -ne $null){if($l.Length -gt 0){$b=[Convert]::FromBase64String($l);$out.Write($b,0,$b.Length)}}}finally{$out.Dispose()}", psQuote(remotePath))
		cmd = "powershell -NoProfile -NonInteractive -EncodedCommand " + encodePSCommand(ps)
	} else {
		cmd = "cat > " + shellQuote(remotePath)
	}
	sess.Stdin = stdinReader
	var stderr bytes.Buffer
	sess.Stderr = &stderr
	if err := sess.Run(cmd); err != nil {
		return fmt.Errorf("%w: %s", err, strings.TrimSpace(stderr.String()))
	}
	return nil
}

func (s *sshRunner) Close() error { return s.client.Close() }

type sshUploadProgressReader struct {
	src        io.Reader
	done       int64
	total      int64
	lastEmit   time.Time
	onProgress func(doneBytes, totalBytes int64, percent float64)
}

func (r *sshUploadProgressReader) Read(p []byte) (int, error) {
	n, err := r.src.Read(p)
	if n > 0 && r.onProgress != nil {
		r.done += int64(n)
		if time.Since(r.lastEmit) >= 500*time.Millisecond || err == io.EOF || (r.total > 0 && r.done >= r.total) {
			r.lastEmit = time.Now()
			pct := 15.0
			if r.total > 0 {
				pct = 15.0 + (float64(r.done)/float64(r.total))*75.0
			}
			r.onProgress(r.done, r.total, pct)
		}
	}
	return n, err
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func psQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "''") + "'"
}

func encodePSCommand(script string) string {
	u16 := utf16.Encode([]rune(script))
	raw := make([]byte, len(u16)*2)
	for i, v := range u16 {
		raw[i*2] = byte(v)
		raw[i*2+1] = byte(v >> 8)
	}
	return base64.StdEncoding.EncodeToString(raw)
}

var _ = io.EOF
