package sshdriver

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/devaxion/dxvault/proxy/internal/driver/sshhostkey"
	"golang.org/x/crypto/ssh"
)

// VMRecord holds a parsed entry from `vim-cmd vmsvc/getallvms`.
type VMRecord struct {
	Vmid    string
	Name    string
	VMXPath string
}

// Driver implements Free ESXi snapshot and disk streaming over SSH + vim-cmd.
type Driver struct {
	client *ssh.Client
	host   string
}

// New creates a new SSH driver instance.
func New() *Driver {
	return &Driver{}
}

// Connect establishes an SSH connection to an ESXi host using password and keyboard-interactive auth.
func (d *Driver) Connect(ctx context.Context, endpoint string, port int, user, password string) error {
	host := extractHost(endpoint)
	if host == "" {
		return errors.New("ssh host is empty")
	}
	if port <= 0 {
		port = 22
	}

	cfg := &ssh.ClientConfig{
		User: user,
		Auth: []ssh.AuthMethod{
			ssh.Password(password),
			ssh.KeyboardInteractive(func(_, _ string, questions []string, _ []bool) ([]string, error) {
				answers := make([]string, len(questions))
				for i := range questions {
					answers[i] = password
				}
				return answers, nil
			}),
		},
		HostKeyCallback: sshhostkey.Callback(""),
		Timeout:         20 * time.Second,
	}

	addr := net.JoinHostPort(host, strconv.Itoa(port))
	dialer := &net.Dialer{Timeout: 20 * time.Second}
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return fmt.Errorf("ssh dial %s: %w", addr, err)
	}

	c, chans, reqs, err := ssh.NewClientConn(conn, addr, cfg)
	if err != nil {
		_ = conn.Close()
		return fmt.Errorf("ssh handshake %s: %w", addr, err)
	}
	d.client = ssh.NewClient(c, chans, reqs)
	d.host = host
	return nil
}

// Close closes the underlying SSH connection.
func (d *Driver) Close() error {
	if d.client == nil {
		return nil
	}
	return d.client.Close()
}

func (d *Driver) runCmd(ctx context.Context, cmd string) (string, error) {
	if d.client == nil {
		return "", errors.New("ssh driver is not connected")
	}
	sess, err := d.client.NewSession()
	if err != nil {
		return "", fmt.Errorf("new ssh session: %w", err)
	}
	defer sess.Close()

	var stdout, stderr bytes.Buffer
	sess.Stdout = &stdout
	sess.Stderr = &stderr

	done := make(chan error, 1)
	go func() {
		done <- sess.Run(cmd)
	}()

	select {
	case <-ctx.Done():
		_ = sess.Signal(ssh.SIGKILL)
		return stdout.String(), ctx.Err()
	case err := <-done:
		if err != nil {
			msg := strings.TrimSpace(stderr.String())
			if msg == "" {
				msg = strings.TrimSpace(stdout.String())
			}
			return stdout.String(), fmt.Errorf("ssh command %q failed (%v): %s", cmd, err, msg)
		}
		return stdout.String(), nil
	}
}

// ResolveVMID finds the ESXi Vmid by MoRef or VM Name using `vim-cmd vmsvc/getallvms`.
func (d *Driver) ResolveVMID(ctx context.Context, vmIdent string) (VMRecord, error) {
	out, err := d.runCmd(ctx, "vim-cmd vmsvc/getallvms")
	if err != nil {
		return VMRecord{}, err
	}
	vms := ParseAllVMs(out)
	target := strings.TrimSpace(vmIdent)
	for _, vm := range vms {
		if vm.Vmid == target || strings.EqualFold(vm.Name, target) {
			return vm, nil
		}
	}
	return VMRecord{}, fmt.Errorf("VM %q not found via vim-cmd", vmIdent)
}

// CreateSnapshot creates a snapshot via `vim-cmd vmsvc/snapshot.create` and returns its Snapshot Id.
func (d *Driver) CreateSnapshot(ctx context.Context, vmid, name string, quiesce bool) (string, error) {
	beforeOut, err := d.runCmd(ctx, fmt.Sprintf("vim-cmd vmsvc/snapshot.get %s", shellQuote(vmid)))
	if err != nil {
		return "", err
	}
	beforeIDs := ParseSnapshotIDs(beforeOut)

	qFlag := "0"
	if quiesce {
		qFlag = "1"
	}
	cmd := fmt.Sprintf("vim-cmd vmsvc/snapshot.create %s %s %s 0 %s",
		shellQuote(vmid), shellQuote(name), shellQuote("DXVault SSH backup snapshot"), qFlag)
	if _, err := d.runCmd(ctx, cmd); err != nil {
		return "", err
	}

	afterOut, err := d.runCmd(ctx, fmt.Sprintf("vim-cmd vmsvc/snapshot.get %s", shellQuote(vmid)))
	if err != nil {
		return "", err
	}
	afterIDs := ParseSnapshotIDs(afterOut)
	for _, id := range afterIDs {
		if !containsString(beforeIDs, id) {
			return id, nil
		}
	}
	if len(afterIDs) > 0 {
		return afterIDs[len(afterIDs)-1], nil
	}
	return "", errors.New("snapshot created but could not determine Snapshot Id")
}

// DeleteSnapshot removes a specific snapshot via `vim-cmd vmsvc/snapshot.remove`.
func (d *Driver) DeleteSnapshot(ctx context.Context, vmid, snapshotID string) error {
	cmd := fmt.Sprintf("vim-cmd vmsvc/snapshot.remove %s %s 0",
		shellQuote(vmid), shellQuote(snapshotID))
	_, err := d.runCmd(ctx, cmd)
	return err
}

// OpenDiskStream streams a datastore file over SSH (`cat` / `dd`) when HTTPS download is unavailable.
func (d *Driver) OpenDiskStream(ctx context.Context, dsName, relPath string) (io.ReadCloser, error) {
	if d.client == nil {
		return nil, errors.New("ssh driver is not connected")
	}
	fullPath := fmt.Sprintf("/vmfs/volumes/%s/%s", dsName, strings.TrimPrefix(relPath, "/"))

	sess, err := d.client.NewSession()
	if err != nil {
		return nil, err
	}
	stdout, err := sess.StdoutPipe()
	if err != nil {
		_ = sess.Close()
		return nil, err
	}
	var stderr bytes.Buffer
	sess.Stderr = &stderr

	cmd := fmt.Sprintf("dd if=%s bs=1048576 status=none", shellQuote(fullPath))
	if err := sess.Start(cmd); err != nil {
		// Fallback to cat if busybox dd doesn't support status=none on older ESXi
		_ = sess.Close()
		sess, err = d.client.NewSession()
		if err != nil {
			return nil, err
		}
		stdout, err = sess.StdoutPipe()
		if err != nil {
			_ = sess.Close()
			return nil, err
		}
		sess.Stderr = &stderr
		if err := sess.Start("cat " + shellQuote(fullPath)); err != nil {
			_ = sess.Close()
			return nil, err
		}
	}

	return &sshStreamCloser{
		ctx:    ctx,
		sess:   sess,
		stdout: stdout,
		stderr: &stderr,
	}, nil
}

type sshStreamCloser struct {
	ctx    context.Context
	sess   *ssh.Session
	stdout io.Reader
	stderr *bytes.Buffer
}

func (s *sshStreamCloser) Read(p []byte) (int, error) {
	if err := s.ctx.Err(); err != nil {
		return 0, err
	}
	return s.stdout.Read(p)
}

func (s *sshStreamCloser) Close() error {
	_ = s.sess.Signal(ssh.SIGKILL)
	err := s.sess.Wait()
	_ = s.sess.Close()
	if err != nil && s.ctx.Err() == nil && s.stderr.Len() > 0 {
		return fmt.Errorf("ssh stream error: %s", strings.TrimSpace(s.stderr.String()))
	}
	return nil
}

var vmLineRegex = regexp.MustCompile(`^(\d+)\s+(.+?)\s+(\[[^\]]+\]\s+.+?\.vmx)\s+`)
var snapIDRegex = regexp.MustCompile(`--Snapshot Id\s*:\s*(\d+)`)

// ParseAllVMs parses output of `vim-cmd vmsvc/getallvms`.
func ParseAllVMs(output string) []VMRecord {
	var out []VMRecord
	sc := bufio.NewScanner(strings.NewReader(output))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "Vmid") {
			continue
		}
		m := vmLineRegex.FindStringSubmatch(line)
		if len(m) == 4 {
			out = append(out, VMRecord{
				Vmid:    m[1],
				Name:    strings.TrimSpace(m[2]),
				VMXPath: strings.TrimSpace(m[3]),
			})
		}
	}
	return out
}

// ParseSnapshotIDs extracts ordered Snapshot Id numbers from `vim-cmd vmsvc/snapshot.get`.
func ParseSnapshotIDs(output string) []string {
	matches := snapIDRegex.FindAllStringSubmatch(output, -1)
	out := make([]string, 0, len(matches))
	for _, m := range matches {
		if len(m) == 2 {
			out = append(out, m[1])
		}
	}
	return out
}

func extractHost(endpoint string) string {
	s := strings.TrimSpace(endpoint)
	if strings.Contains(s, "://") {
		if u, err := url.Parse(s); err == nil && u.Hostname() != "" {
			return u.Hostname()
		}
	}
	if h, _, err := net.SplitHostPort(s); err == nil {
		return h
	}
	return strings.TrimSuffix(s, "/sdk")
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "'\"'\"'") + "'"
}

func containsString(list []string, target string) bool {
	for _, v := range list {
		if v == target {
			return true
		}
	}
	return false
}
