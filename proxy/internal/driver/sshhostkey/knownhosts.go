package sshhostkey

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"

	"golang.org/x/crypto/ssh"
)

var fileMu sync.Mutex

// DefaultPath returns the path used to persist pinned SSH host keys (TOFU).
func DefaultPath() string {
	if env := strings.TrimSpace(os.Getenv("DXVAULT_KNOWN_HOSTS")); env != "" {
		return env
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		return filepath.Join(home, ".dxvault", "known_hosts")
	}
	return filepath.Join(os.TempDir(), "dxvault_known_hosts")
}

// Callback returns a Trust-On-First-Use (TOFU) ssh.HostKeyCallback.
// On first connection to host:keyType it pins the host key into known_hosts;
// on subsequent connections any key change is rejected to prevent MITM attacks.
func Callback(knownHostsPath string) ssh.HostKeyCallback {
	if strings.TrimSpace(knownHostsPath) == "" {
		knownHostsPath = DefaultPath()
	}
	return func(hostname string, remote net.Addr, key ssh.PublicKey) error {
		hostKey := normalizeHostAddr(hostname, remote)
		keyType := key.Type()
		presented := key.Marshal()
		fp := ssh.FingerprintSHA256(key)

		fileMu.Lock()
		defer fileMu.Unlock()

		entries, err := loadEntries(knownHostsPath)
		if err != nil {
			return err
		}
		for _, ent := range entries {
			if ent.host == hostKey && ent.keyType == keyType {
				if bytes.Equal(ent.rawKey, presented) {
					return nil
				}
				return fmt.Errorf("SSH host key mismatch for %s (%s): got %s, expected %s (remove stale line in %s if host was intentionally rebuilt)",
					hostKey, keyType, fp, ssh.FingerprintSHA256(ent.pub), knownHostsPath)
			}
		}

		// Trust On First Use: pin new host key atomically.
		if err := os.MkdirAll(filepath.Dir(knownHostsPath), 0o700); err != nil {
			return fmt.Errorf("create known_hosts dir: %w", err)
		}
		f, err := os.OpenFile(knownHostsPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
		if err != nil {
			return fmt.Errorf("open known_hosts %s: %w", knownHostsPath, err)
		}
		defer f.Close()
		line := fmt.Sprintf("%s %s %s\n", hostKey, keyType, base64.StdEncoding.EncodeToString(presented))
		if _, err := f.WriteString(line); err != nil {
			return fmt.Errorf("write known_hosts %s: %w", knownHostsPath, err)
		}
		return nil
	}
}

type pinnedEntry struct {
	host    string
	keyType string
	rawKey  []byte
	pub     ssh.PublicKey
}

func loadEntries(path string) ([]pinnedEntry, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("read known_hosts %s: %w", path, err)
	}
	var out []pinnedEntry
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 3 {
			continue
		}
		rawKey, err := base64.StdEncoding.DecodeString(fields[2])
		if err != nil {
			continue
		}
		pub, err := ssh.ParsePublicKey(rawKey)
		if err != nil {
			continue
		}
		out = append(out, pinnedEntry{
			host:    fields[0],
			keyType: fields[1],
			rawKey:  rawKey,
			pub:     pub,
		})
	}
	return out, nil
}

func normalizeHostAddr(hostname string, remote net.Addr) string {
	h := strings.TrimSpace(hostname)
	if h == "" && remote != nil {
		h = remote.String()
	}
	if _, _, err := net.SplitHostPort(h); err == nil {
		return strings.ToLower(h)
	}
	return strings.ToLower(net.JoinHostPort(h, strconv.Itoa(22)))
}
