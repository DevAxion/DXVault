package sshhostkey

import (
	"crypto/ed25519"
	"crypto/rand"
	"net"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

func genTestSSHPubKey(t *testing.T) ssh.PublicKey {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	spub, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return spub
}

func TestTOFUPinsFirstKeyAndBlocksMismatch(t *testing.T) {
	khPath := filepath.Join(t.TempDir(), "known_hosts")
	cb := Callback(khPath)
	addr := &net.TCPAddr{IP: net.ParseIP("10.10.1.5"), Port: 22}

	k1 := genTestSSHPubKey(t)
	k2 := genTestSSHPubKey(t)

	// 1. First connection pins k1
	if err := cb("10.10.1.5:22", addr, k1); err != nil {
		t.Fatalf("first TOFU connect failed: %v", err)
	}
	// 2. Subsequent connection with k1 succeeds
	if err := cb("10.10.1.5:22", addr, k1); err != nil {
		t.Fatalf("repeat TOFU connect with same key failed: %v", err)
	}
	// 3. Connection with changed key k2 must be rejected
	err := cb("10.10.1.5:22", addr, k2)
	if err == nil || !strings.Contains(err.Error(), "SSH host key mismatch") {
		t.Fatalf("expected SSH host key mismatch error, got: %v", err)
	}
}
