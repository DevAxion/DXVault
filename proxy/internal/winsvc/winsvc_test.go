package winsvc

import "testing"

func TestBuildServeArgs(t *testing.T) {
	args := BuildServeArgs(":8444", "tok-123", "DXVaultAgent", "c.pem", "k.pem")
	want := []string{"serve", "--listen", ":8444", "--token", "tok-123", "--service-name", "DXVaultAgent", "--tls-cert", "c.pem", "--tls-key", "k.pem"}
	if len(args) != len(want) {
		t.Fatalf("len mismatch: got %v want %v", args, want)
	}
	for i := range want {
		if args[i] != want[i] {
			t.Fatalf("arg[%d]=%q want %q", i, args[i], want[i])
		}
	}
}
