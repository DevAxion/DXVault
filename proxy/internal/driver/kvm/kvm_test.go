package kvm

import (
	"bytes"
	"context"
	"io"
	"strings"
	"sync"
	"testing"

	"github.com/devaxion/dxvault/proxy/internal/driver"
	"github.com/devaxion/dxvault/proxy/internal/driver/vadp"
	"github.com/devaxion/dxvault/proxy/internal/repo"
)

type mockRunner struct {
	mu       sync.Mutex
	cmds     []string
	files    map[string][]byte
	uploaded map[string][]byte
}

func (m *mockRunner) Run(_ context.Context, cmd string) (string, error) {
	m.mu.Lock()
	m.cmds = append(m.cmds, cmd)
	m.mu.Unlock()

	switch {
	case strings.Contains(cmd, "virsh version"):
		return "libvirt 9.0.0", nil
	case strings.HasPrefix(cmd, "virsh list --all --name"):
		return "kvm-db01\n", nil
	case strings.HasPrefix(cmd, "virsh dominfo"):
		return "UUID:           11111111-2222-3333-4444-555555555555\nState:          running\n", nil
	case strings.HasPrefix(cmd, "virsh domblklist"):
		return "Type       Device     Target     Source\n------------------------------------------------\n file       disk       vda        /var/lib/libvirt/images/kvm-db01.qcow2\n", nil
	case strings.HasPrefix(cmd, "virsh domblkinfo"):
		return "Capacity:       65536\n", nil
	case strings.HasPrefix(cmd, "virsh pool-list"):
		return "default\n", nil
	case strings.HasPrefix(cmd, "virsh net-list"):
		return "default\nbr0\n", nil
	default:
		return "", nil
	}
}

func (m *mockRunner) OpenReadStream(_ context.Context, remotePath string) (io.ReadCloser, error) {
	return io.NopCloser(bytes.NewReader(m.files[remotePath])), nil
}

func (m *mockRunner) WriteFileStream(_ context.Context, remotePath string, r io.Reader) error {
	b, err := io.ReadAll(r)
	if err != nil {
		return err
	}
	m.mu.Lock()
	m.uploaded[remotePath] = b
	m.mu.Unlock()
	return nil
}

func (m *mockRunner) Close() error { return nil }

func TestKVMInventoryBackupAndDirectRestore(t *testing.T) {
	diskPayload := bytes.Repeat([]byte("KVM-QCOW2-BLOCK!"), 4096)
	mr := &mockRunner{
		files:    map[string][]byte{"/var/lib/libvirt/images/kvm-db01.qcow2": diskPayload},
		uploaded: map[string][]byte{},
	}
	drv := New()
	drv.SetTestRunner(mr)

	ctx := context.Background()
	if err := drv.Connect(ctx, driver.ConnectionConfig{Endpoint: "kvm://10.0.0.50", Username: "root"}); err != nil {
		t.Fatalf("Connect failed: %v", err)
	}
	inv, err := drv.Inventory(ctx)
	if err != nil {
		t.Fatalf("Inventory failed: %v", err)
	}
	if len(inv.VMs) != 1 || inv.VMs[0].Name != "kvm-db01" || len(inv.VMs[0].Disks) != 1 {
		t.Fatalf("unexpected KVM inventory: %+v", inv.VMs)
	}

	rp, err := repo.Init(t.TempDir(), "pass")
	if err != nil {
		t.Fatal(err)
	}
	defer rp.Close()

	man, st, err := drv.StreamVMBackup(ctx, inv.VMs[0], true, rp, nil)
	if err != nil {
		t.Fatalf("StreamVMBackup failed: %v", err)
	}
	if man.DiskFormat != "kvm-qcow2" || st.RawBytes != int64(len(diskPayload)) {
		t.Fatalf("unexpected backup manifest/stats: %+v %+v", man, st)
	}

	res, err := drv.RestoreBackupDirect(ctx, rp, man, vadp.DirectRestoreSpec{
		VMName:        "kvm-db01-restored",
		DatastoreName: "/var/lib/libvirt/images",
		NetworkName:   "br0",
		NumCPUs:       4,
		MemoryMB:      4096,
	})
	if err != nil {
		t.Fatalf("RestoreBackupDirect failed: %v", err)
	}
	if res.DiskCount != 1 {
		t.Fatalf("expected 1 disk restored, got %+v", res)
	}
	var gotUploaded []byte
	for _, v := range mr.uploaded {
		gotUploaded = v
	}
	if !bytes.Equal(gotUploaded, diskPayload) {
		t.Fatal("uploaded KVM disk payload mismatch")
	}
}
