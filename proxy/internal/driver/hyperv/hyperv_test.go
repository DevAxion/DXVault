package hyperv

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

type mockHVRunner struct {
	mu       sync.Mutex
	scripts  []string
	files    map[string][]byte
	uploaded map[string][]byte
}

func (m *mockHVRunner) RunPS(_ context.Context, script string) (string, error) {
	m.mu.Lock()
	m.scripts = append(m.scripts, script)
	m.mu.Unlock()

	switch {
	case strings.Contains(script, "Get-Command Get-VM"):
		return "Get-VM\n", nil
	case strings.Contains(script, "[Environment]::OSVersion"):
		return "Microsoft Windows NT 10.0.20348.0\n", nil
	case strings.Contains(script, "Get-VMHardDiskDrive"):
		return `[{"Id":"hv-guid-1","Name":"hv-sql-01","State":"Running","Generation":2,"Disks":[{"Path":"C:\\HyperV\\hv-sql-01.vhdx","SizeBytes":131072,"Label":"SCSI 0:0"}]}]`, nil
	case strings.Contains(script, "Get-PSDrive"):
		return `{"DefaultPath":"C:\\HyperV\\Virtual Hard Disks","Datastores":[{"Name":"D:\\DXVaultRestore","Type":"HyperV-Volume","CapacityBytes":107374182400,"FreeBytes":53687091200}],"Networks":["External-vSwitch"]}`, nil
	case strings.Contains(script, "New-VM -Name"):
		return "hv-restored-guid-99\n", nil
	default:
		return "", nil
	}
}

func (m *mockHVRunner) OpenReadStream(_ context.Context, diskPath string) (io.ReadCloser, error) {
	return io.NopCloser(bytes.NewReader(m.files[diskPath])), nil
}

func (m *mockHVRunner) WriteFileStream(_ context.Context, diskPath string, r io.Reader) error {
	b, err := io.ReadAll(r)
	if err != nil {
		return err
	}
	m.mu.Lock()
	m.uploaded[diskPath] = b
	m.mu.Unlock()
	return nil
}

func (m *mockHVRunner) Close() error { return nil }

func TestHyperVInventoryCheckpointBackupAndDirectRestore(t *testing.T) {
	vhdxPayload := bytes.Repeat([]byte("vhdxfile-HYPERV-TEST!"), 4096)
	mr := &mockHVRunner{
		files:    map[string][]byte{`C:\HyperV\hv-sql-01.vhdx`: vhdxPayload},
		uploaded: map[string][]byte{},
	}
	drv := New()
	drv.SetTestRunner(mr)

	ctx := context.Background()
	if err := drv.Connect(ctx, driver.ConnectionConfig{Endpoint: "hyperv://10.0.0.25", Username: "Administrator", Password: "pw"}); err != nil {
		t.Fatalf("Connect failed: %v", err)
	}

	inv, err := drv.Inventory(ctx)
	if err != nil {
		t.Fatalf("Inventory failed: %v", err)
	}
	if len(inv.VMs) != 1 || inv.VMs[0].Name != "hv-sql-01" || inv.VMs[0].PowerState != "poweredOn" {
		t.Fatalf("unexpected Hyper-V inventory: %+v", inv.VMs)
	}

	rp, err := repo.Init(t.TempDir(), "hv-pass")
	if err != nil {
		t.Fatal(err)
	}
	defer rp.Close()

	man, st, err := drv.StreamVMBackup(ctx, inv.VMs[0], rp, nil)
	if err != nil {
		t.Fatalf("StreamVMBackup failed: %v", err)
	}
	if man.DiskFormat != "hyperv-vhdx" || st.RawBytes != int64(len(vhdxPayload)) {
		t.Fatalf("unexpected backup result: %+v %+v", man, st)
	}

	// Verify Checkpoint-VM and Remove-VMSnapshot were invoked
	var sawCheckpoint, sawRemoveSnap bool
	for _, sc := range mr.scripts {
		if strings.Contains(sc, "Checkpoint-VM") {
			sawCheckpoint = true
		}
		if strings.Contains(sc, "Remove-VMSnapshot") {
			sawRemoveSnap = true
		}
	}
	if !sawCheckpoint || !sawRemoveSnap {
		t.Fatalf("expected Checkpoint-VM & Remove-VMSnapshot calls, scripts=%v", mr.scripts)
	}

	res, err := drv.RestoreBackupDirect(ctx, rp, man, vadp.DirectRestoreSpec{
		VMName:        "hv-sql-01-restored",
		DatastoreName: `D:\DXVaultRestore`,
		NetworkName:   "External-vSwitch",
		NumCPUs:       4,
		MemoryMB:      4096,
		PowerOn:       true,
	})
	if err != nil {
		t.Fatalf("RestoreBackupDirect failed: %v", err)
	}
	if res.VMMoRef != "hv-restored-guid-99" || !res.PoweredOn {
		t.Fatalf("unexpected restore result: %+v", res)
	}
	var got []byte
	for _, b := range mr.uploaded {
		got = b
	}
	if !bytes.Equal(got, vhdxPayload) {
		t.Fatal("restored VHDX payload mismatch")
	}
}
