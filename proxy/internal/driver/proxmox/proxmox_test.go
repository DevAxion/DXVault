package proxmox

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/devaxion/dxvault/proxy/internal/driver"
)

func TestProxmoxAuthInventoryAndResources(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api2/json/access/ticket":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": map[string]any{
					"ticket":              "PVE:root@pam:abc123",
					"CSRFPreventionToken": "csrf-xyz",
				},
			})
		case r.URL.Path == "/api2/json/version":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": map[string]any{"version": "8.2.4", "release": "8.2", "repoid": "deadbeef"},
			})
		case r.URL.Path == "/api2/json/nodes":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": []map[string]any{{"node": "pve1", "status": "online"}},
			})
		case r.URL.Path == "/api2/json/cluster/resources":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": []map[string]any{
					{"type": "qemu", "vmid": 100, "name": "Prod-DB", "node": "pve1", "status": "running", "maxdisk": 34359738368, "disk": 10737418240},
					{"type": "lxc", "vmid": 201, "name": "Nginx-CT", "node": "pve1", "status": "stopped", "maxdisk": 8589934592},
				},
			})
		case r.URL.Path == "/api2/json/nodes/pve1/qemu/100/config":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": map[string]any{
					"ostype": "l26",
					"scsi0":  "local-lvm:vm-100-disk-0,size=32G",
					"ide2":   "local:iso/ubuntu.iso,media=cdrom",
				},
			})
		case r.URL.Path == "/api2/json/nodes/pve1/lxc/201/config":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": map[string]any{
					"ostype": "debian",
					"rootfs": "local-lvm:subvol-201-disk-0,size=8G",
				},
			})
		case r.URL.Path == "/api2/json/nodes/pve1/storage":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": []map[string]any{
					{"storage": "local", "type": "dir", "content": "iso,vztmpl", "total": 100, "avail": 50},
					{"storage": "local-lvm", "type": "lvmthin", "content": "images,rootdir", "total": 500000000000, "avail": 250000000000},
				},
			})
		case r.URL.Path == "/api2/json/nodes/pve1/network":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": []map[string]any{
					{"iface": "vmbr0", "type": "bridge", "active": 1},
					{"iface": "eno1", "type": "eth", "active": 1},
				},
			})
		case r.URL.Path == "/api2/json/cluster/nextid":
			_ = json.NewEncoder(w).Encode(map[string]any{"data": "105"})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	drv := New()
	if err := drv.Connect(context.Background(), driver.ConnectionConfig{
		Endpoint: srv.URL,
		Username: "root@pam",
		Password: "secret",
		Insecure: true,
	}); err != nil {
		t.Fatalf("Connect failed: %v", err)
	}

	inv, err := drv.Inventory(context.Background())
	if err != nil {
		t.Fatalf("Inventory failed: %v", err)
	}
	if inv.APIType != "ProxmoxVE" || len(inv.Hosts) != 1 || len(inv.VMs) != 2 {
		t.Fatalf("unexpected inventory: %+v", inv)
	}
	if len(inv.VMs[1].Disks) != 1 || inv.VMs[1].Disks[0].Label != "scsi0" {
		t.Fatalf("expected cdrom skipped and scsi0 kept, got %+v", inv.VMs[1].Disks)
	}

	res, err := drv.ListTargetResources(context.Background())
	if err != nil {
		t.Fatalf("ListTargetResources failed: %v", err)
	}
	if len(res.Datastores) != 1 || res.Datastores[0].Name != "local-lvm" {
		t.Fatalf("expected only local-lvm datastore, got %+v", res.Datastores)
	}
	if len(res.Networks) != 1 || res.Networks[0] != "vmbr0" {
		t.Fatalf("expected bridge vmbr0, got %+v", res.Networks)
	}

	nextID, err := drv.NextVMID(context.Background())
	if err != nil || nextID != 105 {
		t.Fatalf("expected nextid 105, got %d (%v)", nextID, err)
	}
	if !IsProxmoxConfig("auto", "10.30.11.50:8006", "root") || !IsProxmoxConfig("auto", "10.30.11.50", "root@pam") {
		t.Fatal("expected auto-detection for :8006 and @pam")
	}
	if sshUsername("root@pam!dxvault") != "root" || sshUsername("admin@pve") != "admin" {
		t.Fatal("sshUsername normalization failed")
	}
}
