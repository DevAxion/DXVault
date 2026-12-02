package azure

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/devaxion/dxvault/proxy/internal/driver"
	"github.com/devaxion/dxvault/proxy/internal/driver/vadp"
	"github.com/devaxion/dxvault/proxy/internal/repo"
)

func TestAzureInventoryIncrementalSASBackupAndRestore(t *testing.T) {
	vhdPayload := make([]byte, 1024*1024)
	for i := range vhdPayload {
		vhdPayload[i] = byte((i*31 + 7) % 251)
	}

	var mu sync.Mutex
	var uploaded bytes.Buffer
	deletedSnap := false

	mux := http.NewServeMux()
	mux.HandleFunc("/tenant-1/oauth2/v2.0/token", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "tok-abc", "expires_in": 3600})
	})
	mux.HandleFunc("/subscriptions/sub-1", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"displayName": "ProdSub"})
	})
	mux.HandleFunc("/subscriptions/sub-1/providers/Microsoft.Compute/virtualMachines", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"value": []map[string]any{{
				"id":       "/subscriptions/sub-1/resourceGroups/rg-prod/providers/Microsoft.Compute/virtualMachines/az-web-01",
				"name":     "az-web-01",
				"location": "westeurope",
				"properties": map[string]any{
					"vmId": "vm-uuid-1",
					"storageProfile": map[string]any{
						"osDisk": map[string]any{
							"name":        "az-web-01-os",
							"osType":      "Linux",
							"diskSizeGB":  1,
							"managedDisk": map[string]any{"id": "/subscriptions/sub-1/resourceGroups/rg-prod/providers/Microsoft.Compute/disks/az-web-01-os"},
						},
					},
				},
			}},
		})
	})
	mux.HandleFunc("/subscriptions/sub-1/resourceGroups/rg-prod/providers/Microsoft.Compute/virtualMachines/az-web-01/instanceView", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"statuses": []map[string]any{{"code": "PowerState/running"}},
		})
	})
	mux.HandleFunc("/subscriptions/sub-1/resourceGroups", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"value": []map[string]any{{"name": "rg-prod", "location": "westeurope"}},
		})
	})

	var srv *httptest.Server
	mux.HandleFunc("/subscriptions/sub-1/resourceGroups/rg-prod/providers/Microsoft.Compute/snapshots/", func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/beginGetAccess") {
			_ = json.NewEncoder(w).Encode(map[string]any{"accessSAS": srv.URL + "/sas/snap.vhd?sig=1"})
			return
		}
		if strings.HasSuffix(r.URL.Path, "/endGetAccess") {
			w.WriteHeader(http.StatusOK)
			return
		}
		if r.Method == http.MethodDelete {
			mu.Lock()
			deletedSnap = true
			mu.Unlock()
		}
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("/sas/snap.vhd", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("comp") == "pagelist" {
			_, _ = w.Write([]byte(`<PageList><PageRange><Start>0</Start><End>1048575</End></PageRange></PageList>`))
			return
		}
		_, _ = w.Write(vhdPayload)
	})
	mux.HandleFunc("/subscriptions/sub-1/resourceGroups/rg-prod/providers/Microsoft.Compute/disks/", func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/beginGetAccess") {
			_ = json.NewEncoder(w).Encode(map[string]any{"accessSAS": srv.URL + "/sas/upload.vhd?sig=2"})
			return
		}
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("/sas/upload.vhd", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPut && r.URL.Query().Get("comp") == "page" {
			data, _ := io.ReadAll(r.Body)
			mu.Lock()
			uploaded.Write(data)
			mu.Unlock()
			w.WriteHeader(http.StatusCreated)
			return
		}
		w.WriteHeader(http.StatusOK)
	})

	srv = httptest.NewServer(mux)
	defer srv.Close()

	drv := New()
	drv.SetTestEndpoints(srv.URL, srv.URL, srv.Client())
	if err := drv.Connect(context.Background(), driver.ConnectionConfig{
		Endpoint: "sub-1",
		Username: "tenant-1/client-1",
		Password: "secret",
	}); err != nil {
		t.Fatalf("Azure Connect failed: %v", err)
	}

	inv, err := drv.Inventory(context.Background())
	if err != nil {
		t.Fatalf("Azure Inventory failed: %v", err)
	}
	if inv.APIType != "AzureRM" || len(inv.VMs) != 1 || inv.VMs[0].PowerState != "poweredOn" {
		t.Fatalf("unexpected Azure inventory: %+v", inv)
	}

	rp, err := repo.Init(filepath.Join(t.TempDir(), "azrepo"), "AzPass!123")
	if err != nil {
		t.Fatal(err)
	}
	defer rp.Close()

	man, _, err := drv.StreamVMBackup(context.Background(), inv.VMs[0], rp, nil)
	if err != nil {
		t.Fatalf("Azure StreamVMBackup failed: %v", err)
	}
	if man.DiskFormat != "azure-vhd" || !deletedSnap {
		t.Fatalf("expected azure-vhd and transient snapshot deleted, got format=%s deletedSnap=%v", man.DiskFormat, deletedSnap)
	}

	res, err := drv.RestoreBackupDirect(context.Background(), rp, man, vadp.DirectRestoreSpec{
		VMName:        "az-web-restored",
		DatastoreName: "rg-prod",
		NetworkName:   "westeurope",
	})
	if err != nil {
		t.Fatalf("Azure RestoreBackupDirect failed: %v", err)
	}
	if res.VMMoRef != "azure:rg-prod:az-web-restored" || !bytes.Equal(uploaded.Bytes(), vhdPayload) {
		t.Fatalf("unexpected restore result (%+v) or payload mismatch (%d vs %d)", res, uploaded.Len(), len(vhdPayload))
	}
}
