package azure

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/devaxion/dxvault/proxy/internal/driver"
)

func TestAzureCleanupRemovesOnlyThisVMsDXVaultSnapshots(t *testing.T) {
	osDisk := "/subscriptions/sub-1/resourceGroups/rg-prod/providers/Microsoft.Compute/disks/az-web-01-os"
	otherDisk := "/subscriptions/sub-1/resourceGroups/rg-prod/providers/Microsoft.Compute/disks/az-web-01-2-os"
	var mu sync.Mutex
	var deleted, revoked []string

	mux := http.NewServeMux()
	mux.HandleFunc("/tenant-1/oauth2/v2.0/token", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "tok", "expires_in": 3600})
	})
	mux.HandleFunc("/subscriptions/sub-1", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"displayName": "Sub"})
	})
	mux.HandleFunc("/subscriptions/sub-1/providers/Microsoft.Compute/virtualMachines", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"value": []map[string]any{{
			"id":       "/subscriptions/sub-1/resourceGroups/rg-prod/providers/Microsoft.Compute/virtualMachines/az-web-01",
			"name":     "az-web-01",
			"location": "westeurope",
			"properties": map[string]any{"storageProfile": map[string]any{"osDisk": map[string]any{
				"name": "az-web-01-os", "diskSizeGB": 1, "managedDisk": map[string]any{"id": osDisk},
			}}},
		}}})
	})
	mux.HandleFunc("/subscriptions/sub-1/resourceGroups/rg-prod/providers/Microsoft.Compute/virtualMachines/az-web-01/instanceView", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"statuses": []map[string]any{}})
	})
	snap := func(name, src string) map[string]any {
		return map[string]any{"id": "/x/" + name, "name": name, "properties": map[string]any{"creationData": map[string]any{"sourceResourceId": src}}}
	}
	mux.HandleFunc("/subscriptions/sub-1/resourceGroups/rg-prod/providers/Microsoft.Compute/snapshots", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"value": []map[string]any{
			snap("dxvault-az-web-01-0-20261207010203", osDisk),      // orphan of this VM -> delete
			snap("dxvault-az-web-01-2-0-20261207010203", otherDisk), // other VM with similar name -> keep
			snap("before-patch-tuesday", osDisk),                    // human snapshot -> keep
		}})
	})
	mux.HandleFunc("/subscriptions/sub-1/resourceGroups/rg-prod/providers/Microsoft.Compute/snapshots/", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		name := strings.TrimPrefix(r.URL.Path, "/subscriptions/sub-1/resourceGroups/rg-prod/providers/Microsoft.Compute/snapshots/")
		if strings.HasSuffix(name, "/endGetAccess") {
			revoked = append(revoked, strings.TrimSuffix(name, "/endGetAccess"))
		} else if r.Method == http.MethodDelete {
			deleted = append(deleted, name)
			w.WriteHeader(http.StatusAccepted)
		}
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	d := New()
	d.SetTestEndpoints(srv.URL, srv.URL, srv.Client())
	if err := d.Connect(context.Background(), driver.ConnectionConfig{Endpoint: "sub-1", Username: "tenant-1/client-1", Password: "s"}); err != nil {
		t.Fatal(err)
	}
	actions, err := d.CleanupVM(context.Background(), "az-web-01")
	if err != nil {
		t.Fatal(err)
	}
	if len(deleted) != 1 || deleted[0] != "dxvault-az-web-01-0-20261207010203" {
		t.Fatalf("wrong snapshots deleted: %v (actions %v)", deleted, actions)
	}
	if len(revoked) != 1 || !strings.HasPrefix(actions[0], "Removed snapshot ") {
		t.Fatalf("expected SAS revoke + Removed action, got revoked=%v actions=%v", revoked, actions)
	}
}
