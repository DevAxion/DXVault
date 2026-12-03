package vadp

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/devaxion/dxvault/proxy/internal/driver"
	"github.com/devaxion/dxvault/proxy/internal/repo"
	"github.com/vmware/govmomi/vim25/types"
)

func TestEvaluateAPIReadOnly(t *testing.T) {
	tests := []struct {
		name     string
		about    *types.AboutInfo
		licenses []driver.LicenseSummary
		wantRO   bool
	}{
		{
			name:   "free esxi zero key",
			about:  &types.AboutInfo{ApiType: "HostAgent"},
			wantRO: true,
			licenses: []driver.LicenseSummary{
				{
					Name:       "VMware vSphere 8 Hypervisor",
					EditionKey: "esx.free",
					LicenseKey: "00000-*****-*****-*****-00000",
				},
			},
		},
		{
			name:   "licensed standard esxi",
			about:  &types.AboutInfo{ApiType: "HostAgent"},
			wantRO: false,
			licenses: []driver.LicenseSummary{
				{
					Name:       "VMware vSphere 8 Standard",
					EditionKey: "esx.standard",
					LicenseKey: "XXXXX-*****-*****-*****-YYYYY",
					Features:   []string{"vStorage APIs for Data Protection"},
				},
			},
		},
		{
			name:   "evaluation license",
			about:  &types.AboutInfo{ApiType: "HostAgent"},
			wantRO: false,
			licenses: []driver.LicenseSummary{
				{
					Name:       "Evaluation Mode",
					EditionKey: "esx.eval",
					LicenseKey: "00000-*****-*****-*****-00000",
				},
			},
		},
		{
			name:     "vcenter fallback",
			about:    &types.AboutInfo{ApiType: "VirtualCenter"},
			wantRO:   false,
			licenses: []driver.LicenseSummary{{Name: "vCenter Server", EditionKey: "vc.standard"}},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			gotRO, _ := evaluateAPIReadOnly(tc.about, tc.licenses)
			if gotRO != tc.wantRO {
				t.Fatalf("evaluateAPIReadOnly() = %v, want %v", gotRO, tc.wantRO)
			}
		})
	}
}

func TestExtractDiskInfo(t *testing.T) {
	thin := true
	backing := &types.VirtualDiskFlatVer2BackingInfo{
		ThinProvisioned: &thin,
		DiskMode:        "persistent",
		ChangeId:        "52 3c 44 11/1",
	}
	backing.FileName = "[ds1] testvm/testvm.vmdk"

	vd := &types.VirtualDisk{
		VirtualDevice: types.VirtualDevice{
			Key: 2000,
			DeviceInfo: &types.Description{
				Label: "Hard disk 1",
			},
			Backing: backing,
		},
		CapacityInBytes: 40 * 1024 * 1024 * 1024,
	}

	info := extractDiskInfo(vd)
	if info.Key != 2000 || info.Label != "Hard disk 1" {
		t.Fatalf("unexpected key/label: %+v", info)
	}
	if !info.ThinProvisioned || info.ChangeID != "52 3c 44 11/1" {
		t.Fatalf("unexpected backing fields: %+v", info)
	}
	if info.CapacityBytes != 40*1024*1024*1024 {
		t.Fatalf("unexpected capacity: %d", info.CapacityBytes)
	}
}

func TestParseDatastoreAndFrozenParent(t *testing.T) {
	ds, rel, ok := parseDatastoreFilePath("[esxi03_datastore] Win10/Win10.vmdk")
	if !ok || ds != "esxi03_datastore" || rel != "Win10/Win10.vmdk" {
		t.Fatalf("parseDatastoreFilePath unexpected: ok=%v ds=%q rel=%q", ok, ds, rel)
	}

	parent := &types.VirtualDiskFlatVer2BackingInfo{}
	parent.FileName = "[ds1] vm/vm.vmdk"
	child := &types.VirtualDiskFlatVer2BackingInfo{Parent: parent}
	child.FileName = "[ds1] vm/vm-000001.vmdk"

	if got := frozenParentFileName(child); got != "[ds1] vm/vm.vmdk" {
		t.Fatalf("frozenParentFileName = %q, want parent", got)
	}
	if !isNotSupportedErr(errors.New("ExportSnapshot: ServerFaultCode: The operation is not supported on the object.")) {
		t.Fatal("expected isNotSupportedErr to match ESXi 6.0 fault")
	}
}

func TestCoalesceAndSplitExtents(t *testing.T) {
	in := []driver.DiskExtent{
		{Offset: 0, Length: 4096},
		{Offset: 8192, Length: 4096},          // gap 4096 <= maxGap -> merge
		{Offset: 1000000, Length: 20000000},   // larger than maxSize -> split
	}
	got := coalesceAndSplitExtents(in, 64*1024, 8*1024*1024)
	if len(got) != 4 {
		t.Fatalf("expected 4 extents, got %d: %+v", len(got), got)
	}
	if got[0].Offset != 0 || got[0].Length != 12288 {
		t.Fatalf("unexpected merged extent[0]: %+v", got[0])
	}
	if got[1].Length != 8*1024*1024 || got[2].Length != 8*1024*1024 || got[3].Length != 20000000-16*1024*1024 {
		t.Fatalf("unexpected split extents: %+v", got[1:])
	}
}

func TestBuildVMConfigSpec(t *testing.T) {
	man := repo.BackupManifest{
		BackupID: "b1",
		Disks: []repo.ManifestDisk{
			{Key: 2000, Label: "Hard disk 1", CapacityBytes: 40 * 1024 * 1024 * 1024, StreamBytes: 5 * 1024 * 1024 * 1024},
		},
	}
	dsRef := types.ManagedObjectReference{Type: "Datastore", Value: "ds-1"}
	cfg, items := buildVMConfigSpec(context.Background(), man, DirectRestoreSpec{
		VMName:        "RestoredVM",
		DatastoreName: "esxi03_datastore",
		NumCPUs:       4,
		MemoryMB:      8192,
		GuestID:       "windows9_64Guest",
	}, dsRef, nil)

	if cfg.Name != "RestoredVM" || cfg.NumCPUs != 4 || cfg.MemoryMB != 8192 {
		t.Fatalf("unexpected VM config spec: %+v", cfg)
	}
	if len(cfg.DeviceChange) != 2 || len(items) != 1 || items[0].DeviceId != "2000" {
		t.Fatalf("unexpected devices/items: devs=%d items=%+v", len(cfg.DeviceChange), items)
	}
}

func TestConnectFallsBackToLegacyESXiTLSAndCiphers(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		body := string(raw)
		w.Header().Set("Content-Type", "text/xml; charset=utf-8")
		if strings.Contains(body, "RetrieveServiceContent") {
			_, _ = io.WriteString(w, `<?xml version="1.0" encoding="UTF-8"?>
<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/" xmlns:vim25="urn:vim25">
  <soapenv:Body>
    <RetrieveServiceContentResponse>
      <returnval>
        <rootFolder type="Folder">group-d1</rootFolder>
        <propertyCollector type="PropertyCollector">propertyCollector</propertyCollector>
        <about><name>VMware ESXi</name><version>6.5.0</version><apiType>HostAgent</apiType><apiVersion>6.5</apiVersion></about>
        <sessionManager type="SessionManager">SessionManager</sessionManager>
      </returnval>
    </RetrieveServiceContentResponse>
  </soapenv:Body>
</soapenv:Envelope>`)
			return
		}
		if strings.Contains(body, "Login") {
			_, _ = io.WriteString(w, `<?xml version="1.0" encoding="UTF-8"?>
<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/">
  <soapenv:Body>
    <LoginResponse><returnval><key>sess-1</key><userName>root</userName></returnval></LoginResponse>
  </soapenv:Body>
</soapenv:Envelope>`)
			return
		}
		_, _ = io.WriteString(w, `<?xml version="1.0" encoding="UTF-8"?><soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/"><soapenv:Body><LogoutResponse/></soapenv:Body></soapenv:Envelope>`)
	}))
	// Force legacy RSA cipher suite rejected by modern Go defaults unless fallback kicks in.
	srv.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS12,
		MaxVersion:   tls.VersionTLS12,
		CipherSuites: []uint16{tls.TLS_RSA_WITH_AES_256_GCM_SHA384},
	}
	srv.StartTLS()
	defer srv.Close()

	drv := New()
	err := drv.Connect(context.Background(), driver.ConnectionConfig{
		Endpoint: srv.URL + "/sdk",
		Username: "root",
		Password: "pw",
		Insecure: true,
	})
	if err != nil {
		t.Fatalf("expected Connect legacy TLS fallback to succeed, got: %v", err)
	}
	_ = drv.Close(context.Background())
}
