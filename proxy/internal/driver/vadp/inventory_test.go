package vadp

import (
	"testing"

	"github.com/devaxion/dxvault/proxy/internal/driver"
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
