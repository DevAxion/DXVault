package sshdriver

import "testing"

func TestParseAllVMsWithSpaces(t *testing.T) {
	sample := `Vmid   Name                                File                                                                                      Guest OS          Version   Annotation
3      DC01.milla.lan_restored             [MSA] DC01.milla.lan_restored/DC01.milla.lan_restored.vmx                                 windows8Server64Guest   vmx-11
5      Microsoft Windows 10 (64-bit)       [esxi03_datastore] Microsoft Windows 10 (64-bit)/Microsoft Windows 10 (64-bit).vmx         windows9_64Guest        vmx-11`

	vms := ParseAllVMs(sample)
	if len(vms) != 2 {
		t.Fatalf("expected 2 VMs, got %d: %+v", len(vms), vms)
	}
	if vms[1].Vmid != "5" || vms[1].Name != "Microsoft Windows 10 (64-bit)" {
		t.Fatalf("unexpected VM[1]: %+v", vms[1])
	}
	wantVMX := "[esxi03_datastore] Microsoft Windows 10 (64-bit)/Microsoft Windows 10 (64-bit).vmx"
	if vms[1].VMXPath != wantVMX {
		t.Fatalf("VMXPath = %q, want %q", vms[1].VMXPath, wantVMX)
	}
}

func TestParseSnapshotIDs(t *testing.T) {
	sample := `Get Snapshot:
|-ROOT
--Snapshot Name        : pre-patch
--Snapshot Id        : 3
--Snapshot Desciption  : test
--Snapshot Created On  : 12/2/2026
--Snapshot State       : powered off
--|-CHILD
----Snapshot Name        : dxvault-20261202
----Snapshot Id        : 7`

	ids := ParseSnapshotIDs(sample)
	if len(ids) != 2 || ids[0] != "3" || ids[1] != "7" {
		t.Fatalf("unexpected snapshot IDs: %+v", ids)
	}
}

func TestExtractHost(t *testing.T) {
	cases := map[string]string{
		"10.30.11.12":               "10.30.11.12",
		"https://10.30.11.12/sdk":   "10.30.11.12",
		"https://esxi01.lab:443/sdk": "esxi01.lab",
	}
	for in, want := range cases {
		if got := extractHost(in); got != want {
			t.Fatalf("extractHost(%q) = %q, want %q", in, got, want)
		}
	}
}
