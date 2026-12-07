package vadp

import (
	"encoding/json"
	"testing"
)

func TestTargetResourcesJSONIncludesHosts(t *testing.T) {
	in := TargetResources{
		Hosts: []string{"esxi01.milla.az", "esxi02.milla.az"},
		Datastores: []TargetDatastore{
			{
				Name:          "MSA",
				Type:          "VMFS",
				CapacityBytes: 4000,
				FreeBytes:     3000,
				Hosts:         []string{"esxi01.milla.az", "esxi02.milla.az"},
			},
		},
		Networks: []string{"VM Network"},
	}

	raw, err := json.Marshal(in)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var out TargetResources
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(out.Hosts) != 2 || out.Hosts[1] != "esxi02.milla.az" {
		t.Fatalf("expected 2 hosts, got %+v", out.Hosts)
	}
	if len(out.Datastores) != 1 || len(out.Datastores[0].Hosts) != 2 {
		t.Fatalf("expected datastore hosts preserved, got %+v", out.Datastores)
	}
}
