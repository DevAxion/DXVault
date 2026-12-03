package aws

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/devaxion/dxvault/proxy/internal/driver"
	"github.com/devaxion/dxvault/proxy/internal/driver/vadp"
	"github.com/devaxion/dxvault/proxy/internal/repo"
)

func TestAWSEC2InventoryEBSDirectBackupAndRestore(t *testing.T) {
	blockData := make([]byte, ebsBlockSize)
	for i := range blockData {
		blockData[i] = byte((i*13 + 5) % 251)
	}

	var mu sync.Mutex
	var uploadedBlock []byte
	var completedSnapshot bool

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" && r.Method == http.MethodPost {
			_ = r.ParseForm()
			action := r.Form.Get("Action")
			w.Header().Set("Content-Type", "application/xml")
			switch action {
			case "DescribeAvailabilityZones":
				_, _ = io.WriteString(w, `<DescribeAvailabilityZonesResponse><availabilityZoneInfo><item><zoneName>us-east-1a</zoneName><zoneState>available</zoneState></item></availabilityZoneInfo></DescribeAvailabilityZonesResponse>`)
			case "DescribeVolumes":
				_, _ = io.WriteString(w, `<DescribeVolumesResponse><volumeSet><item><volumeId>vol-111</volumeId><size>1</size><availabilityZone>us-east-1a</availabilityZone><volumeType>gp3</volumeType></item></volumeSet></DescribeVolumesResponse>`)
			case "DescribeInstances":
				_, _ = io.WriteString(w, `<DescribeInstancesResponse><reservationSet><item><instancesSet><item><instanceId>i-abc123</instanceId><instanceType>t3.medium</instanceType><instanceState><name>running</name></instanceState><placement><availabilityZone>us-east-1a</availabilityZone></placement><platformDetails>Linux/UNIX</platformDetails><blockDeviceMapping><item><deviceName>/dev/xvda</deviceName><ebs><volumeId>vol-111</volumeId></ebs></item></blockDeviceMapping><tagSet><item><key>Name</key><value>prod-api-aws</value></item></tagSet></item></instancesSet></item></reservationSet></DescribeInstancesResponse>`)
			case "CreateSnapshot":
				_, _ = io.WriteString(w, `<CreateSnapshotResponse><snapshotId>snap-new1</snapshotId><volumeSize>1</volumeSize><status>completed</status></CreateSnapshotResponse>`)
			case "DeleteSnapshot":
				_, _ = io.WriteString(w, `<DeleteSnapshotResponse><return>true</return></DeleteSnapshotResponse>`)
			case "CreateVolume":
				_, _ = io.WriteString(w, `<CreateVolumeResponse><volumeId>vol-restored-999</volumeId></CreateVolumeResponse>`)
			default:
				http.Error(w, "unknown EC2 action "+action, http.StatusBadRequest)
			}
			return
		}

		// EBS Direct REST routes
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/snapshots/snap-new1/blocks":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"BlockSize":  ebsBlockSize,
				"VolumeSize": 1,
				"Blocks": []map[string]any{
					{"BlockIndex": 0, "BlockToken": "tok0"},
				},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/snapshots/snap-new1/blocks/0":
			_, _ = w.Write(blockData)
		case r.Method == http.MethodPost && r.URL.Path == "/snapshots":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"SnapshotId": "snap-rest-1",
				"BlockSize":  ebsBlockSize,
			})
		case r.Method == http.MethodPut && r.URL.Path == "/snapshots/snap-rest-1/blocks/0":
			raw, _ := io.ReadAll(r.Body)
			sum := sha256.Sum256(raw)
			if r.Header.Get("x-amz-checksum") != base64.StdEncoding.EncodeToString(sum[:]) {
				http.Error(w, "checksum mismatch", http.StatusBadRequest)
				return
			}
			mu.Lock()
			uploadedBlock = raw
			mu.Unlock()
			w.WriteHeader(http.StatusCreated)
		case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/snapshots/completion/"):
			mu.Lock()
			completedSnapshot = true
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{"CompletionStatus": "completed"})
		default:
			http.Error(w, fmt.Sprintf("unhandled route %s %s", r.Method, r.URL.Path), http.StatusNotFound)
		}
	}))
	defer srv.Close()

	drv := New()
	drv.SetTestEndpoints(srv.URL, srv.URL, srv.Client())
	ctx := context.Background()
	if err := drv.Connect(ctx, driver.ConnectionConfig{
		Endpoint: "aws://us-east-1",
		Username: "AKIAIOSFODNN7EXAMPLE",
		Password: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
	}); err != nil {
		t.Fatalf("Connect failed: %v", err)
	}

	inv, err := drv.Inventory(ctx)
	if err != nil {
		t.Fatalf("Inventory failed: %v", err)
	}
	if len(inv.VMs) != 1 || inv.VMs[0].Name != "prod-api-aws" || inv.VMs[0].MoRef != "i-abc123" {
		t.Fatalf("unexpected inventory VMs: %+v", inv.VMs)
	}

	rp, err := repo.Init(t.TempDir(), "test-pass")
	if err != nil {
		t.Fatalf("repo.Init failed: %v", err)
	}
	defer rp.Close()

	man, st, err := drv.StreamVMBackup(ctx, inv.VMs[0], rp, nil)
	if err != nil {
		t.Fatalf("StreamVMBackup failed: %v", err)
	}
	if man.DiskFormat != "aws-ebs-raw" || st.RawBytes != int64(len(blockData)) {
		t.Fatalf("unexpected backup result: man=%+v st=%+v", man, st)
	}

	res, err := drv.RestoreBackupDirect(ctx, rp, man, vadp.DirectRestoreSpec{
		VMName:        "restored-aws-vm",
		DatastoreName: "us-east-1a",
	})
	if err != nil {
		t.Fatalf("RestoreBackupDirect failed: %v", err)
	}
	if res.VMMoRef != "vol-restored-999" || !completedSnapshot {
		t.Fatalf("unexpected restore result: %+v completed=%v", res, completedSnapshot)
	}
	if !bytes.Equal(uploadedBlock, blockData) {
		t.Fatal("restored EBS block payload mismatch")
	}
}
