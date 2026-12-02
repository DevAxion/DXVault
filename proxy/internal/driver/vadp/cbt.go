package vadp

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/devaxion/dxvault/proxy/internal/driver"
	"github.com/vmware/govmomi/find"
	"github.com/vmware/govmomi/object"
	"github.com/vmware/govmomi/vim25/methods"
	"github.com/vmware/govmomi/vim25/mo"
	"github.com/vmware/govmomi/vim25/soap"
	"github.com/vmware/govmomi/vim25/types"
)

// ErrCBTResetRequired indicates the previous ChangeId is no longer valid and a fresh "*" full query is needed.
var ErrCBTResetRequired = errors.New("CBT change ID is invalid or reset; full backup required")

const (
	cbtMaxGapBytes   int64 = 256 * 1024       // coalesce extents separated by <= 256 KiB
	cbtMaxChunkBytes int64 = 16 * 1024 * 1024 // split very large extents into <= 16 MiB HTTP ranges
)

// EnsureCBTEnabled enables Changed Block Tracking on the VM if not already enabled.
// Returns true if a configuration change was applied.
func (d *Driver) EnsureCBTEnabled(ctx context.Context, vmID string) (bool, error) {
	if err := d.ensureConnected(); err != nil {
		return false, err
	}

	vmRef := types.ManagedObjectReference{Type: "VirtualMachine", Value: vmID}
	var vmMO mo.VirtualMachine
	if err := d.client.RetrieveOne(ctx, vmRef, []string{"config.changeTrackingEnabled"}, &vmMO); err != nil {
		return false, fmt.Errorf("read CBT state: %w", err)
	}
	if vmMO.Config != nil && vmMO.Config.ChangeTrackingEnabled != nil && *vmMO.Config.ChangeTrackingEnabled {
		return false, nil
	}

	vm := object.NewVirtualMachine(d.client.Client, vmRef)
	task, err := vm.Reconfigure(ctx, types.VirtualMachineConfigSpec{
		ChangeTrackingEnabled: types.NewBool(true),
	})
	if err != nil {
		return false, fmt.Errorf("start enable CBT: %w", err)
	}
	if err := task.Wait(ctx); err != nil {
		return false, fmt.Errorf("enable CBT failed: %w", err)
	}
	return true, nil
}

// GetSnapshotDiskInfo retrieves each disk's CBT ChangeId and backing file path at the time of snap.
func (d *Driver) GetSnapshotDiskInfo(ctx context.Context, snap driver.SnapshotRef) (map[int32]driver.DiskInfo, error) {
	if err := d.ensureConnected(); err != nil {
		return nil, err
	}

	snapRef := types.ManagedObjectReference{Type: "VirtualMachineSnapshot", Value: snap.MoRef}
	var snapMO mo.VirtualMachineSnapshot
	if err := d.client.RetrieveOne(ctx, snapRef, []string{"config.hardware.device"}, &snapMO); err != nil {
		return nil, fmt.Errorf("retrieve snapshot hardware: %w", err)
	}

	res := make(map[int32]driver.DiskInfo)
	for _, dev := range snapMO.Config.Hardware.Device {
		vd, ok := dev.(*types.VirtualDisk)
		if !ok {
			continue
		}
		res[vd.Key] = extractDiskInfo(vd)
	}
	return res, nil
}

// QueryCBTExtents queries VMware CBT for changed (or allocated, when changeID == "*") byte extents.
func (d *Driver) QueryCBTExtents(
	ctx context.Context,
	vmID string,
	snap driver.SnapshotRef,
	diskKey int32,
	diskCapacityBytes int64,
	changeID string,
) ([]driver.DiskExtent, error) {
	if err := d.ensureConnected(); err != nil {
		return nil, err
	}
	if changeID == "" {
		changeID = "*"
	}

	vmRef := types.ManagedObjectReference{Type: "VirtualMachine", Value: vmID}
	snapRef := types.ManagedObjectReference{Type: "VirtualMachineSnapshot", Value: snap.MoRef}

	var raw []driver.DiskExtent
	var offset int64
	for offset < diskCapacityBytes {
		req := types.QueryChangedDiskAreas{
			This:        vmRef,
			Snapshot:    &snapRef,
			DeviceKey:   diskKey,
			StartOffset: offset,
			ChangeId:    changeID,
		}
		resp, err := methods.QueryChangedDiskAreas(ctx, d.client.Client, &req)
		if err != nil {
			msg := strings.ToLower(err.Error())
			if strings.Contains(msg, "changeid") || strings.Contains(msg, "filefault") || strings.Contains(msg, "invalidargument") {
				return nil, fmt.Errorf("%w: %v", ErrCBTResetRequired, err)
			}
			return nil, fmt.Errorf("QueryChangedDiskAreas(disk=%d, offset=%d): %w", diskKey, offset, err)
		}

		info := resp.Returnval
		for _, area := range info.ChangedArea {
			if area.Length > 0 {
				raw = append(raw, driver.DiskExtent{
					Offset: area.Start,
					Length: area.Length,
				})
			}
		}

		next := info.StartOffset + info.Length
		if next <= offset {
			break
		}
		offset = next
	}

	return coalesceAndSplitExtents(raw, cbtMaxGapBytes, cbtMaxChunkBytes), nil
}

// OpenDatastoreRange opens a byte-range HTTP stream against a datastore file (e.g. frozen -flat.vmdk).
func (d *Driver) OpenDatastoreRange(
	ctx context.Context,
	dsName string,
	relPath string,
	offset int64,
	length int64,
) (io.ReadCloser, error) {
	if err := d.ensureConnected(); err != nil {
		return nil, err
	}
	if length <= 0 {
		return io.NopCloser(strings.NewReader("")), nil
	}

	finder := find.NewFinder(d.client.Client, true)
	dc, err := finder.DefaultDatacenter(ctx)
	if err != nil {
		return nil, fmt.Errorf("find default datacenter: %w", err)
	}
	finder.SetDatacenter(dc)

	ds, err := finder.Datastore(ctx, dsName)
	if err != nil {
		return nil, fmt.Errorf("find datastore %q: %w", dsName, err)
	}

	u, ticket, err := ds.ServiceTicket(ctx, relPath, http.MethodGet)
	if err != nil {
		return nil, fmt.Errorf("datastore service ticket: %w", err)
	}

	param := soap.DefaultDownload
	param.Ticket = ticket
	param.Headers = map[string]string{
		"Range": fmt.Sprintf("bytes=%d-%d", offset, offset+length-1),
	}

	res, err := d.client.Client.DownloadRequest(ctx, u, &param)
	if err != nil {
		return nil, fmt.Errorf("datastore range request %s [%d..%d]: %w", relPath, offset, offset+length-1, err)
	}

	switch res.StatusCode {
	case http.StatusPartialContent:
		return res.Body, nil
	case http.StatusOK:
		// Server ignored Range header and sent full body; skip to offset and limit.
		if offset > 0 {
			if _, err := io.CopyN(io.Discard, res.Body, offset); err != nil {
				_ = res.Body.Close()
				return nil, fmt.Errorf("skip full response to offset %d: %w", offset, err)
			}
		}
		return struct {
			io.Reader
			io.Closer
		}{
			Reader: io.LimitReader(res.Body, length),
			Closer: res.Body,
		}, nil
	default:
		_ = res.Body.Close()
		return nil, fmt.Errorf("datastore range GET %s returned HTTP %s", relPath, res.Status)
	}
}

// OpenDatastoreFile opens a full read stream for a datastore file via HTTPS (works even on Free ESXi).
func (d *Driver) OpenDatastoreFile(ctx context.Context, dsName, relPath string) (io.ReadCloser, int64, error) {
	if err := d.ensureConnected(); err != nil {
		return nil, 0, err
	}
	finder := find.NewFinder(d.client.Client, true)
	dc, err := finder.DefaultDatacenter(ctx)
	if err != nil {
		return nil, 0, fmt.Errorf("find default datacenter: %w", err)
	}
	finder.SetDatacenter(dc)

	ds, err := finder.Datastore(ctx, dsName)
	if err != nil {
		return nil, 0, fmt.Errorf("find datastore %q: %w", dsName, err)
	}
	return ds.Download(ctx, relPath, &soap.DefaultDownload)
}

// GetChangedAreas satisfies driver.HypervisorDriver interface for CBT queries with a default snapshot lookup.
func (d *Driver) GetChangedAreas(ctx context.Context, vmID, diskKey, changeID string) ([]driver.DiskExtent, error) {
	return nil, errors.New("use QueryCBTExtents with an active snapshot reference")
}

// coalesceAndSplitExtents merges nearby extents to reduce HTTP round-trips and caps max extent size.
func coalesceAndSplitExtents(in []driver.DiskExtent, maxGap, maxSize int64) []driver.DiskExtent {
	if len(in) == 0 {
		return nil
	}

	var merged []driver.DiskExtent
	cur := in[0]
	for i := 1; i < len(in); i++ {
		next := in[i]
		curEnd := cur.Offset + cur.Length
		if next.Offset <= curEnd+maxGap && (next.Offset+next.Length)-cur.Offset <= maxSize {
			newEnd := max(curEnd, next.Offset+next.Length)
			cur.Length = newEnd - cur.Offset
			continue
		}
		merged = append(merged, cur)
		cur = next
	}
	merged = append(merged, cur)

	var out []driver.DiskExtent
	for _, ext := range merged {
		if maxSize <= 0 || ext.Length <= maxSize {
			out = append(out, ext)
			continue
		}
		off := ext.Offset
		rem := ext.Length
		for rem > 0 {
			chunk := min(rem, maxSize)
			out = append(out, driver.DiskExtent{Offset: off, Length: chunk})
			off += chunk
			rem -= chunk
		}
	}
	return out
}
