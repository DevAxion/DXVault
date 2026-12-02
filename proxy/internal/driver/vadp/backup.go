package vadp

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/devaxion/dxvault/proxy/internal/driver"
	"github.com/vmware/govmomi/find"
	"github.com/vmware/govmomi/nfc"
	"github.com/vmware/govmomi/object"
	"github.com/vmware/govmomi/vim25/methods"
	"github.com/vmware/govmomi/vim25/mo"
	"github.com/vmware/govmomi/vim25/soap"
	"github.com/vmware/govmomi/vim25/types"
)

// ResolveVM finds a VM by MoRef value (e.g. "3", "vm-12") or exact VM name.
func (d *Driver) ResolveVM(ctx context.Context, vmIdentifier string) (*object.VirtualMachine, driver.VMInfo, error) {
	if err := d.ensureConnected(); err != nil {
		return nil, driver.VMInfo{}, err
	}
	vms, err := d.fetchVMs(ctx)
	if err != nil {
		return nil, driver.VMInfo{}, err
	}

	target := strings.TrimSpace(vmIdentifier)
	for _, vm := range vms {
		if vm.MoRef == target || strings.EqualFold(vm.Name, target) {
			ref := types.ManagedObjectReference{Type: "VirtualMachine", Value: vm.MoRef}
			return object.NewVirtualMachine(d.client.Client, ref), vm, nil
		}
	}
	return nil, driver.VMInfo{}, fmt.Errorf("VM %q not found", vmIdentifier)
}

// CreateSnapshot creates a crash-consistent or quiesced VMware snapshot without VM memory.
func (d *Driver) CreateSnapshot(ctx context.Context, vmID, name string, quiesce bool) (driver.SnapshotRef, error) {
	if err := d.ensureConnected(); err != nil {
		return driver.SnapshotRef{}, err
	}

	ref := types.ManagedObjectReference{Type: "VirtualMachine", Value: vmID}
	vm := object.NewVirtualMachine(d.client.Client, ref)

	task, err := vm.CreateSnapshot(ctx, name, "DXVault backup snapshot", false, quiesce)
	if err != nil {
		return driver.SnapshotRef{}, fmt.Errorf("start CreateSnapshot: %w", err)
	}

	info, err := task.WaitForResult(ctx, nil)
	if err != nil {
		return driver.SnapshotRef{}, fmt.Errorf("CreateSnapshot failed: %w", err)
	}

	snapRef, ok := info.Result.(types.ManagedObjectReference)
	if !ok {
		return driver.SnapshotRef{}, errors.New("CreateSnapshot did not return a snapshot ManagedObjectReference")
	}

	return driver.SnapshotRef{
		MoRef: snapRef.Value,
		Name:  name,
	}, nil
}

// DeleteSnapshot removes and consolidates a specific VMware snapshot by MoRef.
func (d *Driver) DeleteSnapshot(ctx context.Context, vmID string, snap driver.SnapshotRef) error {
	if err := d.ensureConnected(); err != nil {
		return err
	}
	if snap.MoRef == "" {
		return errors.New("snapshot MoRef is empty")
	}

	req := types.RemoveSnapshot_Task{
		This:           types.ManagedObjectReference{Type: "VirtualMachineSnapshot", Value: snap.MoRef},
		RemoveChildren: false,
		Consolidate:    types.NewBool(true),
	}
	res, err := methods.RemoveSnapshot_Task(ctx, d.client.Client, &req)
	if err != nil {
		return fmt.Errorf("start RemoveSnapshot: %w", err)
	}
	task := object.NewTask(d.client.Client, res.Returnval)
	if err := task.Wait(ctx); err != nil {
		return fmt.Errorf("RemoveSnapshot failed: %w", err)
	}
	return nil
}

// ExportSnapshotDisks streams VM disks using ExportSnapshot (vSphere 6.5+),
// falling back to ExportVm (ESXi 6.0 poweredOff) or Datastore HTTP download (ESXi 6.0 poweredOn).
func (d *Driver) ExportSnapshotDisks(
	ctx context.Context,
	vmID string,
	snap driver.SnapshotRef,
	fn func(diskIndex int, itemPath string, reportedBytes int64, body io.Reader) error,
) error {
	if err := d.ensureConnected(); err != nil {
		return err
	}

	vmRef := types.ManagedObjectReference{Type: "VirtualMachine", Value: vmID}
	vm := object.NewVirtualMachine(d.client.Client, vmRef)
	snapRef := types.ManagedObjectReference{Type: "VirtualMachineSnapshot", Value: snap.MoRef}

	lease, err := vm.ExportSnapshot(ctx, &snapRef)
	if err == nil {
		return d.streamNfcLease(ctx, lease, fn)
	}

	if !isNotSupportedErr(err) {
		return fmt.Errorf("ExportSnapshot: %w", err)
	}

	fmt.Fprintf(os.Stderr, "  ExportSnapshot not supported on this host; trying ExportVm HttpNfcLease...\n")
	lease, exportErr := vm.Export(ctx)
	if exportErr == nil {
		return d.streamNfcLease(ctx, lease, fn)
	}

	fmt.Fprintf(os.Stderr, "  ExportVm unavailable (%v); falling back to Datastore HTTPS snapshot backing download...\n", exportErr)
	return d.exportViaDatastoreHTTP(ctx, vmRef, fn)
}

func (d *Driver) streamNfcLease(
	ctx context.Context,
	lease *nfc.Lease,
	fn func(diskIndex int, itemPath string, reportedBytes int64, body io.Reader) error,
) error {
	info, err := lease.Wait(ctx, nil)
	if err != nil {
		_ = lease.Abort(context.Background(), nil)
		return fmt.Errorf("wait HttpNfcLease: %w", err)
	}

	updater := lease.StartUpdater(ctx, info)
	defer updater.Done()

	diskIdx := 0
	for _, item := range info.Items {
		if !strings.HasSuffix(strings.ToLower(item.Path), ".vmdk") {
			continue
		}

		opts := soap.DefaultDownload
		opts.Progress = item
		rc, contentLen, err := d.client.Client.Download(ctx, item.URL, &opts)
		if err != nil {
			_ = lease.Abort(context.Background(), nil)
			return fmt.Errorf("open NFC stream for %s: %w", item.Path, err)
		}

		reported := contentLen
		if reported <= 0 {
			reported = item.Size
		}

		cbErr := fn(diskIdx, item.Path, reported, rc)
		closeErr := rc.Close()
		if cbErr != nil {
			_ = lease.Abort(context.Background(), nil)
			return cbErr
		}
		if closeErr != nil {
			_ = lease.Abort(context.Background(), nil)
			return fmt.Errorf("close NFC stream for %s: %w", item.Path, closeErr)
		}
		diskIdx++
	}

	if diskIdx == 0 {
		_ = lease.Abort(context.Background(), nil)
		return errors.New("HttpNfcLease returned no VMDK disk items")
	}

	if err := lease.Complete(ctx); err != nil {
		return fmt.Errorf("complete HttpNfcLease: %w", err)
	}
	return nil
}

func (d *Driver) exportViaDatastoreHTTP(
	ctx context.Context,
	vmRef types.ManagedObjectReference,
	fn func(diskIndex int, itemPath string, reportedBytes int64, body io.Reader) error,
) error {
	var vmMO mo.VirtualMachine
	if err := d.client.RetrieveOne(ctx, vmRef, []string{"config.hardware.device"}, &vmMO); err != nil {
		return fmt.Errorf("retrieve VM devices for datastore download: %w", err)
	}
	if vmMO.Config == nil {
		return errors.New("VM config unavailable for datastore download")
	}

	finder := find.NewFinder(d.client.Client, true)
	dc, err := finder.DefaultDatacenter(ctx)
	if err != nil {
		return fmt.Errorf("find default datacenter: %w", err)
	}
	finder.SetDatacenter(dc)

	diskIdx := 0
	for _, dev := range vmMO.Config.Hardware.Device {
		vd, ok := dev.(*types.VirtualDisk)
		if !ok {
			continue
		}

		frozenDescriptor := frozenParentFileName(vd.Backing)
		if frozenDescriptor == "" {
			return fmt.Errorf("disk %d has no frozen parent backing for ESXi 6.0 hot download", vd.Key)
		}

		dsName, relDescPath, ok := parseDatastoreFilePath(frozenDescriptor)
		if !ok {
			return fmt.Errorf("cannot parse datastore path %q", frozenDescriptor)
		}

		ds, err := finder.Datastore(ctx, dsName)
		if err != nil {
			return fmt.Errorf("find datastore %q: %w", dsName, err)
		}

		// ESXi stores the raw disk data in <name>-flat.vmdk for FlatVer2 disks.
		flatPath := strings.TrimSuffix(relDescPath, ".vmdk") + "-flat.vmdk"
		rc, contentLen, err := ds.Download(ctx, flatPath, &soap.DefaultDownload)
		if err != nil {
			// Fallback to descriptor path if disk is sparse/single-file.
			rc, contentLen, err = ds.Download(ctx, relDescPath, &soap.DefaultDownload)
			if err != nil {
				return fmt.Errorf("download %q from datastore %q: %w", flatPath, dsName, err)
			}
			flatPath = relDescPath
		}

		reported := contentLen
		if reported <= 0 {
			reported = vd.CapacityInBytes
		}

		cbErr := fn(diskIdx, fmt.Sprintf("[%s] %s", dsName, flatPath), reported, rc)
		closeErr := rc.Close()
		if cbErr != nil {
			return cbErr
		}
		if closeErr != nil {
			return fmt.Errorf("close datastore stream %s: %w", flatPath, closeErr)
		}
		diskIdx++
	}

	if diskIdx == 0 {
		return errors.New("no virtual disks found on VM")
	}
	return nil
}

func frozenParentFileName(backing types.BaseVirtualDeviceBackingInfo) string {
	switch b := backing.(type) {
	case *types.VirtualDiskFlatVer2BackingInfo:
		if b.Parent != nil {
			return b.Parent.FileName
		}
		return b.FileName
	case *types.VirtualDiskSparseVer2BackingInfo:
		if b.Parent != nil {
			return b.Parent.FileName
		}
		return b.FileName
	default:
		return ""
	}
}

func parseDatastoreFilePath(vmdkPath string) (dsName, relPath string, ok bool) {
	if !strings.HasPrefix(vmdkPath, "[") {
		return "", "", false
	}
	end := strings.Index(vmdkPath, "]")
	if end <= 1 {
		return "", "", false
	}
	dsName = vmdkPath[1:end]
	relPath = strings.TrimSpace(vmdkPath[end+1:])
	relPath = strings.TrimPrefix(relPath, "/")
	return dsName, relPath, relPath != ""
}

func isNotSupportedErr(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "not supported on the object") || strings.Contains(msg, "notsupported")
}

// CleanupVM cancels any running cancelable tasks for the VM and removes leftover dxvault-* snapshots.
func (d *Driver) CleanupVM(ctx context.Context, vmID string) ([]string, error) {
	if err := d.ensureConnected(); err != nil {
		return nil, err
	}

	var actions []string

	// 1. Inspect recent tasks on TaskManager for running tasks targeting this VM.
	if d.client.ServiceContent.TaskManager != nil {
		var tm mo.TaskManager
		if err := d.client.RetrieveOne(ctx, *d.client.ServiceContent.TaskManager, []string{"recentTask"}, &tm); err == nil {
			for _, tRef := range tm.RecentTask {
				var t mo.Task
				if err := d.client.RetrieveOne(ctx, tRef, []string{"info"}, &t); err != nil {
					continue
				}
				state := t.Info.State
				if state != types.TaskInfoStateRunning && state != types.TaskInfoStateQueued {
					continue
				}
				entityMatch := t.Info.Entity != nil && t.Info.Entity.Value == vmID
				if !entityMatch {
					continue
				}
				actions = append(actions, fmt.Sprintf("Found active task: %s (%s, cancelable=%v)", t.Info.DescriptionId, state, t.Info.Cancelable))
				if t.Info.Cancelable {
					_, cerr := methods.CancelTask(ctx, d.client.Client, &types.CancelTask{This: tRef})
					if cerr != nil {
						actions = append(actions, fmt.Sprintf("CancelTask error: %v", cerr))
					} else {
						actions = append(actions, fmt.Sprintf("Cancelled task %s", tRef.Value))
					}
				}
			}
		}
	}

	// 2. Remove any leftover dxvault-* snapshots on this VM.
	vmRef := types.ManagedObjectReference{Type: "VirtualMachine", Value: vmID}
	var vmMO mo.VirtualMachine
	if err := d.client.RetrieveOne(ctx, vmRef, []string{"snapshot"}, &vmMO); err != nil {
		return actions, fmt.Errorf("retrieve VM snapshots: %w", err)
	}
	if vmMO.Snapshot != nil {
		var dxSnaps []driver.SnapshotRef
		collectDXSnapshots(vmMO.Snapshot.RootSnapshotList, &dxSnaps)
		for _, s := range dxSnaps {
			if err := d.DeleteSnapshot(ctx, vmID, s); err != nil {
				actions = append(actions, fmt.Sprintf("DeleteSnapshot %s failed: %v", s.Name, err))
				return actions, err
			}
			actions = append(actions, fmt.Sprintf("Removed snapshot %s (%s)", s.Name, s.MoRef))
		}
	}

	if len(actions) == 0 {
		actions = append(actions, "No active tasks or dxvault snapshots found on VM.")
	}
	return actions, nil
}

func collectDXSnapshots(trees []types.VirtualMachineSnapshotTree, out *[]driver.SnapshotRef) {
	for _, node := range trees {
		collectDXSnapshots(node.ChildSnapshotList, out)
		if strings.HasPrefix(node.Name, "dxvault-") {
			*out = append(*out, driver.SnapshotRef{
				MoRef: node.Snapshot.Value,
				Name:  node.Name,
			})
		}
	}
}
