package vadp

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/devaxion/dxvault/proxy/internal/driver"
	"github.com/vmware/govmomi/object"
	"github.com/vmware/govmomi/vim25/methods"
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

// ExportSnapshotDisks opens an HttpNfcLease for the given snapshot and streams each VMDK disk to fn.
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
	if err != nil {
		return fmt.Errorf("ExportSnapshot: %w", err)
	}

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
