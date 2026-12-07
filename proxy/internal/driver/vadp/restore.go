package vadp

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/devaxion/dxvault/proxy/internal/repo"
	"github.com/vmware/govmomi/find"
	"github.com/vmware/govmomi/nfc"
	"github.com/vmware/govmomi/object"
	"github.com/vmware/govmomi/view"
	"github.com/vmware/govmomi/vim25/mo"
	"github.com/vmware/govmomi/vim25/soap"
	"github.com/vmware/govmomi/vim25/types"
)

// TargetDatastore describes an accessible datastore on the target ESXi/vCenter.
type TargetDatastore struct {
	Name          string   `json:"name"`
	Type          string   `json:"type"`
	CapacityBytes int64    `json:"capacity_bytes"`
	FreeBytes     int64    `json:"free_bytes"`
	Hosts         []string `json:"hosts,omitempty"`
}

// TargetResources aggregates datastores, networks, and compute hosts available for direct restore.
type TargetResources struct {
	Datastores []TargetDatastore `json:"datastores"`
	Networks   []string          `json:"networks"`
	Hosts      []string          `json:"hosts,omitempty"`
}

// DirectRestoreSpec configures creating and restoring a VM directly onto ESXi/vCenter.
type DirectRestoreSpec struct {
	VMName        string
	HostName      string
	DatastoreName string
	NetworkName   string
	NumCPUs       int32
	MemoryMB      int64
	GuestID       string
	Firmware      string
	Controller    string
	PowerOn       bool
	OnProgress    func(diskIdx int, label string, doneBytes, totalBytes int64)
}

// DirectRestoreResult reports the created VM MoRef and restored disks.
type DirectRestoreResult struct {
	VMMoRef       string `json:"vm_moref"`
	VMName        string `json:"vm_name"`
	DatastoreName string `json:"datastore_name"`
	DiskCount     int    `json:"disk_count"`
	PoweredOn     bool   `json:"powered_on"`
}

// ListTargetResources returns accessible datastores and networks on the connected target.
func (d *Driver) ListTargetResources(ctx context.Context) (TargetResources, error) {
	if err := d.ensureConnected(); err != nil {
		return TargetResources{}, err
	}

	m := view.NewManager(d.client.Client)

	hostView, err := m.CreateContainerView(ctx, d.client.ServiceContent.RootFolder, []string{"HostSystem"}, true)
	if err != nil {
		return TargetResources{}, fmt.Errorf("create HostSystem view: %w", err)
	}
	defer hostView.Destroy(ctx)

	var hostMOs []mo.HostSystem
	if err := hostView.Retrieve(ctx, []string{"HostSystem"}, []string{"name", "runtime.connectionState"}, &hostMOs); err != nil {
		return TargetResources{}, fmt.Errorf("retrieve hosts: %w", err)
	}

	hostByID := make(map[string]string, len(hostMOs))
	var hosts []string
	for _, h := range hostMOs {
		if h.Name == "" {
			continue
		}
		if h.Runtime.ConnectionState == types.HostSystemConnectionStateConnected || h.Runtime.ConnectionState == "" {
			hostByID[h.Self.Value] = h.Name
			hosts = append(hosts, h.Name)
		}
	}
	// Fallback if ConnectionState checks above filtered everything (e.g. grey/yellow connected states).
	if len(hosts) == 0 {
		for _, h := range hostMOs {
			if h.Name != "" {
				hostByID[h.Self.Value] = h.Name
				hosts = append(hosts, h.Name)
			}
		}
	}
	sort.Slice(hosts, func(i, j int) bool { return strings.ToLower(hosts[i]) < strings.ToLower(hosts[j]) })

	dsView, err := m.CreateContainerView(ctx, d.client.ServiceContent.RootFolder, []string{"Datastore"}, true)
	if err != nil {
		return TargetResources{}, fmt.Errorf("create Datastore view: %w", err)
	}
	defer dsView.Destroy(ctx)

	var dsMOs []mo.Datastore
	if err := dsView.Retrieve(ctx, []string{"Datastore"}, []string{"name", "summary", "host"}, &dsMOs); err != nil {
		return TargetResources{}, fmt.Errorf("retrieve datastores: %w", err)
	}

	var datastores []TargetDatastore
	for _, ds := range dsMOs {
		if !ds.Summary.Accessible {
			continue
		}
		var dsHosts []string
		for _, hm := range ds.Host {
			if hm.MountInfo.Accessible != nil && !*hm.MountInfo.Accessible {
				continue
			}
			if hn, ok := hostByID[hm.Key.Value]; ok {
				dsHosts = append(dsHosts, hn)
			}
		}
		sort.Slice(dsHosts, func(i, j int) bool { return strings.ToLower(dsHosts[i]) < strings.ToLower(dsHosts[j]) })
		datastores = append(datastores, TargetDatastore{
			Name:          ds.Name,
			Type:          ds.Summary.Type,
			CapacityBytes: ds.Summary.Capacity,
			FreeBytes:     ds.Summary.FreeSpace,
			Hosts:         dsHosts,
		})
	}
	sort.Slice(datastores, func(i, j int) bool {
		return strings.ToLower(datastores[i].Name) < strings.ToLower(datastores[j].Name)
	})

	netView, err := m.CreateContainerView(ctx, d.client.ServiceContent.RootFolder, []string{"Network"}, true)
	if err != nil {
		return TargetResources{}, fmt.Errorf("create Network view: %w", err)
	}
	defer netView.Destroy(ctx)

	var netMOs []mo.Network
	if err := netView.Retrieve(ctx, []string{"Network"}, []string{"name"}, &netMOs); err != nil {
		return TargetResources{}, fmt.Errorf("retrieve networks: %w", err)
	}

	seenNet := make(map[string]bool)
	var networks []string
	for _, n := range netMOs {
		if n.Name != "" && !seenNet[n.Name] {
			seenNet[n.Name] = true
			networks = append(networks, n.Name)
		}
	}
	sort.Strings(networks)

	return TargetResources{
		Datastores: datastores,
		Networks:   networks,
		Hosts:      hosts,
	}, nil
}

// RestoreBackupToESXi creates a new VM on ESXi/vCenter and uploads all disks from the repository backup.
func (d *Driver) RestoreBackupToESXi(
	ctx context.Context,
	r *repo.Repo,
	manifest repo.BackupManifest,
	spec DirectRestoreSpec,
) (DirectRestoreResult, error) {
	if err := d.ensureConnected(); err != nil {
		return DirectRestoreResult{}, err
	}
	if strings.TrimSpace(spec.VMName) == "" || strings.TrimSpace(spec.DatastoreName) == "" {
		return DirectRestoreResult{}, errors.New("VMName and DatastoreName are required")
	}
	if len(manifest.Disks) == 0 {
		return DirectRestoreResult{}, errors.New("backup manifest contains no disks")
	}
	if spec.NumCPUs <= 0 {
		spec.NumCPUs = 2
	}
	if spec.MemoryMB <= 0 {
		spec.MemoryMB = 4096
	}
	if strings.TrimSpace(spec.GuestID) == "" {
		spec.GuestID = "otherGuest64"
	}

	finder := find.NewFinder(d.client.Client, true)
	dc, err := finder.DefaultDatacenter(ctx)
	if err != nil {
		return DirectRestoreResult{}, fmt.Errorf("find default datacenter: %w", err)
	}
	finder.SetDatacenter(dc)

	folders, err := dc.Folders(ctx)
	if err != nil {
		return DirectRestoreResult{}, fmt.Errorf("get datacenter folders: %w", err)
	}
	ds, err := finder.Datastore(ctx, spec.DatastoreName)
	if err != nil {
		return DirectRestoreResult{}, fmt.Errorf("find datastore %q: %w", spec.DatastoreName, err)
	}
	rp, host, err := d.resolvePlacementForHostAndDatastore(ctx, finder, ds, spec.HostName)
	if err != nil {
		return DirectRestoreResult{}, err
	}

	var netObj object.NetworkReference
	if strings.TrimSpace(spec.NetworkName) != "" {
		netObj, err = finder.Network(ctx, spec.NetworkName)
		if err != nil {
			return DirectRestoreResult{}, fmt.Errorf("find network %q: %w", spec.NetworkName, err)
		}
	}

	if manifest.DiskFormat == "" || manifest.DiskFormat == "stream-vmdk" {
		return d.restoreStreamVMDKViaImport(ctx, r, manifest, spec, folders.VmFolder, rp, ds, host, netObj)
	}
	return d.restoreRawDisksViaCreateVM(ctx, r, manifest, spec, folders.VmFolder, rp, ds, host, netObj)
}

func (d *Driver) restoreStreamVMDKViaImport(
	ctx context.Context,
	r *repo.Repo,
	manifest repo.BackupManifest,
	spec DirectRestoreSpec,
	vmFolder *object.Folder,
	rp *object.ResourcePool,
	ds *object.Datastore,
	host *object.HostSystem,
	netObj object.NetworkReference,
) (DirectRestoreResult, error) {
	cfgSpec, ovfItems := buildVMConfigSpec(ctx, manifest, spec, ds.Reference(), netObj)
	importSpec := &types.VirtualMachineImportSpec{
		ConfigSpec: cfgSpec,
	}

	lease, err := rp.ImportVApp(ctx, importSpec, vmFolder, host)
	if err != nil {
		return DirectRestoreResult{}, fmt.Errorf("ImportVApp: %w", err)
	}

	info, err := lease.Wait(ctx, ovfItems)
	if err != nil {
		_ = lease.Abort(context.Background(), nil)
		return DirectRestoreResult{}, fmt.Errorf("wait ImportVApp HttpNfcLease: %w", err)
	}

	items := info.Items
	if len(items) == 0 && len(info.DeviceUrl) > 0 {
		for i, devURL := range info.DeviceUrl {
			if i >= len(ovfItems) {
				break
			}
			u, parseErr := d.client.Client.ParseURL(devURL.Url)
			if parseErr != nil {
				_ = lease.Abort(context.Background(), nil)
				return DirectRestoreResult{}, parseErr
			}
			if devURL.SslThumbprint != "" {
				d.client.Client.SetThumbprint(u.Host, devURL.SslThumbprint)
			}
			items = append(items, nfc.NewFileItem(u, ovfItems[i]))
		}
		info.Items = items
	}
	if len(items) != len(manifest.Disks) {
		_ = lease.Abort(context.Background(), nil)
		return DirectRestoreResult{}, fmt.Errorf("HttpNfcLease returned %d upload target(s) for %d disk(s)", len(items), len(manifest.Disks))
	}

	updater := lease.StartUpdater(ctx, info)
	defer updater.Done()

	var totalStream int64
	for _, dsk := range manifest.Disks {
		totalStream += dsk.StreamBytes
	}
	var uploadedBase int64

	for i, dsk := range manifest.Disks {
		fmt.Fprintf(os.Stderr, "  -> Uploading %s (%s) via HttpNfcLease...\n", dsk.Label, formatBytesSimple(dsk.StreamBytes))
		pr, pw := io.Pipe()
		restoreErrCh := make(chan error, 1)
		go func(idx int) {
			_, wErr := r.RestoreDisk(manifest.BackupID, idx, pw)
			_ = pw.CloseWithError(wErr)
			restoreErrCh <- wErr
		}(i)

		reader := newRestoreProgressReader(pr, i, dsk.Label, uploadedBase, max(totalStream, dsk.StreamBytes), spec.OnProgress)
		upErr := lease.Upload(ctx, items[i], reader, soap.Upload{
			ContentLength: dsk.StreamBytes,
		})
		reader.Flush()
		_ = pr.Close()
		rErr := <-restoreErrCh
		if upErr != nil {
			_ = lease.Abort(context.Background(), nil)
			return DirectRestoreResult{}, fmt.Errorf("upload %s: %w", dsk.Label, upErr)
		}
		if rErr != nil {
			_ = lease.Abort(context.Background(), nil)
			return DirectRestoreResult{}, fmt.Errorf("read backup %s: %w", dsk.Label, rErr)
		}
		uploadedBase += dsk.StreamBytes
	}

	var leaseMO mo.HttpNfcLease
	_ = d.client.RetrieveOne(ctx, lease.Reference(), []string{"info"}, &leaseMO)

	if err := lease.Complete(ctx); err != nil {
		return DirectRestoreResult{}, fmt.Errorf("complete ImportVApp lease: %w", err)
	}

	vmMoRef := ""
	if leaseMO.Info != nil {
		vmMoRef = leaseMO.Info.Entity.Value
	}
	if vmMoRef == "" && info != nil {
		vmMoRef = info.Entity.Value
	}

	poweredOn := false
	if spec.PowerOn && vmMoRef != "" {
		vm := object.NewVirtualMachine(d.client.Client, types.ManagedObjectReference{Type: "VirtualMachine", Value: vmMoRef})
		if err := powerOnWithStateRetry(ctx, vm); err != nil {
			return DirectRestoreResult{}, fmt.Errorf("VM created (%s) but PowerOn failed: %w", vmMoRef, err)
		}
		poweredOn = true
	}

	return DirectRestoreResult{
		VMMoRef:       vmMoRef,
		VMName:        spec.VMName,
		DatastoreName: spec.DatastoreName,
		DiskCount:     len(manifest.Disks),
		PoweredOn:     poweredOn,
	}, nil
}

func (d *Driver) restoreRawDisksViaCreateVM(
	ctx context.Context,
	r *repo.Repo,
	manifest repo.BackupManifest,
	spec DirectRestoreSpec,
	vmFolder *object.Folder,
	rp *object.ResourcePool,
	ds *object.Datastore,
	host *object.HostSystem,
	netObj object.NetworkReference,
) (DirectRestoreResult, error) {
	vdisks := make([]*repo.VirtualDisk, 0, len(manifest.Disks))
	closeAll := func() {
		for _, vd := range vdisks {
			_ = vd.Close()
		}
	}
	defer closeAll()

	var totalSize int64
	for i := range manifest.Disks {
		vd, err := r.OpenVirtualDisk(manifest.BackupID, i)
		if err != nil {
			return DirectRestoreResult{}, fmt.Errorf("open virtual disk #%d: %w", i, err)
		}
		vdisks = append(vdisks, vd)
		totalSize += vd.Size()
	}

	if (spec.GuestID == "" || spec.GuestID == "otherGuest64") && manifest.GuestID != "" {
		spec.GuestID = manifest.GuestID
	}
	if spec.Firmware == "" {
		spec.Firmware = manifest.Firmware
	}
	if spec.Controller == "" {
		spec.Controller = manifest.Controller
	}
	if (spec.Controller == "" || spec.Firmware == "" || spec.GuestID == "" || spec.GuestID == "otherGuest64") && manifest.VMMoRef != "" {
		srcGuest, srcFw, srcCtrl := d.InspectSourceVMHardware(ctx, manifest.VMMoRef)
		if (spec.GuestID == "" || spec.GuestID == "otherGuest64") && srcGuest != "" {
			spec.GuestID = srcGuest
		}
		if spec.Firmware == "" && srcFw != "" {
			spec.Firmware = srcFw
		}
		if spec.Controller == "" && srcCtrl != "" {
			spec.Controller = srcCtrl
		}
	}
	if spec.Firmware == "" && len(vdisks) > 0 {
		spec.Firmware = vdisks[0].DetectBootFirmware()
	}
	spec.Controller, _ = NormalizeController(spec.Controller, spec.GuestID)

	cfgSpec, _ := buildVMConfigSpec(ctx, manifest, spec, ds.Reference(), netObj)

	fmt.Fprintf(os.Stderr, "[1/3] Creating VM %q (firmware=%s) on datastore %q...\n", spec.VMName, spec.Firmware, spec.DatastoreName)
	task, err := vmFolder.CreateVM(ctx, cfgSpec, rp, host)
	if err != nil {
		return DirectRestoreResult{}, fmt.Errorf("start CreateVM: %w", err)
	}
	taskInfo, err := task.WaitForResult(ctx, nil)
	if err != nil {
		return DirectRestoreResult{}, fmt.Errorf("CreateVM failed: %w", err)
	}
	vmRef, ok := taskInfo.Result.(types.ManagedObjectReference)
	if !ok {
		return DirectRestoreResult{}, errors.New("CreateVM did not return ManagedObjectReference")
	}

	var vmMO mo.VirtualMachine
	if err := d.client.RetrieveOne(ctx, vmRef, []string{"config.hardware.device"}, &vmMO); err != nil {
		return DirectRestoreResult{}, fmt.Errorf("retrieve created VM devices: %w", err)
	}

	var createdFlatPaths []string
	for _, dev := range vmMO.Config.Hardware.Device {
		vd, ok := dev.(*types.VirtualDisk)
		if !ok {
			continue
		}
		info := extractDiskInfo(vd)
		_, relDesc, ok := parseDatastoreFilePath(info.FileName)
		if !ok {
			return DirectRestoreResult{}, fmt.Errorf("unexpected created disk path %q", info.FileName)
		}
		createdFlatPaths = append(createdFlatPaths, strings.TrimSuffix(relDesc, ".vmdk")+"-flat.vmdk")
	}
	if len(createdFlatPaths) != len(manifest.Disks) {
		return DirectRestoreResult{}, fmt.Errorf("created VM has %d disk(s), expected %d", len(createdFlatPaths), len(manifest.Disks))
	}

	var uploadedBase int64
	fmt.Fprintf(os.Stderr, "[2/3] Streaming %d encrypted disk(s) directly to datastore (0 temp space)...\n", len(manifest.Disks))
	for i, dsk := range manifest.Disks {
		vd := vdisks[i]
		fileSize := vd.Size()
		fmt.Fprintf(os.Stderr, "  -> Streaming %s (%s) -> [%s] %s...\n", dsk.Label, formatBytesSimple(fileSize), spec.DatastoreName, createdFlatPaths[i])
		reader := newRestoreProgressReader(vd.NewStreamReader(), i, dsk.Label, uploadedBase, max(totalSize, uploadedBase+fileSize), spec.OnProgress)
		upErr := ds.Upload(ctx, reader, createdFlatPaths[i], &soap.Upload{
			Method:        http.MethodPut,
			ContentLength: fileSize,
			Headers: map[string]string{
				"Overwrite": "t",
			},
		})
		reader.Flush()
		if upErr != nil {
			vm := object.NewVirtualMachine(d.client.Client, vmRef)
			if dt, dErr := vm.Destroy(context.Background()); dErr == nil {
				_ = dt.Wait(context.Background())
			}
			return DirectRestoreResult{}, fmt.Errorf("upload %s to datastore: %w", createdFlatPaths[i], upErr)
		}
		uploadedBase += fileSize
	}

	poweredOn := false
	if spec.PowerOn {
		fmt.Fprintf(os.Stderr, "[3/3] Powering on %s...\n", spec.VMName)
		vm := object.NewVirtualMachine(d.client.Client, vmRef)
		if err := powerOnWithStateRetry(ctx, vm); err != nil {
			return DirectRestoreResult{}, fmt.Errorf("VM restored (%s) but PowerOn failed: %w", vmRef.Value, err)
		}
		poweredOn = true
	}

	return DirectRestoreResult{
		VMMoRef:       vmRef.Value,
		VMName:        spec.VMName,
		DatastoreName: spec.DatastoreName,
		DiskCount:     len(manifest.Disks),
		PoweredOn:     poweredOn,
	}, nil
}

func buildVMConfigSpec(
	ctx context.Context,
	manifest repo.BackupManifest,
	spec DirectRestoreSpec,
	dsRef types.ManagedObjectReference,
	netObj object.NetworkReference,
) (types.VirtualMachineConfigSpec, []types.OvfFileItem) {
	const scsiKey int32 = 1000
	ctrlType, _ := NormalizeController(spec.Controller, spec.GuestID)
	ctrlDev, isSCSI := BuildControllerDevice(ctrlType, scsiKey)

	devices := []types.BaseVirtualDeviceConfigSpec{
		&types.VirtualDeviceConfigSpec{
			Operation: types.VirtualDeviceConfigSpecOperationAdd,
			Device:    ctrlDev,
		},
	}

	ovfItems := make([]types.OvfFileItem, 0, len(manifest.Disks))
	for i, dsk := range manifest.Disks {
		diskKey := int32(2000 + i)
		unit := int32(i)
		if isSCSI && unit >= 7 {
			unit++
		}
		capKB := max(dsk.CapacityBytes/1024, 1024)
		backing := &types.VirtualDiskFlatVer2BackingInfo{
			DiskMode:        "persistent",
			ThinProvisioned: types.NewBool(true),
		}
		backing.Datastore = &dsRef

		devices = append(devices, &types.VirtualDeviceConfigSpec{
			Operation:     types.VirtualDeviceConfigSpecOperationAdd,
			FileOperation: types.VirtualDeviceConfigSpecFileOperationCreate,
			Device: &types.VirtualDisk{
				VirtualDevice: types.VirtualDevice{
					Key:           diskKey,
					ControllerKey: scsiKey,
					UnitNumber:    types.NewInt32(unit),
					Backing:       backing,
				},
				CapacityInKB: capKB,
			},
		})

		ovfItems = append(ovfItems, types.OvfFileItem{
			DeviceId: strconv.Itoa(int(diskKey)),
			Path:     fmt.Sprintf("disk-%d.vmdk", i),
			Size:     dsk.StreamBytes,
		})
	}

	if netObj != nil {
		if backing, err := netObj.EthernetCardBackingInfo(ctx); err == nil {
			nic := &types.VirtualVmxnet3{}
			nic.Key = 4000
			nic.Backing = backing
			nic.AddressType = "generated"
			devices = append(devices, &types.VirtualDeviceConfigSpec{
				Operation: types.VirtualDeviceConfigSpecOperationAdd,
				Device:    nic,
			})
		}
	}

	cfg := types.VirtualMachineConfigSpec{
		Name:     spec.VMName,
		GuestId:  spec.GuestID,
		Firmware: spec.Firmware,
		NumCPUs:  spec.NumCPUs,
		MemoryMB: spec.MemoryMB,
		Files: &types.VirtualMachineFileInfo{
			VmPathName: fmt.Sprintf("[%s]", spec.DatastoreName),
		},
		DeviceChange: devices,
	}
	return cfg, ovfItems
}

func formatBytesSimple(b int64) string {
	const unit = 1024
	if b < unit {
		return fmt.Sprintf("%d B", b)
	}
	div, exp := int64(unit), 0
	for n := b / unit; n >= unit; n /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.2f %ciB", float64(b)/float64(div), "KMGTPE"[exp])
}

// resolvePlacementForDatastore selects a host that mounts the target datastore and its resource pool.
func (d *Driver) resolvePlacementForDatastore(
	ctx context.Context,
	finder *find.Finder,
	ds *object.Datastore,
) (*object.ResourcePool, *object.HostSystem, error) {
	return d.resolvePlacementForHostAndDatastore(ctx, finder, ds, "")
}

// resolvePlacementForHostAndDatastore selects the requested ESXi host (when specified) or a host
// that mounts the target datastore, along with its resource pool.
func (d *Driver) resolvePlacementForHostAndDatastore(
	ctx context.Context,
	finder *find.Finder,
	ds *object.Datastore,
	preferredHost string,
) (*object.ResourcePool, *object.HostSystem, error) {
	var dsMO mo.Datastore
	_ = d.client.RetrieveOne(ctx, ds.Reference(), []string{"host"}, &dsMO)

	if targetHost := strings.TrimSpace(preferredHost); targetHost != "" {
		m := view.NewManager(d.client.Client)
		hv, err := m.CreateContainerView(ctx, d.client.ServiceContent.RootFolder, []string{"HostSystem"}, true)
		if err != nil {
			return nil, nil, fmt.Errorf("create HostSystem view: %w", err)
		}
		defer hv.Destroy(ctx)

		var hostMOs []mo.HostSystem
		if err := hv.Retrieve(ctx, []string{"HostSystem"}, []string{"name"}, &hostMOs); err != nil {
			return nil, nil, fmt.Errorf("retrieve hosts: %w", err)
		}
		var matched *object.HostSystem
		for _, h := range hostMOs {
			if strings.EqualFold(h.Name, targetHost) {
				matched = object.NewHostSystem(d.client.Client, h.Self)
				break
			}
		}
		if matched == nil {
			return nil, nil, fmt.Errorf("target ESXi host %q tapılmadı", targetHost)
		}
		if len(dsMO.Host) > 0 {
			accessible := false
			for _, hm := range dsMO.Host {
				if hm.Key.Value == matched.Reference().Value {
					if hm.MountInfo.Accessible == nil || *hm.MountInfo.Accessible {
						accessible = true
					}
					break
				}
			}
			if !accessible {
				return nil, nil, fmt.Errorf("ESXi host %q seçilmiş datastore-a (%s) çıxışı yoxdur", targetHost, ds.Name())
			}
		}
		rp, err := matched.ResourcePool(ctx)
		if err != nil || rp == nil {
			return nil, nil, fmt.Errorf("resolve resource pool for host %q: %w", targetHost, err)
		}
		return rp, matched, nil
	}

	if len(dsMO.Host) > 0 {
		for _, hm := range dsMO.Host {
			if hm.Key.Type != "HostSystem" {
				continue
			}
			if hm.MountInfo.Accessible != nil && !*hm.MountInfo.Accessible {
				continue
			}
			host := object.NewHostSystem(d.client.Client, hm.Key)
			rp, rpErr := host.ResourcePool(ctx)
			if rpErr == nil && rp != nil {
				return rp, host, nil
			}
		}
	}

	rp, err := finder.DefaultResourcePool(ctx)
	if err != nil {
		return nil, nil, fmt.Errorf("find default resource pool: %w", err)
	}
	host, _ := finder.DefaultHostSystem(ctx)
	return rp, host, nil
}

func powerOnWithStateRetry(ctx context.Context, vm *object.VirtualMachine) error {
	const maxAttempts = 6
	var lastErr error
	for attempt := 0; attempt < maxAttempts; attempt++ {
		task, err := vm.PowerOn(ctx)
		if err == nil {
			err = task.Wait(ctx)
		}
		if err == nil {
			return nil
		}
		lastErr = err
		if !isInvalidStateErr(err) || attempt == maxAttempts-1 {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(2 * time.Second):
		}
	}
	return lastErr
}

func isInvalidStateErr(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "not allowed in the current state") || strings.Contains(msg, "invalidstate")
}

type restoreProgressReader struct {
	src        io.Reader
	diskIdx    int
	label      string
	baseOffset int64
	totalBytes int64
	readBytes  int64
	lastEmit   time.Time
	onProgress func(diskIdx int, label string, doneBytes, totalBytes int64)
}

func newRestoreProgressReader(
	src io.Reader,
	diskIdx int,
	label string,
	baseOffset int64,
	totalBytes int64,
	onProgress func(diskIdx int, label string, doneBytes, totalBytes int64),
) *restoreProgressReader {
	return &restoreProgressReader{
		src:        src,
		diskIdx:    diskIdx,
		label:      label,
		baseOffset: baseOffset,
		totalBytes: totalBytes,
		lastEmit:   time.Now(),
		onProgress: onProgress,
	}
}

func (r *restoreProgressReader) Read(p []byte) (int, error) {
	n, err := r.src.Read(p)
	if n > 0 {
		r.readBytes += int64(n)
		if r.onProgress != nil && (time.Since(r.lastEmit) >= 2*time.Second || err == io.EOF) {
			r.lastEmit = time.Now()
			r.onProgress(r.diskIdx, r.label, r.baseOffset+r.readBytes, r.totalBytes)
		}
	}
	return n, err
}

func (r *restoreProgressReader) Flush() {
	if r.onProgress != nil {
		r.onProgress(r.diskIdx, r.label, r.baseOffset+r.readBytes, r.totalBytes)
	}
}
