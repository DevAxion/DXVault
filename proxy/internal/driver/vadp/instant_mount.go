package vadp

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
	"time"

	"github.com/vmware/govmomi/find"
	"github.com/vmware/govmomi/object"
	"github.com/vmware/govmomi/view"
	"github.com/vmware/govmomi/vim25/mo"
	"github.com/vmware/govmomi/vim25/types"
)

// InstantMountSpec defines parameters for mounting a DXVault vPower NFS datastore on ESXi.
type InstantMountSpec struct {
	HostName      string  // optional target ESXi host name
	NfsServerIP   string  // IP of DXVault server reachable by ESXi
	NfsExportPath string  // e.g. /dxvault/<mountId>
	DatastoreName string  // e.g. DXVault-Live-<id>
	VmDirName     string  // directory base name (unused by CreateVM, kept for compat)
	VmName        string  // registered display name on ESXi
	NetworkName   string  // optional ESXi portgroup name
	NumCPUs       int32   // vCPU count
	MemoryMB      int64   // RAM in MiB
	GuestID       string  // VMware guestId (default otherGuest64)
	Firmware      string  // "bios" or "efi"
	Controller    string  // "lsisas1068", "pvscsi", "lsilogic", "sata", "nvme"
	SourceVMMoRef string  // original VM MoRef for fallback hardware detection
	DiskSizes     []int64 // byte sizes of disks/disk-<i>.vmdk
	PowerOn       bool
}

// InstantMountResult reports the mounted datastore and registered VM on ESXi.
type InstantMountResult struct {
	DatastoreName  string `json:"datastore_name"`
	DatastoreMoRef string `json:"datastore_moref"`
	HostName       string `json:"host_name"`
	VMMoRef        string `json:"vm_moref"`
	VMName         string `json:"vm_name"`
	PoweredOn      bool   `json:"powered_on"`
}

// ResolveOutboundIP determines the local IPv4 address used to reach the target endpoint.
func ResolveOutboundIP(endpoint string) (string, error) {
	raw := strings.TrimSpace(endpoint)
	if !strings.Contains(raw, "://") {
		raw = "https://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", err
	}
	host := u.Hostname()
	if host == "" {
		return "", errors.New("empty target host")
	}
	port := u.Port()
	if port == "" {
		port = "443"
	}
	c, err := net.DialTimeout("udp", net.JoinHostPort(host, port), 2*time.Second)
	if err != nil {
		return "", err
	}
	defer c.Close()
	if ua, ok := c.LocalAddr().(*net.UDPAddr); ok && ua.IP != nil {
		return ua.IP.String(), nil
	}
	return "", errors.New("could not determine outbound local IP")
}

// MountInstantNFS attaches a vPower NFS datastore onto the target ESXi host and registers the VM.
func (d *Driver) MountInstantNFS(ctx context.Context, spec InstantMountSpec) (InstantMountResult, error) {
	if err := d.ensureConnected(); err != nil {
		return InstantMountResult{}, err
	}
	if strings.TrimSpace(spec.NfsServerIP) == "" || strings.TrimSpace(spec.NfsExportPath) == "" || strings.TrimSpace(spec.DatastoreName) == "" {
		return InstantMountResult{}, errors.New("NfsServerIP, NfsExportPath, and DatastoreName are required")
	}

	finder := find.NewFinder(d.client.Client, true)
	dc, err := finder.DefaultDatacenter(ctx)
	if err != nil {
		return InstantMountResult{}, fmt.Errorf("find datacenter: %w", err)
	}
	finder.SetDatacenter(dc)

	folders, err := dc.Folders(ctx)
	if err != nil {
		return InstantMountResult{}, fmt.Errorf("datacenter folders: %w", err)
	}

	host, hostName, rp, err := d.resolveHostAndPool(ctx, spec.HostName)
	if err != nil {
		return InstantMountResult{}, err
	}

	var hostMO mo.HostSystem
	if err := d.client.RetrieveOne(ctx, host.Reference(), []string{"configManager.datastoreSystem"}, &hostMO); err != nil {
		return InstantMountResult{}, fmt.Errorf("get HostDatastoreSystem: %w", err)
	}
	if hostMO.ConfigManager.DatastoreSystem == nil {
		return InstantMountResult{}, errors.New("HostDatastoreSystem unavailable on target host")
	}
	dsSys := object.NewHostDatastoreSystem(d.client.Client, *hostMO.ConfigManager.DatastoreSystem)

	ds, err := dsSys.CreateNasDatastore(ctx, types.HostNasVolumeSpec{
		RemoteHost: spec.NfsServerIP,
		RemotePath: spec.NfsExportPath,
		LocalPath:  spec.DatastoreName,
		AccessMode: "readWrite",
		Type:       "NFS",
	})
	if err != nil {
		return InstantMountResult{}, fmt.Errorf("ESXi NFS datastore mount (%s:%s -> %s): %w", spec.NfsServerIP, spec.NfsExportPath, hostName, err)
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
	diskSizes := spec.DiskSizes
	if len(diskSizes) == 0 {
		diskSizes = []int64{10 * 1024 * 1024}
	}

	var netObj object.NetworkReference
	if strings.TrimSpace(spec.NetworkName) != "" {
		netObj, err = finder.Network(ctx, spec.NetworkName)
		if err != nil {
			_ = dsSys.Remove(ctx, ds)
			return InstantMountResult{}, fmt.Errorf("find network %q: %w", spec.NetworkName, err)
		}
	}

	if (spec.Controller == "" || spec.Firmware == "" || spec.GuestID == "" || spec.GuestID == "otherGuest64") && spec.SourceVMMoRef != "" {
		srcGuest, srcFw, srcCtrl := d.InspectSourceVMHardware(ctx, spec.SourceVMMoRef)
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
	ctrlType, _ := NormalizeController(spec.Controller, spec.GuestID)
	ctrlDev, isSCSI := BuildControllerDevice(ctrlType, 1000)

	const scsiKey int32 = 1000
	devices := []types.BaseVirtualDeviceConfigSpec{
		&types.VirtualDeviceConfigSpec{
			Operation: types.VirtualDeviceConfigSpecOperationAdd,
			Device:    ctrlDev,
		},
	}

	dsRef := ds.Reference()
	dsName := spec.DatastoreName
	var createdDS mo.Datastore
	if rErr := d.client.RetrieveOne(ctx, dsRef, []string{"name"}, &createdDS); rErr == nil && strings.TrimSpace(createdDS.Name) != "" {
		dsName = createdDS.Name
	}
	for i, sz := range diskSizes {
		unit := int32(i)
		if isSCSI && unit >= 7 {
			unit++
		}
		capKB := max(sz/1024, 1024)
		backing := &types.VirtualDiskFlatVer2BackingInfo{
			DiskMode: "persistent",
		}
		backing.Datastore = &dsRef
		backing.FileName = fmt.Sprintf("[%s] disks/disk-%d.vmdk", dsName, i)
		devices = append(devices, &types.VirtualDeviceConfigSpec{
			Operation: types.VirtualDeviceConfigSpecOperationAdd,
			Device: &types.VirtualDisk{
				VirtualDevice: types.VirtualDevice{
					Key:           int32(2000 + i),
					ControllerKey: scsiKey,
					UnitNumber:    types.NewInt32(unit),
					Backing:       backing,
				},
				CapacityInKB: capKB,
			},
		})
	}

	if netObj != nil {
		if nBacking, nErr := netObj.EthernetCardBackingInfo(ctx); nErr == nil {
			nic := &types.VirtualVmxnet3{}
			nic.Key = 4000
			nic.Backing = nBacking
			nic.AddressType = "generated"
			devices = append(devices, &types.VirtualDeviceConfigSpec{
				Operation: types.VirtualDeviceConfigSpecOperationAdd,
				Device:    nic,
			})
		}
	}

	cfgSpec := types.VirtualMachineConfigSpec{
		Name:     spec.VmName,
		GuestId:  spec.GuestID,
		Firmware: spec.Firmware,
		NumCPUs:  spec.NumCPUs,
		MemoryMB: spec.MemoryMB,
		Files: &types.VirtualMachineFileInfo{
			VmPathName: fmt.Sprintf("[%s]", dsName),
		},
		DeviceChange: devices,
	}

	task, err := folders.VmFolder.CreateVM(ctx, cfgSpec, rp, host)
	if err != nil {
		_ = dsSys.Remove(ctx, ds)
		return InstantMountResult{}, fmt.Errorf("start CreateVM (%s): %w", spec.VmName, err)
	}
	info, err := task.WaitForResult(ctx, nil)
	if err != nil {
		_ = dsSys.Remove(ctx, ds)
		return InstantMountResult{}, fmt.Errorf("CreateVM (%s): %w", spec.VmName, err)
	}
	vmRef, ok := info.Result.(types.ManagedObjectReference)
	if !ok {
		_ = dsSys.Remove(ctx, ds)
		return InstantMountResult{}, errors.New("CreateVM did not return VirtualMachine ManagedObjectReference")
	}
	vm := object.NewVirtualMachine(d.client.Client, vmRef)

	poweredOn := false
	if spec.PowerOn {
		diag, _ := d.waitVmReadyForPowerOn(ctx, vmRef)
		if pErr := powerOnWithStateRetry(ctx, vm); pErr != nil {
			diagAfter := d.describeVMState(ctx, vmRef, ds.Reference(), host.Reference())
			if diagAfter == "" {
				diagAfter = diag
			}
			d.cleanupInstantVM(ctx, vm)
			_ = dsSys.Remove(ctx, ds)
			return InstantMountResult{}, fmt.Errorf("PowerOn instant VM (%s hostunda): %w [%s]", hostName, pErr, diagAfter)
		}
		poweredOn = true
	}

	return InstantMountResult{
		DatastoreName:  dsName,
		DatastoreMoRef: ds.Reference().Value,
		HostName:       hostName,
		VMMoRef:        vmRef.Value,
		VMName:         spec.VmName,
		PoweredOn:      poweredOn,
	}, nil
}

// UnmountInstantNFS powers off (if running), unregisters the instant VM, and unmounts the NFS datastore.
func (d *Driver) UnmountInstantNFS(ctx context.Context, hostName, datastoreName, vmMoRef string) error {
	if err := d.ensureConnected(); err != nil {
		return err
	}

	if strings.TrimSpace(vmMoRef) != "" {
		vmRef := types.ManagedObjectReference{Type: "VirtualMachine", Value: vmMoRef}
		vm := object.NewVirtualMachine(d.client.Client, vmRef)
		var vmMO mo.VirtualMachine
		if err := d.client.RetrieveOne(ctx, vmRef, []string{"runtime.powerState"}, &vmMO); err == nil {
			if vmMO.Runtime.PowerState == types.VirtualMachinePowerStatePoweredOn ||
				vmMO.Runtime.PowerState == types.VirtualMachinePowerStateSuspended {
				if task, pErr := vm.PowerOff(ctx); pErr == nil {
					_ = task.Wait(ctx)
				}
			}
			d.cleanupInstantVM(ctx, vm)
		}
	}

	if strings.TrimSpace(datastoreName) == "" {
		return nil
	}

	host, _, _, err := d.resolveHostAndPool(ctx, hostName)
	if err != nil {
		return err
	}
	var hostMO mo.HostSystem
	if err := d.client.RetrieveOne(ctx, host.Reference(), []string{"configManager.datastoreSystem", "datastore"}, &hostMO); err != nil {
		return err
	}
	if hostMO.ConfigManager.DatastoreSystem == nil {
		return nil
	}
	dsSys := object.NewHostDatastoreSystem(d.client.Client, *hostMO.ConfigManager.DatastoreSystem)

	m := view.NewManager(d.client.Client)
	dsView, err := m.CreateContainerView(ctx, d.client.ServiceContent.RootFolder, []string{"Datastore"}, true)
	if err != nil {
		return err
	}
	defer dsView.Destroy(ctx)

	var dsMOs []mo.Datastore
	if err := dsView.Retrieve(ctx, []string{"Datastore"}, []string{"name"}, &dsMOs); err != nil {
		return err
	}
	for _, ds := range dsMOs {
		if ds.Name == datastoreName {
			obj := object.NewDatastore(d.client.Client, ds.Self)
			if rErr := dsSys.Remove(ctx, obj); rErr != nil && !isNotFoundErr(rErr) {
				return fmt.Errorf("remove NFS datastore %q: %w", datastoreName, rErr)
			}
			break
		}
	}
	return nil
}

func (d *Driver) waitVmReadyForPowerOn(ctx context.Context, vmRef types.ManagedObjectReference) (string, bool) {
	deadline := time.Now().Add(20 * time.Second)
	var lastDiag string
	for time.Now().Before(deadline) {
		var vmMO mo.VirtualMachine
		if err := d.client.RetrieveOne(ctx, vmRef, []string{"runtime.connectionState", "runtime.powerState", "runtime.question", "disabledMethod", "configStatus"}, &vmMO); err == nil {
			powerOnDisabled := false
			for _, m := range vmMO.DisabledMethod {
				if m == "PowerOnVM_Task" {
					powerOnDisabled = true
					break
				}
			}
			lastDiag = fmt.Sprintf("conn=%s power=%s cfgStatus=%s disabled=%v",
				vmMO.Runtime.ConnectionState, vmMO.Runtime.PowerState, vmMO.ConfigStatus, vmMO.DisabledMethod)
			if vmMO.Runtime.ConnectionState == types.VirtualMachineConnectionStateConnected &&
				vmMO.Runtime.PowerState == types.VirtualMachinePowerStatePoweredOff &&
				!powerOnDisabled &&
				vmMO.Runtime.Question == nil {
				return lastDiag, true
			}
		}
		select {
		case <-ctx.Done():
			return lastDiag, false
		case <-time.After(1 * time.Second):
		}
	}
	return lastDiag, false
}

func (d *Driver) describeVMState(ctx context.Context, vmRef, dsRef, hostRef types.ManagedObjectReference) string {
	var vmMO mo.VirtualMachine
	_ = d.client.RetrieveOne(ctx, vmRef, []string{"runtime.connectionState", "runtime.powerState", "runtime.question", "disabledMethod", "configStatus", "config.files.vmPathName"}, &vmMO)
	var dsMO mo.Datastore
	_ = d.client.RetrieveOne(ctx, dsRef, []string{"summary.accessible", "summary.maintenanceMode"}, &dsMO)
	var hostMO mo.HostSystem
	_ = d.client.RetrieveOne(ctx, hostRef, []string{"runtime.connectionState", "runtime.inMaintenanceMode", "runtime.powerState"}, &hostMO)
	qTxt := ""
	if vmMO.Runtime.Question != nil {
		qTxt = vmMO.Runtime.Question.Text
	}
	return fmt.Sprintf("vmConn=%s vmPower=%s cfg=%s disabled=%v question=%q dsAccessible=%v hostConn=%s hostMaint=%v hostPower=%s",
		vmMO.Runtime.ConnectionState, vmMO.Runtime.PowerState, vmMO.ConfigStatus, vmMO.DisabledMethod, qTxt,
		dsMO.Summary.Accessible, hostMO.Runtime.ConnectionState, hostMO.Runtime.InMaintenanceMode, hostMO.Runtime.PowerState)
}

func (d *Driver) resolveHostAndPool(ctx context.Context, preferredHost string) (*object.HostSystem, string, *object.ResourcePool, error) {
	m := view.NewManager(d.client.Client)
	hv, err := m.CreateContainerView(ctx, d.client.ServiceContent.RootFolder, []string{"HostSystem"}, true)
	if err != nil {
		return nil, "", nil, fmt.Errorf("create HostSystem view: %w", err)
	}
	defer hv.Destroy(ctx)

	var hostMOs []mo.HostSystem
	if err := hv.Retrieve(ctx, []string{"HostSystem"}, []string{"name", "runtime.connectionState", "runtime.inMaintenanceMode", "runtime.powerState"}, &hostMOs); err != nil {
		return nil, "", nil, fmt.Errorf("retrieve hosts: %w", err)
	}
	if len(hostMOs) == 0 {
		return nil, "", nil, errors.New("vCenter/ESXi üzərində aktiv HostSystem tapılmadı")
	}

	var chosen *mo.HostSystem
	want := strings.TrimSpace(preferredHost)
	for i := range hostMOs {
		h := &hostMOs[i]
		if want != "" {
			if strings.EqualFold(h.Name, want) {
				chosen = h
				break
			}
			continue
		}
		connOK := h.Runtime.ConnectionState == types.HostSystemConnectionStateConnected || h.Runtime.ConnectionState == ""
		pwrOK := h.Runtime.PowerState == types.HostSystemPowerStatePoweredOn || h.Runtime.PowerState == ""
		if connOK && pwrOK && !h.Runtime.InMaintenanceMode {
			chosen = h
			break
		}
	}
	if chosen == nil && want == "" {
		chosen = &hostMOs[0]
	}
	if chosen == nil {
		return nil, "", nil, fmt.Errorf("target ESXi host %q tapılmadı", preferredHost)
	}
	if chosen.Runtime.InMaintenanceMode {
		return nil, "", nil, fmt.Errorf("seçilmiş ESXi host (%s) Maintenance Mode-dadır — başqa aktiv host seçin", chosen.Name)
	}

	hostObj := object.NewHostSystem(d.client.Client, chosen.Self)
	rp, err := hostObj.ResourcePool(ctx)
	if err != nil || rp == nil {
		return nil, "", nil, fmt.Errorf("resolve ResourcePool for host %q: %w", chosen.Name, err)
	}
	return hostObj, chosen.Name, rp, nil
}

func (d *Driver) cleanupInstantVM(ctx context.Context, vm *object.VirtualMachine) {
	if dt, err := vm.Destroy(ctx); err == nil {
		if wErr := dt.Wait(ctx); wErr == nil {
			return
		}
	}
	for i := 0; i < 3; i++ {
		if uErr := vm.Unregister(ctx); uErr == nil || isNotFoundErr(uErr) {
			return
		}
		time.Sleep(time.Second)
	}
}

func isNotFoundErr(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "not found") || strings.Contains(msg, "managedobjectnotfound")
}
