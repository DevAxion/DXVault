package vadp

import (
	"context"
	"strings"

	"github.com/vmware/govmomi/vim25/mo"
	"github.com/vmware/govmomi/vim25/types"
)

// DetectPrimaryController returns the normalized storage controller identifier for Disk 0
// ("lsisas1068", "pvscsi", "lsilogic", "buslogic", "sata", or "nvme").
func DetectPrimaryController(devices []types.BaseVirtualDevice) string {
	var diskCtrlKey int32
	for _, dev := range devices {
		if vd, ok := dev.(*types.VirtualDisk); ok {
			diskCtrlKey = vd.ControllerKey
			break
		}
	}

	ctrlToName := func(dev types.BaseVirtualDevice) string {
		switch dev.(type) {
		case *types.VirtualLsiLogicSASController:
			return "lsisas1068"
		case *types.ParaVirtualSCSIController:
			return "pvscsi"
		case *types.VirtualLsiLogicController:
			return "lsilogic"
		case *types.VirtualBusLogicController:
			return "buslogic"
		case *types.VirtualAHCIController:
			return "sata"
		case *types.VirtualNVMEController:
			return "nvme"
		default:
			return ""
		}
	}

	if diskCtrlKey != 0 {
		for _, dev := range devices {
			if dev.GetVirtualDevice().Key == diskCtrlKey {
				if name := ctrlToName(dev); name != "" {
					return name
				}
			}
		}
	}
	for _, dev := range devices {
		if name := ctrlToName(dev); name != "" {
			return name
		}
	}
	return ""
}

// InspectSourceVMHardware reads guestId, firmware, and primary disk controller from an existing VM.
func (d *Driver) InspectSourceVMHardware(ctx context.Context, vmIdentifier string) (guestID, firmware, controller string) {
	if strings.TrimSpace(vmIdentifier) == "" || d.ensureConnected() != nil {
		return "", "", ""
	}
	vmRef := types.ManagedObjectReference{Type: "VirtualMachine", Value: strings.TrimSpace(vmIdentifier)}
	var vmMO mo.VirtualMachine
	if err := d.client.RetrieveOne(ctx, vmRef, []string{"config.guestId", "config.firmware", "config.hardware.device"}, &vmMO); err == nil && vmMO.Config != nil {
		return vmMO.Config.GuestId, vmMO.Config.Firmware, DetectPrimaryController(vmMO.Config.Hardware.Device)
	}
	vm, _, err := d.ResolveVM(ctx, vmIdentifier)
	if err != nil || vm == nil {
		return "", "", ""
	}
	if err := d.client.RetrieveOne(ctx, vm.Reference(), []string{"config.guestId", "config.firmware", "config.hardware.device"}, &vmMO); err == nil && vmMO.Config != nil {
		return vmMO.Config.GuestId, vmMO.Config.Firmware, DetectPrimaryController(vmMO.Config.Hardware.Device)
	}
	return "", "", ""
}

// NormalizeController maps aliases to canonical controller identifiers and returns VMDK ddb.adapterType.
func NormalizeController(controller, guestID string) (ctrlType string, vmdkAdapter string) {
	switch strings.ToLower(strings.TrimSpace(controller)) {
	case "lsisas1068", "lsisas", "sas":
		return "lsisas1068", "lsisas1068"
	case "pvscsi", "paravirtual":
		return "pvscsi", "pvscsi"
	case "buslogic":
		return "buslogic", "buslogic"
	case "sata", "ahci":
		return "sata", "lsilogic"
	case "nvme":
		return "nvme", "lsilogic"
	case "lsilogic":
		return "lsilogic", "lsilogic"
	default:
		if strings.Contains(strings.ToLower(guestID), "win") {
			return "lsisas1068", "lsisas1068"
		}
		return "lsilogic", "lsilogic"
	}
}

// BuildControllerDevice creates the VirtualDevice matching ctrlType with key ctrlKey.
func BuildControllerDevice(ctrlType string, ctrlKey int32) (dev types.BaseVirtualDevice, isSCSI bool) {
	switch ctrlType {
	case "lsisas1068":
		c := &types.VirtualLsiLogicSASController{}
		c.Key = ctrlKey
		c.BusNumber = 0
		c.SharedBus = types.VirtualSCSISharingNoSharing
		return c, true
	case "pvscsi":
		c := &types.ParaVirtualSCSIController{}
		c.Key = ctrlKey
		c.BusNumber = 0
		c.SharedBus = types.VirtualSCSISharingNoSharing
		return c, true
	case "buslogic":
		c := &types.VirtualBusLogicController{}
		c.Key = ctrlKey
		c.BusNumber = 0
		c.SharedBus = types.VirtualSCSISharingNoSharing
		return c, true
	case "sata":
		c := &types.VirtualAHCIController{}
		c.Key = ctrlKey
		c.BusNumber = 0
		return c, false
	case "nvme":
		c := &types.VirtualNVMEController{}
		c.Key = ctrlKey
		c.BusNumber = 0
		return c, false
	default:
		c := &types.VirtualLsiLogicController{}
		c.Key = ctrlKey
		c.BusNumber = 0
		c.SharedBus = types.VirtualSCSISharingNoSharing
		return c, true
	}
}
