package driver

import (
	"context"
	"io"
)

// ConnectionConfig holds credentials and endpoint details for a hypervisor or agent target.
type ConnectionConfig struct {
	Endpoint string
	Username string
	Password string
	Insecure bool
}

// DriverCapabilities describes what operations the connected driver/license supports.
type DriverCapabilities struct {
	SupportsAPIWrite bool     `json:"supports_api_write"`
	SupportsCBT      bool     `json:"supports_cbt"`
	TransportModes   []string `json:"transport_modes"`
}

// LicenseSummary represents a VMware host/vCenter license entry.
type LicenseSummary struct {
	Name       string   `json:"name"`
	EditionKey string   `json:"edition_key"`
	LicenseKey string   `json:"license_key_masked"`
	Total      int32    `json:"total"`
	Used       int32    `json:"used"`
	Features   []string `json:"features,omitempty"`
}

// HostInfo describes a connected ESXi host or vCenter environment and API write status.
type HostInfo struct {
	Name            string           `json:"name"`
	MoRef           string           `json:"moref"`
	Product         string           `json:"product"`
	Version         string           `json:"version"`
	Build           string           `json:"build"`
	ConnectionState string           `json:"connection_state"`
	APIReadOnly     bool             `json:"api_read_only"`
	ReadOnlyReason  string           `json:"read_only_reason,omitempty"`
	Licenses        []LicenseSummary `json:"licenses,omitempty"`
}

// DiskInfo describes a single virtual disk attached to a VM.
type DiskInfo struct {
	Key             int32  `json:"key"`
	Label           string `json:"label"`
	FileName        string `json:"file_name"`
	CapacityBytes   int64  `json:"capacity_bytes"`
	ThinProvisioned bool   `json:"thin_provisioned"`
	DiskMode        string `json:"disk_mode,omitempty"`
	ChangeID        string `json:"change_id,omitempty"`
}

// VMInfo represents VM inventory details returned by a driver.
type VMInfo struct {
	MoRef        string     `json:"moref"`
	Name         string     `json:"name"`
	InstanceUUID string     `json:"instance_uuid,omitempty"`
	GuestOS      string     `json:"guest_os,omitempty"`
	GuestID      string     `json:"guest_id,omitempty"`
	Firmware     string     `json:"firmware,omitempty"`
	Controller   string     `json:"controller,omitempty"`
	PowerState   string     `json:"power_state"`
	CBTEnabled   bool       `json:"cbt_enabled"`
	HasSnapshot  bool       `json:"has_snapshot"`
	HostMoRef    string     `json:"host_moref,omitempty"`
	CommittedB   int64      `json:"committed_bytes"`
	UncommittedB int64      `json:"uncommitted_bytes"`
	TotalDiskB   int64      `json:"total_disk_bytes"`
	Disks        []DiskInfo `json:"disks"`
}

// InventoryReport aggregates environment, host licensing, and VM inventory.
type InventoryReport struct {
	APIType      string             `json:"api_type"`
	APIVersion   string             `json:"api_version"`
	ProductName  string             `json:"product_name"`
	Capabilities DriverCapabilities `json:"capabilities"`
	Hosts        []HostInfo         `json:"hosts"`
	VMs          []VMInfo           `json:"vms"`
}

// SnapshotRef identifies a created hypervisor snapshot.
type SnapshotRef struct {
	MoRef string `json:"moref"`
	Name  string `json:"name"`
}

// DiskExtent represents a changed byte range returned by CBT.
type DiskExtent struct {
	Offset int64 `json:"offset"`
	Length int64 `json:"length"`
}

// HypervisorDriver defines the common interface for VADP, SSH, and future in-guest drivers.
type HypervisorDriver interface {
	Name() string
	Connect(ctx context.Context, cfg ConnectionConfig) error
	Close(ctx context.Context) error
	Capabilities(ctx context.Context) (DriverCapabilities, error)
	ListVMs(ctx context.Context) ([]VMInfo, error)
	Inventory(ctx context.Context) (InventoryReport, error)

	CreateSnapshot(ctx context.Context, vmID, name string, quiesce bool) (SnapshotRef, error)
	DeleteSnapshot(ctx context.Context, vmID string, snap SnapshotRef) error
	GetChangedAreas(ctx context.Context, vmID, diskKey, changeID string) ([]DiskExtent, error)
	OpenDisk(ctx context.Context, vmID, diskKey string, snap SnapshotRef) (io.ReadCloser, error)
}
