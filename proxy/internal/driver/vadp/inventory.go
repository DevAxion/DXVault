package vadp

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"

	"github.com/devaxion/dxvault/proxy/internal/driver"
	"github.com/vmware/govmomi"
	"github.com/vmware/govmomi/session"
	"github.com/vmware/govmomi/view"
	"github.com/vmware/govmomi/vim25"
	"github.com/vmware/govmomi/vim25/mo"
	"github.com/vmware/govmomi/vim25/soap"
	"github.com/vmware/govmomi/vim25/types"
)

// Driver implements driver.HypervisorDriver using VMware vSphere API (govmomi).
type Driver struct {
	client *govmomi.Client
}

// New creates a new VADP driver instance.
func New() *Driver {
	return &Driver{}
}

func (d *Driver) Name() string {
	return "vadp"
}

// Connect authenticates against vCenter or standalone ESXi /sdk endpoint.
func (d *Driver) Connect(ctx context.Context, cfg driver.ConnectionConfig) error {
	if strings.TrimSpace(cfg.Endpoint) == "" {
		return errors.New("endpoint is required")
	}
	if strings.TrimSpace(cfg.Username) == "" {
		return errors.New("username is required")
	}

	raw := strings.TrimSpace(cfg.Endpoint)
	if !strings.Contains(raw, "://") {
		raw = "https://" + raw
	}

	u, err := soap.ParseURL(raw)
	if err != nil {
		return fmt.Errorf("parse endpoint %q: %w", cfg.Endpoint, err)
	}
	u.User = url.UserPassword(cfg.Username, cfg.Password)

	c, err := govmomi.NewClient(ctx, u, cfg.Insecure)
	if err != nil {
		if cCompat, cErr := connectLegacyTLSClient(ctx, u, cfg.Insecure); cErr == nil {
			d.client = cCompat
			return nil
		}
		return fmt.Errorf("connect vSphere API: %w", err)
	}
	d.client = c
	return nil
}

// connectLegacyTLSClient retries connecting with TLS <=1.2, non-PQ curves, RSA+ECDHE ciphers,
// and HTTP/1.1 DisableKeepAlives for older ESXi (6.0/6.5/6.7) rhttpproxy compatibility.
func connectLegacyTLSClient(ctx context.Context, u *url.URL, insecure bool) (*govmomi.Client, error) {
	soapClient := soap.NewClient(u, insecure)
	if tr, ok := soapClient.Client.Transport.(*http.Transport); ok && tr != nil {
		tr.ForceAttemptHTTP2 = false
		tr.DisableKeepAlives = true
		var ciphers []uint16
		for _, cs := range tls.CipherSuites() {
			ciphers = append(ciphers, cs.ID)
		}
		for _, cs := range tls.InsecureCipherSuites() {
			ciphers = append(ciphers, cs.ID)
		}
		tr.TLSClientConfig = &tls.Config{
			InsecureSkipVerify: insecure, //nolint:gosec
			MinVersion:         tls.VersionTLS10,
			MaxVersion:         tls.VersionTLS12,
			CurvePreferences:   []tls.CurveID{tls.CurveP256, tls.CurveP384, tls.X25519},
			CipherSuites:       ciphers,
			NextProtos:         []string{"http/1.1"},
		}
	}

	vimClient, err := vim25.NewClient(ctx, soapClient)
	if err != nil {
		return nil, err
	}
	c := &govmomi.Client{
		Client:         vimClient,
		SessionManager: session.NewManager(vimClient),
	}
	if u.User != nil {
		if err := c.Login(ctx, u.User); err != nil {
			return nil, err
		}
	}
	return c, nil
}

// Close logs out of the active vSphere session.
func (d *Driver) Close(ctx context.Context) error {
	if d.client == nil {
		return nil
	}
	return d.client.Logout(ctx)
}

func (d *Driver) ensureConnected() error {
	if d.client == nil {
		return errors.New("vadp driver is not connected")
	}
	return nil
}

// Capabilities inspects host licenses to determine whether VADP/API write is allowed.
func (d *Driver) Capabilities(ctx context.Context) (driver.DriverCapabilities, error) {
	if err := d.ensureConnected(); err != nil {
		return driver.DriverCapabilities{}, err
	}

	licenses, err := d.fetchLicenses(ctx)
	if err != nil {
		return driver.DriverCapabilities{}, err
	}

	readOnly, _ := evaluateAPIReadOnly(&d.client.ServiceContent.About, licenses)
	if readOnly {
		return driver.DriverCapabilities{
			SupportsAPIWrite: false,
			SupportsCBT:      false,
			TransportModes:   []string{},
		}, nil
	}

	return driver.DriverCapabilities{
		SupportsAPIWrite: true,
		SupportsCBT:      true,
		TransportModes:   []string{"http-nfc", "nbd"},
	}, nil
}

// ListVMs returns VM inventory only.
func (d *Driver) ListVMs(ctx context.Context) ([]driver.VMInfo, error) {
	report, err := d.Inventory(ctx)
	if err != nil {
		return nil, err
	}
	return report.VMs, nil
}

// Inventory returns full environment details, host licensing/read-only status, and VM inventory.
func (d *Driver) Inventory(ctx context.Context) (driver.InventoryReport, error) {
	if err := d.ensureConnected(); err != nil {
		return driver.InventoryReport{}, err
	}

	about := d.client.ServiceContent.About
	licenses, err := d.fetchLicenses(ctx)
	if err != nil {
		return driver.InventoryReport{}, err
	}
	apiReadOnly, reason := evaluateAPIReadOnly(&about, licenses)

	hosts, err := d.fetchHosts(ctx, licenses, apiReadOnly, reason)
	if err != nil {
		return driver.InventoryReport{}, err
	}

	vms, err := d.fetchVMs(ctx)
	if err != nil {
		return driver.InventoryReport{}, err
	}

	caps := driver.DriverCapabilities{
		SupportsAPIWrite: !apiReadOnly,
		SupportsCBT:      !apiReadOnly,
		TransportModes:   []string{},
	}
	if !apiReadOnly {
		caps.TransportModes = []string{"http-nfc", "nbd"}
	}

	apiType := about.ApiType
	apiVersion := about.ApiVersion
	productName := about.FullName

	return driver.InventoryReport{
		APIType:      apiType,
		APIVersion:   apiVersion,
		ProductName:  productName,
		Capabilities: caps,
		Hosts:        hosts,
		VMs:          vms,
	}, nil
}

func (d *Driver) fetchLicenses(ctx context.Context) ([]driver.LicenseSummary, error) {
	if d.client.ServiceContent.LicenseManager == nil {
		return nil, nil
	}

	var lm mo.LicenseManager
	err := d.client.RetrieveOne(ctx, *d.client.ServiceContent.LicenseManager, []string{"licenses"}, &lm)
	if err != nil {
		return nil, fmt.Errorf("retrieve license manager: %w", err)
	}

	out := make([]driver.LicenseSummary, 0, len(lm.Licenses))
	for _, lic := range lm.Licenses {
		var features []string
		for _, prop := range lic.Properties {
			if prop.Key == "feature" || prop.Key == "Feature" {
				if s, ok := prop.Value.(string); ok && s != "" {
					features = append(features, s)
				}
			}
		}
		out = append(out, driver.LicenseSummary{
			Name:       lic.Name,
			EditionKey: lic.EditionKey,
			LicenseKey: maskLicenseKey(lic.LicenseKey),
			Total:      lic.Total,
			Used:       lic.Used,
			Features:   features,
		})
	}
	return out, nil
}

func (d *Driver) fetchHosts(
	ctx context.Context,
	licenses []driver.LicenseSummary,
	apiReadOnly bool,
	reason string,
) ([]driver.HostInfo, error) {
	m := view.NewManager(d.client.Client)
	v, err := m.CreateContainerView(ctx, d.client.ServiceContent.RootFolder, []string{"HostSystem"}, true)
	if err != nil {
		return nil, fmt.Errorf("create HostSystem view: %w", err)
	}
	defer v.Destroy(ctx)

	var hostMOs []mo.HostSystem
	err = v.Retrieve(ctx, []string{"HostSystem"}, []string{
		"name",
		"summary.config.product",
		"runtime.connectionState",
	}, &hostMOs)
	if err != nil {
		return nil, fmt.Errorf("retrieve hosts: %w", err)
	}

	hosts := make([]driver.HostInfo, 0, len(hostMOs))
	for _, h := range hostMOs {
		info := driver.HostInfo{
			Name:            h.Name,
			MoRef:           h.Reference().Value,
			ConnectionState: string(h.Runtime.ConnectionState),
			APIReadOnly:     apiReadOnly,
			ReadOnlyReason:  reason,
			Licenses:        licenses,
		}
		if h.Summary.Config.Product != nil {
			info.Product = h.Summary.Config.Product.FullName
			info.Version = h.Summary.Config.Product.Version
			info.Build = h.Summary.Config.Product.Build
		}
		hosts = append(hosts, info)
	}
	return hosts, nil
}

func (d *Driver) fetchVMs(ctx context.Context) ([]driver.VMInfo, error) {
	m := view.NewManager(d.client.Client)
	v, err := m.CreateContainerView(ctx, d.client.ServiceContent.RootFolder, []string{"VirtualMachine"}, true)
	if err != nil {
		return nil, fmt.Errorf("create VirtualMachine view: %w", err)
	}
	defer v.Destroy(ctx)

	var vmMOs []mo.VirtualMachine
	err = v.Retrieve(ctx, []string{"VirtualMachine"}, []string{
		"name",
		"runtime.powerState",
		"runtime.host",
		"config.instanceUuid",
		"config.guestFullName",
		"config.guestId",
		"config.firmware",
		"config.changeTrackingEnabled",
		"config.hardware.device",
		"summary.storage",
		"snapshot",
	}, &vmMOs)
	if err != nil {
		return nil, fmt.Errorf("retrieve VMs: %w", err)
	}

	vms := make([]driver.VMInfo, 0, len(vmMOs))
	for _, vm := range vmMOs {
		info := driver.VMInfo{
			MoRef:       vm.Reference().Value,
			Name:        vm.Name,
			PowerState:  string(vm.Runtime.PowerState),
			HasSnapshot: vm.Snapshot != nil && len(vm.Snapshot.RootSnapshotList) > 0,
		}
		if vm.Runtime.Host != nil {
			info.HostMoRef = vm.Runtime.Host.Value
		}
		if vm.Summary.Storage != nil {
			info.CommittedB = vm.Summary.Storage.Committed
			info.UncommittedB = vm.Summary.Storage.Uncommitted
		}
		if vm.Config != nil {
			info.InstanceUUID = vm.Config.InstanceUuid
			info.GuestOS = vm.Config.GuestFullName
			info.GuestID = vm.Config.GuestId
			info.Firmware = vm.Config.Firmware
			info.Controller = DetectPrimaryController(vm.Config.Hardware.Device)
			if vm.Config.ChangeTrackingEnabled != nil {
				info.CBTEnabled = *vm.Config.ChangeTrackingEnabled
			}
			for _, dev := range vm.Config.Hardware.Device {
				vd, ok := dev.(*types.VirtualDisk)
				if !ok {
					continue
				}
				disk := extractDiskInfo(vd)
				info.TotalDiskB += disk.CapacityBytes
				info.Disks = append(info.Disks, disk)
			}
		}
		vms = append(vms, info)
	}

	sort.Slice(vms, func(i, j int) bool {
		return strings.ToLower(vms[i].Name) < strings.ToLower(vms[j].Name)
	})
	return vms, nil
}

func extractDiskInfo(vd *types.VirtualDisk) driver.DiskInfo {
	capBytes := vd.CapacityInBytes
	if capBytes == 0 && vd.CapacityInKB > 0 {
		capBytes = vd.CapacityInKB * 1024
	}

	var label string
	if vd.DeviceInfo != nil {
		label = vd.DeviceInfo.GetDescription().Label
	}

	disk := driver.DiskInfo{
		Key:           vd.Key,
		Label:         label,
		CapacityBytes: capBytes,
	}

	switch b := vd.Backing.(type) {
	case *types.VirtualDiskFlatVer2BackingInfo:
		disk.FileName = b.FileName
		disk.DiskMode = b.DiskMode
		disk.ChangeID = b.ChangeId
		if b.ThinProvisioned != nil {
			disk.ThinProvisioned = *b.ThinProvisioned
		}
	case *types.VirtualDiskSparseVer2BackingInfo:
		disk.FileName = b.FileName
		disk.DiskMode = b.DiskMode
		disk.ChangeID = b.ChangeId
		disk.ThinProvisioned = true
	case *types.VirtualDiskFlatVer1BackingInfo:
		disk.FileName = b.FileName
		disk.DiskMode = b.DiskMode
	case *types.VirtualDiskRawDiskMappingVer1BackingInfo:
		disk.FileName = b.FileName
		disk.DiskMode = b.DiskMode
	}

	return disk
}

// evaluateAPIReadOnly checks whether ESXi/vCenter licensing restricts VADP/write APIs.
func evaluateAPIReadOnly(about *types.AboutInfo, licenses []driver.LicenseSummary) (bool, string) {
	if len(licenses) == 0 {
		return true, "no active license entries found; API write may be restricted"
	}

	// vCenter always unlocks VADP across managed licensed hosts unless no valid license exists.
	hasVADP := false
	hasFree := false

	for _, lic := range licenses {
		ed := strings.ToLower(lic.EditionKey)
		name := strings.ToLower(lic.Name)

		if strings.HasPrefix(lic.LicenseKey, "00000-00000-") ||
			strings.Contains(ed, "free") ||
			(strings.Contains(name, "hypervisor") && !strings.Contains(name, "enterprise") && !strings.Contains(name, "standard")) {
			hasFree = true
			continue
		}

		// Evaluation, Standard, Enterprise, Essentials Plus, vCenter all enable VADP.
		for _, f := range lic.Features {
			fl := strings.ToLower(f)
			if strings.Contains(fl, "backup") || strings.Contains(fl, "vstorage") || strings.Contains(fl, "vadp") {
				hasVADP = true
			}
		}

		if strings.Contains(ed, "eval") ||
			strings.Contains(ed, "standard") ||
			strings.Contains(ed, "enterprise") ||
			strings.Contains(ed, "essentials") ||
			strings.Contains(ed, "vc.") ||
			strings.Contains(name, "evaluation") {
			hasVADP = true
		}
	}

	if hasVADP {
		return false, ""
	}
	if hasFree {
		return true, "Free ESXi Hypervisor license detected (VADP/API write disabled; use SSH driver)"
	}
	if about != nil && about.ApiType == "VirtualCenter" {
		return false, ""
	}
	return true, "VADP/backup feature not confirmed in host license"
}

func maskLicenseKey(key string) string {
	parts := strings.Split(key, "-")
	if len(parts) < 2 {
		return key
	}
	return parts[0] + "-*****-*****-*****-" + parts[len(parts)-1]
}

// Phase 4+ operations (stubs for interface completeness).

func (d *Driver) OpenDisk(ctx context.Context, vmID, diskKey string, snap driver.SnapshotRef) (io.ReadCloser, error) {
	return nil, errors.New("OpenDisk not implemented in Phase 1")
}
