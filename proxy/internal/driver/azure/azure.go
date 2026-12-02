package azure

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/devaxion/dxvault/proxy/internal/driver"
	"github.com/devaxion/dxvault/proxy/internal/driver/vadp"
	"github.com/devaxion/dxvault/proxy/internal/repo"
)

const (
	defaultAuthBase = "https://login.microsoftonline.com"
	defaultARMBase  = "https://management.azure.com"
	computeAPIVer   = "2024-07-01"
	diskAPIVer      = "2023-10-02"
	rmAPIVer        = "2022-09-01"
)

// Driver implements agent-less Microsoft Azure VM backup & direct restore via ARM Compute & Managed Disk SAS APIs.
type Driver struct {
	endpoint       string
	subscriptionID string
	tenantID       string
	clientID       string
	clientSecret   string

	authBase   string
	armBase    string
	httpClient *http.Client

	mu          sync.Mutex
	accessToken string
	expiresAt   time.Time
}

// New creates a new Azure Resource Manager driver.
func New() *Driver {
	return &Driver{
		authBase:   defaultAuthBase,
		armBase:    defaultARMBase,
		httpClient: &http.Client{Timeout: 5 * time.Minute},
	}
}

// Name returns the driver identifier.
func (d *Driver) Name() string { return "azure" }

// SetTestEndpoints overrides ARM/Auth base URLs for mock HTTP unit tests.
func (d *Driver) SetTestEndpoints(authBase, armBase string, client *http.Client) {
	d.authBase = strings.TrimRight(authBase, "/")
	d.armBase = strings.TrimRight(armBase, "/")
	if client != nil {
		d.httpClient = client
	}
}

// IsAzureConfig detects whether explicit driver, endpoint, or credentials target Microsoft Azure.
func IsAzureConfig(explicitDriver, endpoint, _ string) bool {
	switch strings.ToLower(strings.TrimSpace(explicitDriver)) {
	case "azure", "arm", "az":
		return true
	case "vmware", "vadp", "esxi", "vcenter", "proxmox", "pve":
		return false
	}
	return strings.Contains(strings.ToLower(endpoint), "management.azure.com")
}

// parseAzureCredentials expects Endpoint as subscriptionID (or ARM subscription URL)
// and Username as "<tenantId>/<clientId>".
func parseAzureCredentials(endpoint, username string) (subID, tenantID, clientID string, err error) {
	ep := strings.TrimSpace(endpoint)
	if idx := strings.Index(strings.ToLower(ep), "/subscriptions/"); idx >= 0 {
		rest := ep[idx+len("/subscriptions/"):]
		subID = strings.Split(rest, "/")[0]
	} else {
		subID = strings.Trim(ep, "/")
	}
	if subID == "" {
		return "", "", "", errors.New("azure subscription ID is required in Endpoint")
	}

	u := strings.TrimSpace(username)
	parts := strings.SplitN(u, "/", 2)
	if len(parts) != 2 || strings.TrimSpace(parts[0]) == "" || strings.TrimSpace(parts[1]) == "" {
		return "", "", "", errors.New("azure Username must be in format '<tenantId>/<clientId>'")
	}
	return subID, strings.TrimSpace(parts[0]), strings.TrimSpace(parts[1]), nil
}

// Connect authenticates via OAuth2 client_credentials against Entra ID and verifies the subscription.
func (d *Driver) Connect(ctx context.Context, cfg driver.ConnectionConfig) error {
	subID, tenantID, clientID, err := parseAzureCredentials(cfg.Endpoint, cfg.Username)
	if err != nil {
		return err
	}
	if strings.TrimSpace(cfg.Password) == "" {
		return errors.New("azure Client Secret is required in Password")
	}
	d.endpoint = cfg.Endpoint
	d.subscriptionID = subID
	d.tenantID = tenantID
	d.clientID = clientID
	d.clientSecret = cfg.Password

	if _, err := d.token(ctx); err != nil {
		return err
	}
	var sub struct {
		DisplayName string `json:"displayName"`
	}
	return d.armJSON(ctx, http.MethodGet, fmt.Sprintf("/subscriptions/%s?api-version=%s", url.PathEscape(d.subscriptionID), rmAPIVer), nil, &sub)
}

// Close clears cached bearer tokens.
func (d *Driver) Close(_ context.Context) error {
	d.mu.Lock()
	d.accessToken = ""
	d.mu.Unlock()
	return nil
}

func (d *Driver) token(ctx context.Context) (string, error) {
	d.mu.Lock()
	if d.accessToken != "" && time.Now().Add(60*time.Second).Before(d.expiresAt) {
		tok := d.accessToken
		d.mu.Unlock()
		return tok, nil
	}
	d.mu.Unlock()

	form := url.Values{
		"grant_type":    {"client_credentials"},
		"client_id":     {d.clientID},
		"client_secret": {d.clientSecret},
		"scope":         {"https://management.azure.com/.default"},
	}
	tokenURL := fmt.Sprintf("%s/%s/oauth2/v2.0/token", d.authBase, url.PathEscape(d.tenantID))
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, tokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	resp, err := d.httpClient.Do(req)
	if err != nil {
		return "", fmt.Errorf("azure oauth token request: %w", err)
	}
	defer resp.Body.Close()

	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
	if resp.StatusCode >= 300 {
		return "", fmt.Errorf("azure oauth HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	var tokResp struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int    `json:"expires_in"`
	}
	if err := json.Unmarshal(raw, &tokResp); err != nil || tokResp.AccessToken == "" {
		return "", errors.New("azure oauth returned invalid token response")
	}
	d.mu.Lock()
	d.accessToken = tokResp.AccessToken
	d.expiresAt = time.Now().Add(time.Duration(maxInt(60, tokResp.ExpiresIn)) * time.Second)
	d.mu.Unlock()
	return tokResp.AccessToken, nil
}

func (d *Driver) armJSON(ctx context.Context, method, path string, body any, out any) error {
	tok, err := d.token(ctx)
	if err != nil {
		return err
	}
	var bodyReader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return err
		}
		bodyReader = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, d.armBase+path, bodyReader)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := d.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 8*1024*1024))
	if resp.StatusCode >= 300 {
		return fmt.Errorf("azure ARM %s %s HTTP %d: %s", method, path, resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	if out != nil && len(bytes.TrimSpace(raw)) > 0 {
		if err := json.Unmarshal(raw, out); err != nil {
			return fmt.Errorf("decode azure ARM %s: %w", path, err)
		}
	}
	return nil
}

type armVMList struct {
	Value []armVM `json:"value"`
}

type armVM struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	Location   string `json:"location"`
	Properties struct {
		VMID           string `json:"vmId"`
		StorageProfile struct {
			OSDisk struct {
				Name        string `json:"name"`
				DiskSizeGB  int64  `json:"diskSizeGB"`
				ManagedDisk *struct {
					ID string `json:"id"`
				} `json:"managedDisk"`
				OSType string `json:"osType"`
			} `json:"osDisk"`
			DataDisks []struct {
				Lun         int    `json:"lun"`
				Name        string `json:"name"`
				DiskSizeGB  int64  `json:"diskSizeGB"`
				ManagedDisk *struct {
					ID string `json:"id"`
				} `json:"managedDisk"`
			} `json:"dataDisks"`
		} `json:"storageProfile"`
	} `json:"properties"`
}

// Inventory discovers Azure Regions (as Hosts) and Azure Virtual Machines + Managed Disks.
func (d *Driver) Inventory(ctx context.Context) (driver.InventoryReport, error) {
	var vmList armVMList
	path := fmt.Sprintf("/subscriptions/%s/providers/Microsoft.Compute/virtualMachines?api-version=%s", url.PathEscape(d.subscriptionID), computeAPIVer)
	if err := d.armJSON(ctx, http.MethodGet, path, nil, &vmList); err != nil {
		return driver.InventoryReport{}, err
	}

	locSeen := make(map[string]bool)
	var hosts []driver.HostInfo
	vms := make([]driver.VMInfo, 0, len(vmList.Value))

	for _, avm := range vmList.Value {
		rg := resourceGroupFromID(avm.ID)
		loc := strings.ToLower(strings.TrimSpace(avm.Location))
		if loc == "" {
			loc = "azure"
		}
		if !locSeen[loc] {
			locSeen[loc] = true
			hosts = append(hosts, driver.HostInfo{
				Name:            "Azure-" + loc,
				MoRef:           "loc:" + loc,
				Product:         "Microsoft Azure Compute",
				Version:         computeAPIVer,
				Build:           loc,
				ConnectionState: "connected",
				APIReadOnly:     false,
				Licenses:        []driver.LicenseSummary{{Name: "Azure Managed Disks", EditionKey: "Snapshot+SAS"}},
			})
		}

		var disks []driver.DiskInfo
		var totalBytes int64
		osDisk := avm.Properties.StorageProfile.OSDisk
		if osDisk.ManagedDisk != nil && osDisk.ManagedDisk.ID != "" {
			sz := maxInt64(osDisk.DiskSizeGB*1024*1024*1024, 1024*1024*1024)
			disks = append(disks, driver.DiskInfo{
				Key:             4000,
				Label:           "osDisk (" + osDisk.Name + ")",
				FileName:        osDisk.ManagedDisk.ID,
				CapacityBytes:   sz,
				ThinProvisioned: true,
				DiskMode:        "azure-managed-disk",
			})
			totalBytes += sz
		}
		for _, dd := range avm.Properties.StorageProfile.DataDisks {
			if dd.ManagedDisk == nil || dd.ManagedDisk.ID == "" {
				continue
			}
			sz := maxInt64(dd.DiskSizeGB*1024*1024*1024, 1024*1024*1024)
			disks = append(disks, driver.DiskInfo{
				Key:             int32(4001 + dd.Lun),
				Label:           fmt.Sprintf("dataDisk-%d (%s)", dd.Lun, dd.Name),
				FileName:        dd.ManagedDisk.ID,
				CapacityBytes:   sz,
				ThinProvisioned: true,
				DiskMode:        "azure-managed-disk",
			})
			totalBytes += sz
		}

		power := d.queryPowerState(ctx, rg, avm.Name)
		vms = append(vms, driver.VMInfo{
			MoRef:        fmt.Sprintf("azure:%s:%s", rg, avm.Name),
			Name:         avm.Name,
			InstanceUUID: avm.Properties.VMID,
			GuestOS:      "Azure " + osDisk.OSType,
			PowerState:   power,
			CBTEnabled:   true,
			HasSnapshot:  false,
			HostMoRef:    "loc:" + loc,
			CommittedB:   totalBytes,
			TotalDiskB:   totalBytes,
			Disks:        disks,
		})
	}
	sort.Slice(hosts, func(i, j int) bool { return hosts[i].Name < hosts[j].Name })
	sort.Slice(vms, func(i, j int) bool { return vms[i].Name < vms[j].Name })

	return driver.InventoryReport{
		APIType:     "AzureRM",
		APIVersion:  computeAPIVer,
		ProductName: "Microsoft Azure",
		Capabilities: driver.DriverCapabilities{
			SupportsAPIWrite: true,
			SupportsCBT:      true,
			TransportModes:   []string{"azure-sas-stream", "azure-page-delta"},
		},
		Hosts: hosts,
		VMs:   vms,
	}, nil
}

func (d *Driver) queryPowerState(ctx context.Context, rg, vmName string) string {
	var iv struct {
		Statuses []struct {
			Code string `json:"code"`
		} `json:"statuses"`
	}
	path := fmt.Sprintf("/subscriptions/%s/resourceGroups/%s/providers/Microsoft.Compute/virtualMachines/%s/instanceView?api-version=%s",
		url.PathEscape(d.subscriptionID), url.PathEscape(rg), url.PathEscape(vmName), computeAPIVer)
	if err := d.armJSON(ctx, http.MethodGet, path, nil, &iv); err != nil {
		return "poweredOff"
	}
	for _, st := range iv.Statuses {
		if strings.EqualFold(st.Code, "PowerState/running") {
			return "poweredOn"
		}
	}
	return "poweredOff"
}

// ListTargetResources returns Azure Resource Groups (as Datastores) and locations (as Networks).
func (d *Driver) ListTargetResources(ctx context.Context) (vadp.TargetResources, error) {
	var rgList struct {
		Value []struct {
			Name     string `json:"name"`
			Location string `json:"location"`
		} `json:"value"`
	}
	path := fmt.Sprintf("/subscriptions/%s/resourceGroups?api-version=%s", url.PathEscape(d.subscriptionID), rmAPIVer)
	if err := d.armJSON(ctx, http.MethodGet, path, nil, &rgList); err != nil {
		return vadp.TargetResources{}, err
	}

	locSeen := make(map[string]bool)
	var out vadp.TargetResources
	for _, rg := range rgList.Value {
		out.Datastores = append(out.Datastores, vadp.TargetDatastore{
			Name: rg.Name,
			Type: "ResourceGroup/" + rg.Location,
		})
		if rg.Location != "" && !locSeen[rg.Location] {
			locSeen[rg.Location] = true
			out.Networks = append(out.Networks, rg.Location)
		}
	}
	return out, nil
}

// ResolveVM resolves either an "azure:<rg>:<name>" MoRef or VM name.
func (d *Driver) ResolveVM(ctx context.Context, ident string) (driver.VMInfo, error) {
	inv, err := d.Inventory(ctx)
	if err != nil {
		return driver.VMInfo{}, err
	}
	want := strings.TrimSpace(ident)
	for _, vm := range inv.VMs {
		if vm.MoRef == want || strings.EqualFold(vm.Name, want) {
			return vm, nil
		}
	}
	return driver.VMInfo{}, fmt.Errorf("azure VM %q tapılmadı", ident)
}

// StreamVMBackup snapshots each Managed Disk of the Azure VM, obtains a read SAS URL,
// reads allocated PageRanges sparse extents, and writes them cleanly into DXVault Repo.
func (d *Driver) StreamVMBackup(
	ctx context.Context,
	vm driver.VMInfo,
	r *repo.Repo,
	wrapReader func(io.Reader, int, string, int64, int64) io.Reader,
) (repo.BackupManifest, repo.BackupStats, error) {
	if len(vm.Disks) == 0 {
		return repo.BackupManifest{}, repo.BackupStats{}, errors.New("azure VM has no managed disks")
	}
	parts := strings.Split(vm.MoRef, ":")
	if len(parts) != 3 || parts[0] != "azure" {
		return repo.BackupManifest{}, repo.BackupStats{}, fmt.Errorf("invalid azure moref %q", vm.MoRef)
	}
	rg := parts[1]

	snapSuffix := time.Now().UTC().Format("20060102150405")
	session, err := r.BeginBackup(vm.Name, vm.MoRef, d.endpoint, "azsnap-"+snapSuffix)
	if err != nil {
		return repo.BackupManifest{}, repo.BackupStats{}, err
	}
	session.SetChainMetadata("full", "", "azure-vhd")
	committed := false
	defer func() {
		if !committed {
			session.Abort()
		}
	}()

	var baseOffset int64
	for idx, dk := range vm.Disks {
		snapName := fmt.Sprintf("dxvault-%s-%d-%s", sanitizeAzName(vm.Name), idx, snapSuffix)
		snapPath := fmt.Sprintf("/subscriptions/%s/resourceGroups/%s/providers/Microsoft.Compute/snapshots/%s?api-version=%s",
			url.PathEscape(d.subscriptionID), url.PathEscape(rg), url.PathEscape(snapName), diskAPIVer)

		loc := "eastus"
		if strings.HasPrefix(vm.HostMoRef, "loc:") {
			loc = strings.TrimPrefix(vm.HostMoRef, "loc:")
		}
		createPayload := map[string]any{
			"location": loc,
			"properties": map[string]any{
				"incremental": true,
				"creationData": map[string]any{
					"createOption":     "Copy",
					"sourceResourceId": dk.FileName,
				},
			},
		}
		if err := d.armJSON(ctx, http.MethodPut, snapPath, createPayload, nil); err != nil {
			return repo.BackupManifest{}, repo.BackupStats{}, fmt.Errorf("create azure snapshot %s: %w", snapName, err)
		}
		defer func(sp string) {
			delCtx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
			defer cancel()
			_ = d.armJSON(delCtx, http.MethodDelete, sp, nil, nil)
		}(snapPath)

		sasURL, err := d.beginGetAccess(ctx, rg, "snapshots", snapName, "Read")
		if err != nil {
			return repo.BackupManifest{}, repo.BackupStats{}, err
		}

		ranges, _ := d.fetchPageRanges(ctx, sasURL)
		if len(ranges) > 0 {
			pr, pw := io.Pipe()
			pipeErrCh := make(chan error, 1)
			go func() {
				for _, rgRange := range ranges {
					stream, sErr := d.openSASRange(ctx, sasURL, rgRange.Start, rgRange.End)
					if sErr != nil {
						_ = pw.CloseWithError(sErr)
						pipeErrCh <- sErr
						return
					}
					_, cpErr := io.Copy(pw, stream)
					_ = stream.Close()
					if cpErr != nil {
						_ = pw.CloseWithError(cpErr)
						pipeErrCh <- cpErr
						return
					}
				}
				_ = pw.Close()
				pipeErrCh <- nil
			}()

			var rd io.Reader = pr
			if wrapReader != nil {
				rd = wrapReader(pr, idx, dk.Label, baseOffset, vm.TotalDiskB)
			}
			wDisk, wErr := session.WriteDisk(dk.Key, dk.Label, dk.FileName, dk.CapacityBytes, rd)
			_ = pr.Close()
			if pipeErr := <-pipeErrCh; pipeErr != nil {
				_ = d.endGetAccess(context.Background(), rg, "snapshots", snapName)
				return repo.BackupManifest{}, repo.BackupStats{}, pipeErr
			}
			if wErr != nil {
				_ = d.endGetAccess(context.Background(), rg, "snapshots", snapName)
				return repo.BackupManifest{}, repo.BackupStats{}, wErr
			}
			baseOffset += wDisk.StreamBytes
		} else {
			stream, err := d.openSASRange(ctx, sasURL, -1, -1)
			if err != nil {
				_ = d.endGetAccess(context.Background(), rg, "snapshots", snapName)
				return repo.BackupManifest{}, repo.BackupStats{}, err
			}
			var rd io.Reader = stream
			if wrapReader != nil {
				rd = wrapReader(stream, idx, dk.Label, baseOffset, vm.TotalDiskB)
			}
			wDisk, wErr := session.WriteDisk(dk.Key, dk.Label, dk.FileName, dk.CapacityBytes, rd)
			_ = stream.Close()
			if wErr != nil {
				_ = d.endGetAccess(context.Background(), rg, "snapshots", snapName)
				return repo.BackupManifest{}, repo.BackupStats{}, wErr
			}
			baseOffset += wDisk.StreamBytes
		}
		_ = d.endGetAccess(context.Background(), rg, "snapshots", snapName)
	}

	manifest, stats, err := session.Commit()
	if err != nil {
		return repo.BackupManifest{}, repo.BackupStats{}, err
	}
	committed = true
	return manifest, stats, nil
}

// RestoreBackupDirect restores the OS Managed Disk from an Azure DXVault backup into target Resource Group.
func (d *Driver) RestoreBackupDirect(
	ctx context.Context,
	r *repo.Repo,
	manifest repo.BackupManifest,
	spec vadp.DirectRestoreSpec,
) (vadp.DirectRestoreResult, error) {
	if len(manifest.Disks) == 0 {
		return vadp.DirectRestoreResult{}, errors.New("backup contains no disks")
	}
	rg := strings.TrimSpace(spec.DatastoreName)
	if rg == "" {
		return vadp.DirectRestoreResult{}, errors.New("target Azure Resource Group (DatastoreName) is required")
	}
	loc := strings.TrimSpace(spec.NetworkName)
	if loc == "" {
		loc = "eastus"
	}

	disk0 := manifest.Disks[0]
	uploadSize := disk0.CapacityBytes
	if uploadSize <= 0 {
		uploadSize = maxInt64(disk0.StreamBytes, 512*1024*1024)
	}
	// Azure upload disk sizes require 512-byte footer alignment + 512 bytes.
	if uploadSize%512 != 0 {
		uploadSize = ((uploadSize / 512) + 1) * 512
	}

	diskName := sanitizeAzName(spec.VMName) + "-osdisk"
	diskPath := fmt.Sprintf("/subscriptions/%s/resourceGroups/%s/providers/Microsoft.Compute/disks/%s?api-version=%s",
		url.PathEscape(d.subscriptionID), url.PathEscape(rg), url.PathEscape(diskName), diskAPIVer)
	createDiskPayload := map[string]any{
		"location": loc,
		"properties": map[string]any{
			"creationData": map[string]any{
				"createOption":    "Upload",
				"uploadSizeBytes": uploadSize + 512,
			},
		},
	}
	if err := d.armJSON(ctx, http.MethodPut, diskPath, createDiskPayload, nil); err != nil {
		return vadp.DirectRestoreResult{}, fmt.Errorf("create upload disk %s: %w", diskName, err)
	}

	sasWriteURL, err := d.beginGetAccess(ctx, rg, "disks", diskName, "Write")
	if err != nil {
		return vadp.DirectRestoreResult{}, err
	}
	defer func() { _ = d.endGetAccess(context.Background(), rg, "disks", diskName) }()

	if err := d.uploadDiskViaPutPage(ctx, r, manifest.BackupID, 0, sasWriteURL); err != nil {
		return vadp.DirectRestoreResult{}, err
	}

	return vadp.DirectRestoreResult{
		VMMoRef:       fmt.Sprintf("azure:%s:%s", rg, spec.VMName),
		VMName:        spec.VMName,
		DatastoreName: rg,
		DiskCount:     1,
		PoweredOn:     false,
	}, nil
}

func (d *Driver) beginGetAccess(ctx context.Context, rg, resourceType, name, access string) (string, error) {
	path := fmt.Sprintf("/subscriptions/%s/resourceGroups/%s/providers/Microsoft.Compute/%s/%s/beginGetAccess?api-version=%s",
		url.PathEscape(d.subscriptionID), url.PathEscape(rg), resourceType, url.PathEscape(name), diskAPIVer)
	var out struct {
		AccessSAS string `json:"accessSAS"`
	}
	if err := d.armJSON(ctx, http.MethodPost, path, map[string]any{"access": access, "durationInSeconds": 3600}, &out); err != nil {
		return "", err
	}
	if out.AccessSAS == "" {
		return "", fmt.Errorf("azure beginGetAccess returned empty SAS URL for %s/%s", resourceType, name)
	}
	return out.AccessSAS, nil
}

func (d *Driver) endGetAccess(ctx context.Context, rg, resourceType, name string) error {
	path := fmt.Sprintf("/subscriptions/%s/resourceGroups/%s/providers/Microsoft.Compute/%s/%s/endGetAccess?api-version=%s",
		url.PathEscape(d.subscriptionID), url.PathEscape(rg), resourceType, url.PathEscape(name), diskAPIVer)
	return d.armJSON(ctx, http.MethodPost, path, map[string]any{}, nil)
}

type pageRange struct {
	Start int64 `xml:"Start"`
	End   int64 `xml:"End"`
}

func (d *Driver) fetchPageRanges(ctx context.Context, sasURL string) ([]pageRange, error) {
	sep := "&"
	if !strings.Contains(sasURL, "?") {
		sep = "?"
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, sasURL+sep+"comp=pagelist", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("x-ms-version", "2020-10-02")
	resp, err := d.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return nil, fmt.Errorf("pagelist HTTP %d", resp.StatusCode)
	}
	var parsed struct {
		Ranges []pageRange `xml:"PageRange"`
	}
	if err := xml.NewDecoder(resp.Body).Decode(&parsed); err != nil {
		return nil, err
	}
	return parsed.Ranges, nil
}

func (d *Driver) openSASRange(ctx context.Context, sasURL string, start, end int64) (io.ReadCloser, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, sasURL, nil)
	if err != nil {
		return nil, err
	}
	if start >= 0 && end >= start {
		req.Header.Set("Range", fmt.Sprintf("bytes=%d-%d", start, end))
	}
	resp, err := d.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode >= 300 {
		_ = resp.Body.Close()
		return nil, fmt.Errorf("azure SAS read HTTP %d", resp.StatusCode)
	}
	return resp.Body, nil
}

func (d *Driver) uploadDiskViaPutPage(ctx context.Context, r *repo.Repo, backupID string, diskIdx int, sasURL string) error {
	pr, pw := io.Pipe()
	errCh := make(chan error, 1)
	go func() {
		_, err := r.RestoreDisk(backupID, diskIdx, pw)
		_ = pw.CloseWithError(err)
		errCh <- err
	}()

	const pageBatch = 4 * 1024 * 1024 // 4 MiB Put Page batches
	buf := make([]byte, pageBatch)
	var offset int64
	sep := "&"
	if !strings.Contains(sasURL, "?") {
		sep = "?"
	}

	for {
		n, readErr := io.ReadFull(pr, buf)
		if n > 0 {
			aligned := n
			if aligned%512 != 0 {
				aligned = ((aligned / 512) + 1) * 512
				for i := n; i < aligned && i < len(buf); i++ {
					buf[i] = 0
				}
			}
			req, err := http.NewRequestWithContext(ctx, http.MethodPut, sasURL+sep+"comp=page", bytes.NewReader(buf[:aligned]))
			if err != nil {
				_ = pr.Close()
				return err
			}
			req.ContentLength = int64(aligned)
			req.Header.Set("x-ms-page-write", "update")
			req.Header.Set("x-ms-range", fmt.Sprintf("bytes=%d-%d", offset, offset+int64(aligned)-1))
			req.Header.Set("x-ms-version", "2020-10-02")

			resp, err := d.httpClient.Do(req)
			if err != nil {
				_ = pr.Close()
				return err
			}
			_ = resp.Body.Close()
			if resp.StatusCode >= 300 {
				_ = pr.Close()
				return fmt.Errorf("azure PutPage HTTP %d at offset %d", resp.StatusCode, offset)
			}
			offset += int64(aligned)
		}
		if readErr == io.EOF || readErr == io.ErrUnexpectedEOF {
			break
		}
		if readErr != nil {
			_ = pr.Close()
			return readErr
		}
	}
	return <-errCh
}

func resourceGroupFromID(id string) string {
	lower := strings.ToLower(id)
	const marker = "/resourcegroups/"
	idx := strings.Index(lower, marker)
	if idx < 0 {
		return "default-rg"
	}
	rest := id[idx+len(marker):]
	return strings.Split(rest, "/")[0]
}

func sanitizeAzName(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(s) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' {
			b.WriteRune(r)
		}
	}
	out := strings.Trim(b.String(), "-")
	if out == "" {
		return "dxvault"
	}
	if len(out) > 40 {
		out = out[:40]
	}
	return out
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func maxInt64(a, b int64) int64 {
	if a > b {
		return a
	}
	return b
}
