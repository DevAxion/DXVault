package aws

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/devaxion/dxvault/proxy/internal/driver"
	"github.com/devaxion/dxvault/proxy/internal/driver/vadp"
	"github.com/devaxion/dxvault/proxy/internal/repo"
)

const (
	ec2APIVersion = "2016-11-15"
	ebsBlockSize  = 524288 // 512 KiB fixed EBS Direct API block size
)

// Driver implements agent-less AWS EC2 + EBS Direct APIs backup & volume restore.
type Driver struct {
	endpoint     string
	region       string
	accessKey    string
	secretKey    string
	sessionToken string

	ec2Base    string
	ebsBase    string
	httpClient *http.Client
}

// New creates a new AWS EC2/EBS Direct driver.
func New() *Driver {
	return &Driver{
		httpClient: &http.Client{Timeout: 5 * time.Minute},
	}
}

// Name returns the driver identifier.
func (d *Driver) Name() string { return "aws" }

// SetTestEndpoints overrides EC2 and EBS Direct base URLs for mock HTTP tests.
func (d *Driver) SetTestEndpoints(ec2Base, ebsBase string, client *http.Client) {
	d.ec2Base = strings.TrimRight(ec2Base, "/")
	d.ebsBase = strings.TrimRight(ebsBase, "/")
	if client != nil {
		d.httpClient = client
	}
}

// IsAWSConfig detects whether explicit driver or endpoint targets AWS EC2.
func IsAWSConfig(explicitDriver, endpoint, _ string) bool {
	switch strings.ToLower(strings.TrimSpace(explicitDriver)) {
	case "aws", "ec2", "ebs":
		return true
	case "vmware", "vadp", "esxi", "vcenter", "proxmox", "pve", "azure", "arm", "az", "kvm", "libvirt":
		return false
	}
	ep := strings.ToLower(strings.TrimSpace(endpoint))
	return strings.HasPrefix(ep, "aws://") || strings.Contains(ep, "ec2.") && strings.Contains(ep, "amazonaws.com")
}

func parseAWSRegion(endpoint string) string {
	ep := strings.TrimSpace(endpoint)
	lower := strings.ToLower(ep)
	if strings.HasPrefix(lower, "aws://") {
		reg := strings.Trim(ep[len("aws://"):], "/")
		if reg != "" {
			return reg
		}
	}
	if u, err := url.Parse(ep); err == nil && u.Host != "" {
		parts := strings.Split(u.Hostname(), ".")
		if len(parts) >= 3 && parts[0] == "ec2" {
			return parts[1]
		}
	}
	if ep != "" && !strings.Contains(ep, "/") && !strings.Contains(ep, ".") {
		return ep
	}
	return "us-east-1"
}

// Connect stores AWS credentials and configures EC2/EBS Direct endpoints.
// Endpoint accepts "aws://us-east-1", "us-east-1", or an EC2 endpoint URL.
// Password accepts "<secretAccessKey>" or "<secretAccessKey>;<sessionToken>".
func (d *Driver) Connect(ctx context.Context, cfg driver.ConnectionConfig) error {
	ak := strings.TrimSpace(cfg.Username)
	if ak == "" || strings.TrimSpace(cfg.Password) == "" {
		return errors.New("AWS access key (user) and secret key (password) are required")
	}
	sk := cfg.Password
	var tok string
	if idx := strings.Index(sk, ";"); idx >= 0 {
		tok = strings.TrimSpace(sk[idx+1:])
		sk = sk[:idx]
	}
	reg := parseAWSRegion(cfg.Endpoint)
	d.endpoint = cfg.Endpoint
	d.region = reg
	d.accessKey = ak
	d.secretKey = sk
	d.sessionToken = tok

	if d.ec2Base == "" {
		if strings.HasPrefix(strings.ToLower(cfg.Endpoint), "http://") || strings.HasPrefix(strings.ToLower(cfg.Endpoint), "https://") {
			d.ec2Base = strings.TrimRight(cfg.Endpoint, "/")
		} else {
			d.ec2Base = fmt.Sprintf("https://ec2.%s.amazonaws.com", reg)
		}
	}
	if d.ebsBase == "" {
		d.ebsBase = fmt.Sprintf("https://ebs.%s.amazonaws.com", reg)
	}

	_, err := d.describeAvailabilityZones(ctx)
	return err
}

func (d *Driver) Close(context.Context) error { return nil }

func (d *Driver) Capabilities(context.Context) (driver.DriverCapabilities, error) {
	return driver.DriverCapabilities{
		SupportsAPIWrite: true,
		SupportsCBT:      true, // EBS Direct ListChangedBlocks
		TransportModes:   []string{"ebs-direct", "ec2-snapshot"},
	}, nil
}

type ec2DescribeInstancesResp struct {
	XMLName        xml.Name         `xml:"DescribeInstancesResponse"`
	ReservationSet []ec2Reservation `xml:"reservationSet>item"`
	NextToken      string           `xml:"nextToken"`
}

type ec2Reservation struct {
	Instances []ec2Instance `xml:"instancesSet>item"`
}

type ec2Instance struct {
	InstanceID       string              `xml:"instanceId"`
	InstanceType     string              `xml:"instanceType"`
	StateName        string              `xml:"instanceState>name"`
	PlacementAZ      string              `xml:"placement>availabilityZone"`
	PlatformDetails  string              `xml:"platformDetails"`
	BlockDeviceItems []ec2BlockDeviceMap `xml:"blockDeviceMapping>item"`
	Tags             []ec2Tag            `xml:"tagSet>item"`
}

type ec2BlockDeviceMap struct {
	DeviceName string `xml:"deviceName"`
	VolumeID   string `xml:"ebs>volumeId"`
}

type ec2Tag struct {
	Key   string `xml:"key"`
	Value string `xml:"value"`
}

type ec2DescribeVolumesResp struct {
	XMLName   xml.Name    `xml:"DescribeVolumesResponse"`
	VolumeSet []ec2Volume `xml:"volumeSet>item"`
}

type ec2Volume struct {
	VolumeID string `xml:"volumeId"`
	SizeGiB  int64  `xml:"size"`
	AZ       string `xml:"availabilityZone"`
	VolType  string `xml:"volumeType"`
}

type ec2DescribeAZResp struct {
	XMLName xml.Name `xml:"DescribeAvailabilityZonesResponse"`
	AZSet   []struct {
		ZoneName string `xml:"zoneName"`
		State    string `xml:"zoneState"`
	} `xml:"availabilityZoneInfo>item"`
}

func (d *Driver) describeAvailabilityZones(ctx context.Context) ([]string, error) {
	q := url.Values{}
	q.Set("Action", "DescribeAvailabilityZones")
	q.Set("Version", ec2APIVersion)
	raw, err := d.doSignedEC2(ctx, q)
	if err != nil {
		return nil, err
	}
	var parsed ec2DescribeAZResp
	if err := xml.Unmarshal(raw, &parsed); err != nil {
		return nil, fmt.Errorf("parse DescribeAvailabilityZones: %w", err)
	}
	zones := make([]string, 0, len(parsed.AZSet))
	for _, z := range parsed.AZSet {
		if z.ZoneName != "" {
			zones = append(zones, z.ZoneName)
		}
	}
	return zones, nil
}

func (d *Driver) describeVolumesMap(ctx context.Context) (map[string]ec2Volume, error) {
	q := url.Values{}
	q.Set("Action", "DescribeVolumes")
	q.Set("Version", ec2APIVersion)
	raw, err := d.doSignedEC2(ctx, q)
	if err != nil {
		return nil, err
	}
	var parsed ec2DescribeVolumesResp
	if err := xml.Unmarshal(raw, &parsed); err != nil {
		return nil, fmt.Errorf("parse DescribeVolumes: %w", err)
	}
	out := make(map[string]ec2Volume, len(parsed.VolumeSet))
	for _, v := range parsed.VolumeSet {
		out[v.VolumeID] = v
	}
	return out, nil
}

// ListVMs enumerates EC2 instances and their attached EBS volumes.
func (d *Driver) ListVMs(ctx context.Context) ([]driver.VMInfo, error) {
	volMap, _ := d.describeVolumesMap(ctx)

	var vms []driver.VMInfo
	nextToken := ""
	for {
		q := url.Values{}
		q.Set("Action", "DescribeInstances")
		q.Set("Version", ec2APIVersion)
		if nextToken != "" {
			q.Set("NextToken", nextToken)
		}
		raw, err := d.doSignedEC2(ctx, q)
		if err != nil {
			return nil, err
		}
		var parsed ec2DescribeInstancesResp
		if err := xml.Unmarshal(raw, &parsed); err != nil {
			return nil, fmt.Errorf("parse DescribeInstances: %w", err)
		}

		for _, res := range parsed.ReservationSet {
			for _, inst := range res.Instances {
				name := inst.InstanceID
				for _, tag := range inst.Tags {
					if strings.EqualFold(tag.Key, "Name") && strings.TrimSpace(tag.Value) != "" {
						name = strings.TrimSpace(tag.Value)
						break
					}
				}
				ps := "poweredOff"
				if strings.EqualFold(inst.StateName, "running") {
					ps = "poweredOn"
				}
				var disks []driver.DiskInfo
				var totalB int64
				for idx, bd := range inst.BlockDeviceItems {
					if bd.VolumeID == "" {
						continue
					}
					sizeB := int64(8) * 1024 * 1024 * 1024
					if vol, ok := volMap[bd.VolumeID]; ok && vol.SizeGiB > 0 {
						sizeB = vol.SizeGiB * 1024 * 1024 * 1024
					}
					totalB += sizeB
					disks = append(disks, driver.DiskInfo{
						Key:             int32(idx),
						Label:           fmt.Sprintf("%s (%s)", bd.DeviceName, bd.VolumeID),
						FileName:        bd.VolumeID,
						CapacityBytes:   sizeB,
						ThinProvisioned: true,
						DiskMode:        "ebs",
					})
				}
				vms = append(vms, driver.VMInfo{
					MoRef:      inst.InstanceID,
					Name:       name,
					GuestOS:    inst.PlatformDetails,
					PowerState: ps,
					CBTEnabled: true,
					HostMoRef:  inst.PlacementAZ,
					TotalDiskB: totalB,
					Disks:      disks,
				})
			}
		}

		if parsed.NextToken == "" {
			break
		}
		nextToken = parsed.NextToken
	}

	sort.Slice(vms, func(i, j int) bool { return vms[i].Name < vms[j].Name })
	return vms, nil
}

// Inventory returns AWS EC2 region summary and EC2 instances.
func (d *Driver) Inventory(ctx context.Context) (driver.InventoryReport, error) {
	caps, _ := d.Capabilities(ctx)
	zones, err := d.describeAvailabilityZones(ctx)
	if err != nil {
		return driver.InventoryReport{}, err
	}
	vms, err := d.ListVMs(ctx)
	if err != nil {
		return driver.InventoryReport{}, err
	}
	hosts := []driver.HostInfo{{
		Name:            "aws-" + d.region,
		MoRef:           d.region,
		Product:         "AWS EC2 + EBS Direct",
		Version:         ec2APIVersion,
		Build:           strings.Join(zones, ","),
		ConnectionState: "connected",
	}}
	return driver.InventoryReport{
		APIType:      "AWS-EC2",
		APIVersion:   ec2APIVersion,
		ProductName:  fmt.Sprintf("AWS EC2 (%s)", d.region),
		Capabilities: caps,
		Hosts:        hosts,
		VMs:          vms,
	}, nil
}

// ListTargetResources lists Availability Zones as datastores for EBS volume restore.
func (d *Driver) ListTargetResources(ctx context.Context) (vadp.TargetResources, error) {
	zones, err := d.describeAvailabilityZones(ctx)
	if err != nil {
		return vadp.TargetResources{}, err
	}
	var res vadp.TargetResources
	for _, z := range zones {
		res.Datastores = append(res.Datastores, vadp.TargetDatastore{
			Name:          z,
			Type:          "AWS-AZ",
			CapacityBytes: 1024 * 1024 * 1024 * 1024,
			FreeBytes:     1024 * 1024 * 1024 * 1024,
		})
	}
	res.Networks = []string{"default-vpc"}
	return res, nil
}

// ResolveVM finds an EC2 instance by InstanceId or Name tag.
func (d *Driver) ResolveVM(ctx context.Context, ident string) (driver.VMInfo, error) {
	vms, err := d.ListVMs(ctx)
	if err != nil {
		return driver.VMInfo{}, err
	}
	id := strings.TrimSpace(ident)
	for _, vm := range vms {
		if strings.EqualFold(vm.MoRef, id) || strings.EqualFold(vm.Name, id) {
			return vm, nil
		}
	}
	return driver.VMInfo{}, fmt.Errorf("AWS EC2 instance %q not found", ident)
}

type ec2CreateSnapshotResp struct {
	XMLName    xml.Name `xml:"CreateSnapshotResponse"`
	SnapshotID string   `xml:"snapshotId"`
	VolumeSize int64    `xml:"volumeSize"`
	Status     string   `xml:"status"`
}

type ec2DescribeSnapshotsResp struct {
	XMLName   xml.Name `xml:"DescribeSnapshotsResponse"`
	Snapshots []struct {
		SnapshotID string `xml:"snapshotId"`
		Status     string `xml:"status"`
		VolumeSize int64  `xml:"volumeSize"`
	} `xml:"snapshotSet>item"`
}

func (d *Driver) createAndWaitSnapshot(ctx context.Context, volumeID, desc string) (string, error) {
	q := url.Values{}
	q.Set("Action", "CreateSnapshot")
	q.Set("Version", ec2APIVersion)
	q.Set("VolumeId", volumeID)
	q.Set("Description", desc)
	raw, err := d.doSignedEC2(ctx, q)
	if err != nil {
		return "", err
	}
	var cr ec2CreateSnapshotResp
	if err := xml.Unmarshal(raw, &cr); err != nil {
		return "", fmt.Errorf("parse CreateSnapshot: %w", err)
	}
	if cr.SnapshotID == "" {
		return "", errors.New("CreateSnapshot returned empty snapshotId")
	}
	if strings.EqualFold(cr.Status, "completed") {
		return cr.SnapshotID, nil
	}

	ticker := time.NewTicker(1500 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-ticker.C:
			dq := url.Values{}
			dq.Set("Action", "DescribeSnapshots")
			dq.Set("Version", ec2APIVersion)
			dq.Set("SnapshotId.1", cr.SnapshotID)
			dRaw, err := d.doSignedEC2(ctx, dq)
			if err != nil {
				return "", err
			}
			var ds ec2DescribeSnapshotsResp
			if err := xml.Unmarshal(dRaw, &ds); err != nil {
				return "", err
			}
			if len(ds.Snapshots) > 0 {
				st := strings.ToLower(ds.Snapshots[0].Status)
				if st == "completed" {
					return cr.SnapshotID, nil
				}
				if st == "error" {
					return "", fmt.Errorf("EBS snapshot %s entered error state", cr.SnapshotID)
				}
			}
		}
	}
}

func (d *Driver) deleteSnapshot(ctx context.Context, snapID string) error {
	q := url.Values{}
	q.Set("Action", "DeleteSnapshot")
	q.Set("Version", ec2APIVersion)
	q.Set("SnapshotId", snapID)
	_, err := d.doSignedEC2(ctx, q)
	return err
}

type ebsBlock struct {
	BlockIndex int64  `json:"BlockIndex"`
	BlockToken string `json:"BlockToken"`
}

type ebsChangedBlock struct {
	BlockIndex       int64  `json:"BlockIndex"`
	FirstBlockToken  string `json:"FirstBlockToken"`
	SecondBlockToken string `json:"SecondBlockToken"`
}

type ebsListBlocksResp struct {
	Blocks     []ebsBlock `json:"Blocks"`
	BlockSize  int64      `json:"BlockSize"`
	VolumeSize int64      `json:"VolumeSize"`
	NextToken  string     `json:"NextToken"`
}

type ebsListChangedResp struct {
	ChangedBlocks []ebsChangedBlock `json:"ChangedBlocks"`
	BlockSize     int64             `json:"BlockSize"`
	VolumeSize    int64             `json:"VolumeSize"`
	NextToken     string            `json:"NextToken"`
}

func (d *Driver) listSnapshotBlocks(ctx context.Context, snapID string) ([]ebsBlock, int64, error) {
	var all []ebsBlock
	blockSize := int64(ebsBlockSize)
	nextToken := ""
	for {
		path := fmt.Sprintf("/snapshots/%s/blocks", url.PathEscape(snapID))
		q := url.Values{}
		q.Set("maxResults", "1000")
		if nextToken != "" {
			q.Set("pageToken", nextToken)
		}
		raw, _, err := d.doSignedEBS(ctx, http.MethodGet, path, q, nil, nil)
		if err != nil {
			return nil, 0, err
		}
		var parsed ebsListBlocksResp
		if err := json.Unmarshal(raw, &parsed); err != nil {
			return nil, 0, fmt.Errorf("parse ListSnapshotBlocks: %w", err)
		}
		if parsed.BlockSize > 0 {
			blockSize = parsed.BlockSize
		}
		all = append(all, parsed.Blocks...)
		if parsed.NextToken == "" {
			break
		}
		nextToken = parsed.NextToken
	}
	return all, blockSize, nil
}

func (d *Driver) listChangedBlocks(ctx context.Context, prevSnapID, currSnapID string) ([]ebsBlock, int64, error) {
	var out []ebsBlock
	blockSize := int64(ebsBlockSize)
	nextToken := ""
	for {
		path := fmt.Sprintf("/snapshots/%s/changedblocks", url.PathEscape(currSnapID))
		q := url.Values{}
		q.Set("firstSnapshotId", prevSnapID)
		q.Set("maxResults", "1000")
		if nextToken != "" {
			q.Set("pageToken", nextToken)
		}
		raw, _, err := d.doSignedEBS(ctx, http.MethodGet, path, q, nil, nil)
		if err != nil {
			return nil, 0, err
		}
		var parsed ebsListChangedResp
		if err := json.Unmarshal(raw, &parsed); err != nil {
			return nil, 0, fmt.Errorf("parse ListChangedBlocks: %w", err)
		}
		if parsed.BlockSize > 0 {
			blockSize = parsed.BlockSize
		}
		for _, cb := range parsed.ChangedBlocks {
			tok := cb.SecondBlockToken
			if tok == "" {
				tok = cb.FirstBlockToken
			}
			out = append(out, ebsBlock{BlockIndex: cb.BlockIndex, BlockToken: tok})
		}
		if parsed.NextToken == "" {
			break
		}
		nextToken = parsed.NextToken
	}
	return out, blockSize, nil
}

func (d *Driver) getSnapshotBlock(ctx context.Context, snapID string, blockIndex int64, token string) ([]byte, error) {
	path := fmt.Sprintf("/snapshots/%s/blocks/%d", url.PathEscape(snapID), blockIndex)
	q := url.Values{}
	q.Set("blockToken", token)
	raw, _, err := d.doSignedEBS(ctx, http.MethodGet, path, q, nil, nil)
	return raw, err
}

// StreamVMBackup creates transient EBS snapshots for all attached volumes, reads populated/changed
// blocks via EBS Direct APIs, and writes deduplicated encrypted extents into r.
func (d *Driver) StreamVMBackup(
	ctx context.Context,
	vm driver.VMInfo,
	r *repo.Repo,
	wrapProgress func(src io.Reader, idx int, label string, baseOff, totalB int64) io.Reader,
) (repo.BackupManifest, repo.BackupStats, error) {
	if len(vm.Disks) == 0 {
		return repo.BackupManifest{}, repo.BackupStats{}, fmt.Errorf("AWS EC2 instance %s has no attached EBS volumes", vm.Name)
	}

	prevByDisk := map[int32]string{}
	parentID := ""
	if existing, err := r.ListBackups(); err == nil {
		for _, bm := range existing {
			if bm.VMMoRef == vm.MoRef && bm.DiskFormat == "aws-ebs-raw" {
				parentID = bm.BackupID
				for _, pd := range bm.Disks {
					if pd.ChangeID != "" {
						prevByDisk[pd.Key] = pd.ChangeID
					}
				}
				break
			}
		}
	}

	snapSuffix := time.Now().UTC().Format("20060102T150405Z")
	snapLabel := "dxvault-ebs-" + snapSuffix
	session, err := r.BeginBackup(vm.Name, vm.MoRef, d.endpoint, snapLabel)
	if err != nil {
		return repo.BackupManifest{}, repo.BackupStats{}, err
	}
	bType := "full"
	if parentID != "" && len(prevByDisk) > 0 {
		bType = "incremental"
	} else {
		parentID = ""
	}
	session.SetChainMetadata(bType, parentID, "aws-ebs-raw")
	committed := false
	defer func() {
		if !committed {
			session.Abort()
		}
	}()

	for idx, disk := range vm.Disks {
		snapID, err := d.createAndWaitSnapshot(ctx, disk.FileName, snapLabel)
		if err != nil {
			return repo.BackupManifest{}, repo.BackupStats{}, err
		}

		var blocks []ebsBlock
		var blkSize int64
		prevSnap := prevByDisk[disk.Key]
		if prevSnap != "" {
			blocks, blkSize, err = d.listChangedBlocks(ctx, prevSnap, snapID)
			if err != nil {
				blocks, blkSize, err = d.listSnapshotBlocks(ctx, snapID)
				session.SetChainMetadata("full", "", "aws-ebs-raw")
			}
		} else {
			blocks, blkSize, err = d.listSnapshotBlocks(ctx, snapID)
		}
		if err != nil {
			_ = d.deleteSnapshot(context.Background(), snapID)
			return repo.BackupManifest{}, repo.BackupStats{}, err
		}

		if prevSnap != "" && prevSnap != snapID {
			_ = d.deleteSnapshot(context.Background(), prevSnap)
		}

		md := repo.ManifestDisk{
			Key:           disk.Key,
			Label:         disk.Label,
			FileName:      fmt.Sprintf("%s.raw", disk.FileName),
			CapacityBytes: disk.CapacityBytes,
			ChangeID:      snapID,
		}

		var totalExpected int64 = int64(len(blocks)) * blkSize
		var processed int64
		for _, blk := range blocks {
			data, err := d.getSnapshotBlock(ctx, snapID, blk.BlockIndex, blk.BlockToken)
			if err != nil {
				return repo.BackupManifest{}, repo.BackupStats{}, err
			}
			var src io.Reader = bytes.NewReader(data)
			if wrapProgress != nil {
				src = wrapProgress(src, idx, disk.Label, processed, totalExpected)
			}
			off := blk.BlockIndex * blkSize
			written, err := session.WriteExtent(&md, off, src)
			if err != nil {
				return repo.BackupManifest{}, repo.BackupStats{}, err
			}
			processed += written
		}
		session.AddDiskRecord(md)
	}

	manifest, stats, err := session.Commit()
	if err != nil {
		return repo.BackupManifest{}, repo.BackupStats{}, err
	}
	committed = true
	return manifest, stats, nil
}

type ebsStartSnapshotResp struct {
	SnapshotID string `json:"SnapshotId"`
	BlockSize  int64  `json:"BlockSize"`
}

// RestoreBackupDirect streams deduplicated disks from r into EBS Direct StartSnapshot/PutSnapshotBlock/CompleteSnapshot
// and creates new EC2 EBS volume(s) in spec.DatastoreName (AZ).
func (d *Driver) RestoreBackupDirect(
	ctx context.Context,
	r *repo.Repo,
	manifest repo.BackupManifest,
	spec vadp.DirectRestoreSpec,
) (vadp.DirectRestoreResult, error) {
	if len(manifest.Disks) == 0 {
		return vadp.DirectRestoreResult{}, errors.New("manifest has no disks to restore")
	}

	az := strings.TrimSpace(spec.DatastoreName)
	if az == "" {
		zones, err := d.describeAvailabilityZones(ctx)
		if err != nil || len(zones) == 0 {
			return vadp.DirectRestoreResult{}, errors.New("target Availability Zone (datastore) is required")
		}
		az = zones[0]
	}

	vmName := strings.TrimSpace(spec.VMName)
	if vmName == "" {
		vmName = manifest.VMName + "-restored"
	}

	var firstVolID string
	for idx, disk := range manifest.Disks {
		volGiB := disk.CapacityBytes / (1024 * 1024 * 1024)
		if volGiB < 1 {
			volGiB = 1
		}
		startBody, _ := json.Marshal(map[string]any{
			"VolumeSize":  volGiB,
			"Description": fmt.Sprintf("DXVault restore %s disk %d", vmName, idx),
		})
		sRaw, _, err := d.doSignedEBS(ctx, http.MethodPost, "/snapshots", nil, startBody, map[string]string{
			"content-type": "application/json",
		})
		if err != nil {
			return vadp.DirectRestoreResult{}, err
		}
		var started ebsStartSnapshotResp
		if err := json.Unmarshal(sRaw, &started); err != nil {
			return vadp.DirectRestoreResult{}, fmt.Errorf("parse StartSnapshot: %w", err)
		}

		vd, err := r.OpenVirtualDisk(manifest.BackupID, idx)
		if err != nil {
			return vadp.DirectRestoreResult{}, err
		}

		uploadBlock := func(blkIdx int64, data []byte) error {
			if isAllZero(data) {
				return nil
			}
			chunk := make([]byte, ebsBlockSize)
			copy(chunk, data)
			sum := sha256.Sum256(chunk)
			sumB64 := base64.StdEncoding.EncodeToString(sum[:])

			putPath := fmt.Sprintf("/snapshots/%s/blocks/%d", url.PathEscape(started.SnapshotID), blkIdx)
			_, _, putErr := d.doSignedEBS(ctx, http.MethodPut, putPath, nil, chunk, map[string]string{
				"x-amz-data-length":       strconv.Itoa(len(chunk)),
				"x-amz-checksum":          sumB64,
				"x-amz-checksum-algorithm": "SHA256",
			})
			return putErr
		}

		var changedCount int64
		buf := make([]byte, ebsBlockSize)
		if len(disk.Extents) > 0 {
			seenBlk := make(map[int64]bool)
			for _, ext := range disk.Extents {
				startBlk := ext.Offset / ebsBlockSize
				endBlk := (ext.Offset + ext.Length + ebsBlockSize - 1) / ebsBlockSize
				for b := startBlk; b < endBlk; b++ {
					if seenBlk[b] {
						continue
					}
					seenBlk[b] = true
					for i := range buf {
						buf[i] = 0
					}
					n, rErr := vd.ReadAt(buf, b*ebsBlockSize)
					if rErr != nil && !errors.Is(rErr, io.EOF) {
						_ = vd.Close()
						return vadp.DirectRestoreResult{}, rErr
					}
					if n > 0 && !isAllZero(buf[:n]) {
						if err := uploadBlock(b, buf[:n]); err != nil {
							_ = vd.Close()
							return vadp.DirectRestoreResult{}, err
						}
						changedCount++
					}
				}
			}
		} else {
			limit := disk.StreamBytes
			if limit <= 0 {
				limit = vd.Size()
			}
			sr := io.NewSectionReader(vd, 0, limit)
			var blockIndex int64
			for {
				n, readErr := io.ReadFull(sr, buf)
				if n > 0 {
					if !isAllZero(buf[:n]) {
						if err := uploadBlock(blockIndex, buf[:n]); err != nil {
							_ = vd.Close()
							return vadp.DirectRestoreResult{}, err
						}
						changedCount++
					}
					blockIndex++
				}
				if readErr == io.EOF || readErr == io.ErrUnexpectedEOF {
					break
				}
				if readErr != nil {
					_ = vd.Close()
					return vadp.DirectRestoreResult{}, readErr
				}
			}
		}
		_ = vd.Close()

		compPath := fmt.Sprintf("/snapshots/completion/%s", url.PathEscape(started.SnapshotID))
		_, _, err = d.doSignedEBS(ctx, http.MethodPost, compPath, nil, []byte("{}"), map[string]string{
			"x-amz-changedblocks-count": strconv.FormatInt(changedCount, 10),
		})
		if err != nil {
			return vadp.DirectRestoreResult{}, err
		}

		// Create EBS volume from completed snapshot in target AZ.
		cq := url.Values{}
		cq.Set("Action", "CreateVolume")
		cq.Set("Version", ec2APIVersion)
		cq.Set("AvailabilityZone", az)
		cq.Set("SnapshotId", started.SnapshotID)
		cq.Set("VolumeType", "gp3")
		cq.Set("TagSpecification.1.ResourceType", "volume")
		cq.Set("TagSpecification.1.Tag.1.Key", "Name")
		cq.Set("TagSpecification.1.Tag.1.Value", fmt.Sprintf("%s-disk%d", vmName, idx))
		vRaw, err := d.doSignedEC2(ctx, cq)
		if err != nil {
			return vadp.DirectRestoreResult{}, err
		}
		var volResp struct {
			VolumeID string `xml:"volumeId"`
		}
		_ = xml.Unmarshal(vRaw, &volResp)
		if firstVolID == "" {
			firstVolID = volResp.VolumeID
			if firstVolID == "" {
				firstVolID = started.SnapshotID
			}
		}
	}

	return vadp.DirectRestoreResult{
		VMName:        vmName,
		VMMoRef:       firstVolID,
		DatastoreName: az,
		DiskCount:     len(manifest.Disks),
		PoweredOn:     false,
	}, nil
}

// --- AWS SigV4 HTTP Helpers ---

func (d *Driver) doSignedEC2(ctx context.Context, form url.Values) ([]byte, error) {
	u, err := url.Parse(d.ec2Base + "/")
	if err != nil {
		return nil, err
	}
	payload := []byte(form.Encode())
	req, err := d.signAWSRequest(ctx, "ec2", http.MethodPost, u, payload, map[string]string{
		"content-type": "application/x-www-form-urlencoded; charset=utf-8",
	})
	if err != nil {
		return nil, err
	}
	resp, err := d.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode >= 300 {
		return nil, fmt.Errorf("AWS EC2 %s failed (%d): %s", form.Get("Action"), resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return body, nil
}

func (d *Driver) doSignedEBS(ctx context.Context, method, path string, q url.Values, payload []byte, extraHeaders map[string]string) ([]byte, http.Header, error) {
	u, err := url.Parse(d.ebsBase + path)
	if err != nil {
		return nil, nil, err
	}
	if len(q) > 0 {
		u.RawQuery = q.Encode()
	}
	req, err := d.signAWSRequest(ctx, "ebs", method, u, payload, extraHeaders)
	if err != nil {
		return nil, nil, err
	}
	resp, err := d.httpClient.Do(req)
	if err != nil {
		return nil, nil, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode >= 300 {
		return nil, resp.Header, fmt.Errorf("AWS EBS Direct %s %s failed (%d): %s", method, path, resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return body, resp.Header, nil
}

func (d *Driver) signAWSRequest(ctx context.Context, service, method string, u *url.URL, payload []byte, extra map[string]string) (*http.Request, error) {
	var bodyReader io.Reader
	if len(payload) > 0 {
		bodyReader = bytes.NewReader(payload)
	}
	req, err := http.NewRequestWithContext(ctx, method, u.String(), bodyReader)
	if err != nil {
		return nil, err
	}
	if len(payload) > 0 {
		req.ContentLength = int64(len(payload))
	}

	sum := sha256.Sum256(payload)
	payloadHash := hex.EncodeToString(sum[:])

	now := time.Now().UTC()
	amzDate := now.Format("20060102T150405Z")
	dateStamp := now.Format("20060102")

	hdrs := map[string]string{
		"host":                 u.Host,
		"x-amz-content-sha256": payloadHash,
		"x-amz-date":           amzDate,
	}
	if d.sessionToken != "" {
		hdrs["x-amz-security-token"] = d.sessionToken
	}
	for k, v := range extra {
		if strings.TrimSpace(v) != "" {
			hdrs[strings.ToLower(k)] = strings.TrimSpace(v)
		}
	}
	for k, v := range hdrs {
		if k == "host" {
			req.Header.Set("Host", v)
		} else {
			req.Header.Set(k, v)
		}
	}

	keys := make([]string, 0, len(hdrs))
	for k := range hdrs {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var canonHdrs strings.Builder
	for _, k := range keys {
		canonHdrs.WriteString(k)
		canonHdrs.WriteByte(':')
		canonHdrs.WriteString(hdrs[k])
		canonHdrs.WriteByte('\n')
	}
	signedHdrs := strings.Join(keys, ";")

	canonPath := u.EscapedPath()
	if canonPath == "" {
		canonPath = "/"
	}
	canonQuery := canonicalQueryString(u.Query())
	canonReq := strings.Join([]string{
		method,
		canonPath,
		canonQuery,
		canonHdrs.String(),
		signedHdrs,
		payloadHash,
	}, "\n")

	crSum := sha256.Sum256([]byte(canonReq))
	scope := fmt.Sprintf("%s/%s/%s/aws4_request", dateStamp, d.region, service)
	stringToSign := fmt.Sprintf("AWS4-HMAC-SHA256\n%s\n%s\n%s", amzDate, scope, hex.EncodeToString(crSum[:]))

	kDate := hmacSHA256([]byte("AWS4"+d.secretKey), dateStamp)
	kRegion := hmacSHA256(kDate, d.region)
	kService := hmacSHA256(kRegion, service)
	kSigning := hmacSHA256(kService, "aws4_request")
	sig := hex.EncodeToString(hmacSHA256(kSigning, stringToSign))

	auth := fmt.Sprintf("AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s",
		d.accessKey, scope, signedHdrs, sig)
	req.Header.Set("Authorization", auth)
	return req, nil
}

func canonicalQueryString(q url.Values) string {
	if len(q) == 0 {
		return ""
	}
	keys := make([]string, 0, len(q))
	for k := range q {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var parts []string
	for _, k := range keys {
		vals := append([]string(nil), q[k]...)
		sort.Strings(vals)
		for _, v := range vals {
			parts = append(parts, awsQueryEscape(k)+"="+awsQueryEscape(v))
		}
	}
	return strings.Join(parts, "&")
}

func awsQueryEscape(s string) string {
	return strings.ReplaceAll(url.QueryEscape(s), "+", "%20")
}

func hmacSHA256(key []byte, data string) []byte {
	h := hmac.New(sha256.New, key)
	h.Write([]byte(data))
	return h.Sum(nil)
}

func isAllZero(b []byte) bool {
	for _, x := range b {
		if x != 0 {
			return false
		}
	}
	return true
}
