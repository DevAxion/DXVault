package vpowernfs

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/devaxion/dxvault/proxy/internal/repo"
)

const cowBlockSize int64 = 4096

// ExportSpec configures one virtual VM NFS export directory.
type ExportSpec struct {
	ExportPath  string // e.g. /dxvault/<mountId>
	MountID     string
	VMName      string // e.g. TINDA-SSL-TEST-live
	NetworkName string // optional ESXi portgroup name
	NumCPUs     int32
	MemoryMB    int64
	GuestOS     string // optional VMware guestOS (default otherGuest64)
	OverlayDir  string // temporary host directory deleted on unmount
	Repo        *repo.Repo
	Disks       []*repo.VirtualDisk
}

type cowDiskFile struct {
	mu            sync.Mutex
	vd            *repo.VirtualDisk
	size          int64
	overlayFile   *os.File
	writtenBlocks map[int64]bool
	mtime         time.Time
}

func newCowDiskFile(vd *repo.VirtualDisk, overlayPath string) (*cowDiskFile, error) {
	f, err := os.OpenFile(overlayPath, os.O_CREATE|os.O_RDWR|os.O_TRUNC, 0o600)
	if err != nil {
		return nil, err
	}
	sz := vd.Size()
	if rem := sz % 512; rem != 0 {
		sz += 512 - rem
	}
	return &cowDiskFile{
		vd:            vd,
		size:          sz,
		overlayFile:   f,
		writtenBlocks: make(map[int64]bool),
		mtime:         time.Now().UTC(),
	}, nil
}

func (c *cowDiskFile) Close() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.overlayFile != nil {
		_ = c.overlayFile.Close()
		c.overlayFile = nil
	}
	if c.vd != nil {
		_ = c.vd.Close()
		c.vd = nil
	}
}

func (c *cowDiskFile) ReadAt(off int64, count uint32) ([]byte, bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if off >= c.size {
		return nil, true, nil
	}
	want := int64(count)
	if off+want > c.size {
		want = c.size - off
	}
	out := make([]byte, want)
	var pos int64
	for pos < want {
		cur := off + pos
		blk := cur / cowBlockSize
		inBlk := cur % cowBlockSize
		step := cowBlockSize - inBlk
		if step > want-pos {
			step = want - pos
		}
		if c.writtenBlocks[blk] {
			n, err := c.overlayFile.ReadAt(out[pos:pos+step], cur)
			if err != nil && err != io.EOF {
				return nil, false, err
			}
			_ = n
		} else if cur < c.vd.Size() {
			avail := min(step, c.vd.Size()-cur)
			n, err := c.vd.ReadAt(out[pos:pos+avail], cur)
			if err != nil && err != io.EOF {
				return nil, false, err
			}
			_ = n
		}
		pos += step
	}
	eof := off+want >= c.size
	return out, eof, nil
}

func (c *cowDiskFile) WriteAt(off int64, data []byte) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.overlayFile == nil {
		return os.ErrClosed
	}
	if off+int64(len(data)) > c.size {
		c.size = off + int64(len(data))
	}
	var pos int64
	total := int64(len(data))
	var blkBuf [cowBlockSize]byte
	for pos < total {
		cur := off + pos
		blk := cur / cowBlockSize
		inBlk := cur % cowBlockSize
		step := cowBlockSize - inBlk
		if step > total-pos {
			step = total - pos
		}
		if !c.writtenBlocks[blk] {
			clear(blkBuf[:])
			blkStart := blk * cowBlockSize
			if blkStart < c.vd.Size() {
				avail := min(cowBlockSize, c.vd.Size()-blkStart)
				_, err := c.vd.ReadAt(blkBuf[:avail], blkStart)
				if err != nil && err != io.EOF {
					return err
				}
			}
			if _, err := c.overlayFile.WriteAt(blkBuf[:], blkStart); err != nil {
				return err
			}
			c.writtenBlocks[blk] = true
		}
		if _, err := c.overlayFile.WriteAt(data[pos:pos+step], cur); err != nil {
			return err
		}
		pos += step
	}
	c.mtime = time.Now().UTC()
	return nil
}

func (c *cowDiskFile) SetSize(newSize int64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if newSize >= 0 {
		c.size = newSize
		c.mtime = time.Now().UTC()
	}
}

func (c *cowDiskFile) Info() (size int64, mtime time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.size, c.mtime
}

type fsNode struct {
	id   uint64
	rel  string // clean relative path under fsRoot ("" for export root)
	disk *cowDiskFile
}

// VirtualExport represents one mounted VM folder exposed as an NFSv3 share.
type VirtualExport struct {
	id         uint64
	exportPath string
	overlayDir string
	fsRoot     string
	repo       *repo.Repo

	mu         sync.Mutex
	nextNodeID uint64
	byID       map[uint64]*fsNode
	byRel      map[string]*fsNode
	disks      []*cowDiskFile
	totalDiskB int64
}

func NewVirtualExport(id uint64, spec ExportSpec) (*VirtualExport, error) {
	if spec.NumCPUs <= 0 {
		spec.NumCPUs = 2
	}
	if spec.MemoryMB <= 0 {
		spec.MemoryMB = 4096
	}
	if strings.TrimSpace(spec.GuestOS) == "" {
		spec.GuestOS = "otherGuest64"
	}
	vmName := sanitizeVMToken(spec.VMName)
	if vmName == "" {
		vmName = "dxvault-live-vm"
	}

	fsRoot := filepath.Join(spec.OverlayDir, "fs")
	vmDir := filepath.Join(fsRoot, vmName)
	if err := os.MkdirAll(vmDir, 0o755); err != nil {
		return nil, fmt.Errorf("create overlay dir: %w", err)
	}

	exp := &VirtualExport{
		id:         id,
		exportPath: normalizeExportPath(spec.ExportPath),
		overlayDir: spec.OverlayDir,
		fsRoot:     fsRoot,
		repo:       spec.Repo,
		nextNodeID: 2,
		byID:       make(map[uint64]*fsNode),
		byRel:      make(map[string]*fsNode),
	}
	rootNode := &fsNode{id: 1, rel: ""}
	exp.byID[1] = rootNode
	exp.byRel[""] = rootNode

	for i, vd := range spec.Disks {
		cowPath := filepath.Join(spec.OverlayDir, fmt.Sprintf("disk-%d.cow", i))
		cow, err := newCowDiskFile(vd, cowPath)
		if err != nil {
			exp.Close()
			return nil, fmt.Errorf("init CoW overlay for disk %d: %w", i, err)
		}
		exp.disks = append(exp.disks, cow)
		exp.totalDiskB += cow.size

		flatName := fmt.Sprintf("disk-%d-flat.vmdk", i)
		descName := fmt.Sprintf("disk-%d.vmdk", i)
		flatFull := filepath.Join(vmDir, flatName)
		if err := os.WriteFile(flatFull, nil, 0o600); err != nil {
			exp.Close()
			return nil, err
		}
		exp.attachDiskNode(filepath.ToSlash(filepath.Join(vmName, flatName)), cow)

		sectors := cow.size / 512
		if sectors <= 0 {
			sectors = 2048
		}
		cyl := max(sectors/(255*63), 1)
		vmdkDesc := fmt.Sprintf(`# Disk DescriptorFile
version=1
encoding="UTF-8"
CID=fffffffe
parentCID=ffffffff
createType="vmfs"

# Extent description
RW %d VMFS "%s"

# The Disk Data Base
ddb.virtualHWVersion = "13"
ddb.geometry.cylinders = "%d"
ddb.geometry.heads = "255"
ddb.geometry.sectors = "63"
ddb.adapterType = "lsilogic"
`, sectors, flatName, cyl)
		if err := os.WriteFile(filepath.Join(vmDir, descName), []byte(vmdkDesc), 0o644); err != nil {
			exp.Close()
			return nil, err
		}
	}

	var vmx strings.Builder
	vmx.WriteString(`.encoding = "UTF-8"` + "\n")
	vmx.WriteString(`config.version = "8"` + "\n")
	vmx.WriteString(`virtualHW.version = "13"` + "\n")
	vmx.WriteString(fmt.Sprintf(`displayName = "%s"`+"\n", vmName))
	vmx.WriteString(fmt.Sprintf(`guestOS = "%s"`+"\n", spec.GuestOS))
	vmx.WriteString(fmt.Sprintf(`numvcpus = "%d"`+"\n", spec.NumCPUs))
	vmx.WriteString(fmt.Sprintf(`memSize = "%d"`+"\n", spec.MemoryMB))
	vmx.WriteString(`scsi0.present = "TRUE"` + "\n")
	vmx.WriteString(`scsi0.virtualDev = "lsilogic"` + "\n")
	for i := range exp.disks {
		slot := i
		if slot >= 7 {
			slot++ // reserve SCSI ID 7 for host adapter
		}
		vmx.WriteString(fmt.Sprintf(`scsi0:%d.present = "TRUE"`+"\n", slot))
		vmx.WriteString(fmt.Sprintf(`scsi0:%d.fileName = "disk-%d.vmdk"`+"\n", slot, i))
	}
	if strings.TrimSpace(spec.NetworkName) != "" {
		vmx.WriteString(`ethernet0.present = "TRUE"` + "\n")
		vmx.WriteString(`ethernet0.virtualDev = "vmxnet3"` + "\n")
		vmx.WriteString(fmt.Sprintf(`ethernet0.networkName = "%s"`+"\n", spec.NetworkName))
		vmx.WriteString(`ethernet0.addressType = "generated"` + "\n")
		vmx.WriteString(`ethernet0.startConnected = "TRUE"` + "\n")
	}
	if err := os.WriteFile(filepath.Join(vmDir, vmName+".vmx"), []byte(vmx.String()), 0o744); err != nil {
		exp.Close()
		return nil, err
	}

	return exp, nil
}

func (e *VirtualExport) Close() {
	e.mu.Lock()
	disks := e.disks
	e.disks = nil
	r := e.repo
	e.repo = nil
	overlayDir := e.overlayDir
	e.mu.Unlock()

	for _, d := range disks {
		d.Close()
	}
	if r != nil {
		_ = r.Close()
	}
	if overlayDir != "" {
		_ = os.RemoveAll(overlayDir)
	}
}

func (e *VirtualExport) attachDiskNode(rel string, cow *cowDiskFile) {
	e.mu.Lock()
	defer e.mu.Unlock()
	rel = filepath.ToSlash(filepath.Clean(rel))
	if n, ok := e.byRel[rel]; ok {
		n.disk = cow
		return
	}
	id := e.nextNodeID
	e.nextNodeID++
	n := &fsNode{id: id, rel: rel, disk: cow}
	e.byID[id] = n
	e.byRel[rel] = n
}

func (e *VirtualExport) getOrCreateNodeLocked(rel string) *fsNode {
	rel = filepath.ToSlash(filepath.Clean(rel))
	if rel == "." || rel == "/" {
		rel = ""
	}
	if n, ok := e.byRel[rel]; ok {
		return n
	}
	id := e.nextNodeID
	e.nextNodeID++
	n := &fsNode{id: id, rel: rel}
	e.byID[id] = n
	e.byRel[rel] = n
	return n
}

func (e *VirtualExport) hostPath(rel string) string {
	if rel == "" {
		return e.fsRoot
	}
	return filepath.Join(e.fsRoot, filepath.FromSlash(rel))
}

func normalizeExportPath(p string) string {
	p = strings.TrimSpace(p)
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	if len(p) > 1 {
		p = strings.TrimRight(p, "/")
	}
	return p
}

func sanitizeVMToken(s string) string {
	var b strings.Builder
	for _, r := range strings.TrimSpace(s) {
		switch {
		case (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.':
			b.WriteRune(r)
		case r == ' ':
			b.WriteByte('-')
		}
	}
	return b.String()
}
