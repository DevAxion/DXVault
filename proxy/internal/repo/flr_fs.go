package repo

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"
	"unicode/utf16"
)

type fsEntryInternal struct {
	entry   FLREntry
	extract func(dst io.Writer) (int64, error)
}

// inspectPartitionFS detects ext2/ext3/ext4, FAT32, or NTFS inside partReader and returns
// normalized entries prefixed with mountLabel (e.g. "part1/etc/nginx.conf").
func inspectPartitionFS(partReader io.ReaderAt, partSize int64, mountLabel, prefix string, limit int) ([]FLREntry, string, error) {
	items, fsType, err := enumerateFS(partReader, partSize, mountLabel, limit)
	if err != nil || fsType == "" {
		return nil, "", err
	}
	normPref := strings.ToLower(normalizeEntryPath(prefix))
	var out []FLREntry
	for _, it := range items {
		if normPref != "" && !strings.HasPrefix(strings.ToLower(it.entry.Path), normPref) {
			continue
		}
		out = append(out, it.entry)
		if len(out) >= limit {
			break
		}
	}
	return out, fsType, nil
}

func extractPartitionFSFile(partReader io.ReaderAt, partSize int64, mountLabel, wantPath string, dst io.Writer) (int64, bool, error) {
	items, fsType, err := enumerateFS(partReader, partSize, mountLabel, 10000)
	if err != nil || fsType == "" {
		return 0, false, err
	}
	normWant := strings.ToLower(normalizeEntryPath(wantPath))
	for _, it := range items {
		if !it.entry.IsDir && strings.ToLower(normalizeEntryPath(it.entry.Path)) == normWant && it.extract != nil {
			n, exErr := it.extract(dst)
			return n, true, exErr
		}
	}
	return 0, false, nil
}

func enumerateFS(ra io.ReaderAt, size int64, mountLabel string, limit int) ([]fsEntryInternal, string, error) {
	if isExtFS(ra, size) {
		items, err := listExtFS(ra, size, mountLabel, limit)
		return items, "ext4", err
	}
	if isFAT32(ra, size) {
		items, err := listFAT32(ra, size, mountLabel, limit)
		return items, "fat32", err
	}
	if isNTFS(ra, size) {
		items, err := listNTFS(ra, size, mountLabel, limit)
		return items, "ntfs", err
	}
	return nil, "", nil
}

// ============================================================================
// 1. ext2 / ext3 / ext4 Read-Only Reader (Superblock + Block Groups + Extents)
// ============================================================================

func isExtFS(ra io.ReaderAt, size int64) bool {
	if size < 2048 {
		return false
	}
	var sb [1024]byte
	if n, _ := ra.ReadAt(sb[:], 1024); n < 1024 {
		return false
	}
	return binary.LittleEndian.Uint16(sb[0x38:0x3A]) == 0xEF53
}

type extFS struct {
	ra             io.ReaderAt
	blockSize      int64
	inodesPerGroup uint32
	inodeSize      int64
	descSize       int64
	gdtOffset      int64
}

func openExtFS(ra io.ReaderAt) (*extFS, error) {
	var sb [1024]byte
	if _, err := ra.ReadAt(sb[:], 1024); err != nil {
		return nil, err
	}
	if binary.LittleEndian.Uint16(sb[0x38:0x3A]) != 0xEF53 {
		return nil, errors.New("invalid ext superblock")
	}
	logBlk := binary.LittleEndian.Uint32(sb[0x18:0x1C])
	if logBlk > 6 {
		return nil, errors.New("invalid ext block size")
	}
	blockSize := int64(1024) << logBlk
	inodesPerGroup := binary.LittleEndian.Uint32(sb[0x28:0x2C])
	if inodesPerGroup == 0 {
		return nil, errors.New("invalid ext inodes_per_group")
	}
	rev := binary.LittleEndian.Uint32(sb[0x4C:0x50])
	inodeSize := int64(128)
	if rev >= 1 {
		sz := binary.LittleEndian.Uint16(sb[0x58:0x5A])
		if sz >= 128 {
			inodeSize = int64(sz)
		}
	}
	incompat := binary.LittleEndian.Uint32(sb[0x60:0x64])
	descSize := int64(32)
	if incompat&0x80 != 0 { // EXT4_FEATURE_INCOMPAT_64BIT
		ds := binary.LittleEndian.Uint16(sb[0xFE:0x100])
		if ds >= 32 {
			descSize = int64(ds)
		}
	}
	gdtOffset := blockSize
	if blockSize == 1024 {
		gdtOffset = 2048
	}
	return &extFS{
		ra:             ra,
		blockSize:      blockSize,
		inodesPerGroup: inodesPerGroup,
		inodeSize:      inodeSize,
		descSize:       descSize,
		gdtOffset:      gdtOffset,
	}, nil
}

type extInode struct {
	mode   uint16
	size   int64
	mtime  int64
	flags  uint32
	iBlock [60]byte
}

func (e *extFS) readInode(ino uint32) (extInode, error) {
	if ino == 0 {
		return extInode{}, errors.New("inode 0")
	}
	grp := uint64(ino-1) / uint64(e.inodesPerGroup)
	idx := uint64(ino-1) % uint64(e.inodesPerGroup)

	descBuf := make([]byte, e.descSize)
	if _, err := e.ra.ReadAt(descBuf, e.gdtOffset+int64(grp)*e.descSize); err != nil {
		return extInode{}, err
	}
	inodeTblBlk := uint64(binary.LittleEndian.Uint32(descBuf[0x08:0x0C]))
	if e.descSize >= 64 {
		inodeTblBlk |= uint64(binary.LittleEndian.Uint32(descBuf[0x28:0x2C])) << 32
	}

	raw := make([]byte, e.inodeSize)
	off := int64(inodeTblBlk)*e.blockSize + int64(idx)*e.inodeSize
	if _, err := e.ra.ReadAt(raw, off); err != nil {
		return extInode{}, err
	}
	mode := binary.LittleEndian.Uint16(raw[0x00:0x02])
	sz := int64(binary.LittleEndian.Uint32(raw[0x04:0x08]))
	if mode&0xF000 == 0x8000 && len(raw) >= 0x70 {
		sz |= int64(binary.LittleEndian.Uint32(raw[0x6C:0x70])) << 32
	}
	var ib [60]byte
	copy(ib[:], raw[0x28:0x28+60])
	return extInode{
		mode:   mode,
		size:   sz,
		mtime:  int64(binary.LittleEndian.Uint32(raw[0x10:0x14])),
		flags:  binary.LittleEndian.Uint32(raw[0x20:0x24]),
		iBlock: ib,
	}, nil
}

func (e *extFS) readInodeData(ino extInode) ([]byte, error) {
	if ino.size <= 0 {
		return nil, nil
	}
	var blocks []uint64
	if ino.flags&0x80000 != 0 { // EXT4_EXTENTS_FL
		if err := e.collectExtentBlocks(ino.iBlock[:], &blocks); err != nil {
			return nil, err
		}
	} else {
		for i := 0; i < 12; i++ {
			b := uint64(binary.LittleEndian.Uint32(ino.iBlock[i*4 : (i+1)*4]))
			if b != 0 {
				blocks = append(blocks, b)
			}
		}
		ind := uint64(binary.LittleEndian.Uint32(ino.iBlock[48:52]))
		if ind != 0 {
			indBuf := make([]byte, e.blockSize)
			if _, err := e.ra.ReadAt(indBuf, int64(ind)*e.blockSize); err == nil {
				for off := 0; off+4 <= len(indBuf); off += 4 {
					b := uint64(binary.LittleEndian.Uint32(indBuf[off : off+4]))
					if b != 0 {
						blocks = append(blocks, b)
					}
				}
			}
		}
	}

	out := make([]byte, 0, ino.size)
	blkBuf := make([]byte, e.blockSize)
	rem := ino.size
	for _, blk := range blocks {
		if rem <= 0 {
			break
		}
		if _, err := e.ra.ReadAt(blkBuf, int64(blk)*e.blockSize); err != nil {
			return nil, err
		}
		take := e.blockSize
		if rem < take {
			take = rem
		}
		out = append(out, blkBuf[:take]...)
		rem -= take
	}
	return out, nil
}

func (e *extFS) collectExtentBlocks(node []byte, out *[]uint64) error {
	if len(node) < 12 {
		return nil
	}
	magic := binary.LittleEndian.Uint16(node[0:2])
	if magic != 0xF30A {
		return fmt.Errorf("bad ext4 extent magic 0x%x", magic)
	}
	entries := int(binary.LittleEndian.Uint16(node[2:4]))
	depth := binary.LittleEndian.Uint16(node[6:8])

	for i := 0; i < entries; i++ {
		off := 12 + i*12
		if off+12 > len(node) {
			break
		}
		ent := node[off : off+12]
		if depth == 0 {
			eeLen := uint64(binary.LittleEndian.Uint16(ent[4:6]))
			if eeLen > 32768 {
				eeLen -= 32768 // uninitialized extent length
			}
			startHi := uint64(binary.LittleEndian.Uint16(ent[6:8]))
			startLo := uint64(binary.LittleEndian.Uint32(ent[8:12]))
			physStart := (startHi << 32) | startLo
			for k := uint64(0); k < eeLen; k++ {
				*out = append(*out, physStart+k)
			}
		} else {
			leafLo := uint64(binary.LittleEndian.Uint32(ent[4:8]))
			leafHi := uint64(binary.LittleEndian.Uint32(ent[8:12]))
			childBlk := (leafHi << 32) | leafLo
			childBuf := make([]byte, e.blockSize)
			if _, err := e.ra.ReadAt(childBuf, int64(childBlk)*e.blockSize); err != nil {
				return err
			}
			if err := e.collectExtentBlocks(childBuf, out); err != nil {
				return err
			}
		}
	}
	return nil
}

func listExtFS(ra io.ReaderAt, _ int64, mountLabel string, limit int) ([]fsEntryInternal, error) {
	efs, err := openExtFS(ra)
	if err != nil {
		return nil, err
	}
	var out []fsEntryInternal
	seen := make(map[uint32]bool)

	var walk func(ino uint32, relPath string) error
	walk = func(ino uint32, relPath string) error {
		if len(out) >= limit || seen[ino] {
			return nil
		}
		seen[ino] = true
		di, err := efs.readInode(ino)
		if err != nil {
			return err
		}
		data, err := efs.readInodeData(di)
		if err != nil {
			return err
		}
		pos := 0
		for pos+8 <= len(data) && len(out) < limit {
			childIno := binary.LittleEndian.Uint32(data[pos : pos+4])
			recLen := int(binary.LittleEndian.Uint16(data[pos+4 : pos+6]))
			nameLen := int(data[pos+6])
			if recLen < 8 || pos+recLen > len(data) {
				break
			}
			if childIno != 0 && nameLen > 0 && pos+8+nameLen <= pos+recLen {
				name := string(data[pos+8 : pos+8+nameLen])
				if name != "." && name != ".." {
					ci, cErr := efs.readInode(childIno)
					if cErr == nil {
						full := joinMountPath(mountLabel, relPath, name)
						isDir := (ci.mode & 0xF000) == 0x4000
						isFile := (ci.mode & 0xF000) == 0x8000
						if isDir || isFile {
							kind := "file"
							if isDir {
								kind = "dir"
							}
							capturedIno := childIno
							out = append(out, fsEntryInternal{
								entry: FLREntry{
									Path:       full,
									Size:       ci.size,
									Mode:       int64(ci.mode & 0o777),
									ModTimeUTC: time.Unix(ci.mtime, 0).UTC(),
									IsDir:      isDir,
									Kind:       kind,
								},
								extract: func(dst io.Writer) (int64, error) {
									fi, err := efs.readInode(capturedIno)
									if err != nil {
										return 0, err
									}
									b, err := efs.readInodeData(fi)
									if err != nil {
										return 0, err
									}
									n, err := dst.Write(b)
									return int64(n), err
								},
							})
							if isDir {
								subRel := name
								if relPath != "" {
									subRel = relPath + "/" + name
								}
								_ = walk(childIno, subRel)
							}
						}
					}
				}
			}
			pos += recLen
		}
		return nil
	}

	if err := walk(2, ""); err != nil {
		return nil, err
	}
	return out, nil
}

// ============================================================================
// 2. FAT32 Read-Only Reader (BPB + FAT Cluster Chains + LFN/8.3)
// ============================================================================

func isFAT32(ra io.ReaderAt, size int64) bool {
	if size < 1024 {
		return false
	}
	var bpb [512]byte
	if n, _ := ra.ReadAt(bpb[:], 0); n < 512 {
		return false
	}
	if bpb[510] != 0x55 || bpb[511] != 0xAA {
		return false
	}
	return string(bpb[82:90]) == "FAT32   "
}

type fat32FS struct {
	ra          io.ReaderAt
	bytesPerSec int64
	secPerClus  int64
	rsvdSec     int64
	numFATs     int64
	fatSz32     int64
	rootClus    uint32
	fatOffset   int64
	dataOffset  int64
	clusBytes   int64
}

func openFAT32(ra io.ReaderAt) (*fat32FS, error) {
	var bpb [512]byte
	if _, err := ra.ReadAt(bpb[:], 0); err != nil {
		return nil, err
	}
	bps := int64(binary.LittleEndian.Uint16(bpb[11:13]))
	spc := int64(bpb[13])
	rsvd := int64(binary.LittleEndian.Uint16(bpb[14:16]))
	nf := int64(bpb[16])
	fsz := int64(binary.LittleEndian.Uint32(bpb[36:40]))
	rc := binary.LittleEndian.Uint32(bpb[44:48])
	if bps == 0 || spc == 0 || fsz == 0 || rc < 2 {
		return nil, errors.New("invalid FAT32 BPB")
	}
	return &fat32FS{
		ra:          ra,
		bytesPerSec: bps,
		secPerClus:  spc,
		rsvdSec:     rsvd,
		numFATs:     nf,
		fatSz32:     fsz,
		rootClus:    rc,
		fatOffset:   rsvd * bps,
		dataOffset:  (rsvd + nf*fsz) * bps,
		clusBytes:   bps * spc,
	}, nil
}

func (f *fat32FS) readClusterChain(start uint32, maxBytes int64) ([]byte, error) {
	var out []byte
	cur := start
	seen := make(map[uint32]bool)
	buf := make([]byte, f.clusBytes)
	for cur >= 2 && cur < 0x0FFFFFF8 && !seen[cur] {
		seen[cur] = true
		off := f.dataOffset + int64(cur-2)*f.clusBytes
		if _, err := f.ra.ReadAt(buf, off); err != nil && !errors.Is(err, io.EOF) {
			return nil, err
		}
		out = append(out, buf...)
		if maxBytes > 0 && int64(len(out)) >= maxBytes {
			out = out[:maxBytes]
			break
		}
		var nxt [4]byte
		if _, err := f.ra.ReadAt(nxt[:], f.fatOffset+int64(cur)*4); err != nil {
			break
		}
		cur = binary.LittleEndian.Uint32(nxt[:]) & 0x0FFFFFFF
	}
	return out, nil
}

func listFAT32(ra io.ReaderAt, _ int64, mountLabel string, limit int) ([]fsEntryInternal, error) {
	fs, err := openFAT32(ra)
	if err != nil {
		return nil, err
	}
	var out []fsEntryInternal
	seenClus := make(map[uint32]bool)

	var walk func(clus uint32, relPath string) error
	walk = func(clus uint32, relPath string) error {
		if len(out) >= limit || seenClus[clus] {
			return nil
		}
		seenClus[clus] = true
		data, err := fs.readClusterChain(clus, 0)
		if err != nil {
			return err
		}
		var lfnParts []string
		for off := 0; off+32 <= len(data) && len(out) < limit; off += 32 {
			ent := data[off : off+32]
			if ent[0] == 0x00 {
				break
			}
			if ent[0] == 0xE5 {
				lfnParts = nil
				continue
			}
			attr := ent[11]
			if attr == 0x0F { // VFAT Long File Name entry
				lfnParts = append([]string{decodeFATLFNChunk(ent)}, lfnParts...)
				continue
			}
			if attr&0x08 != 0 { // Volume ID
				lfnParts = nil
				continue
			}
			name := strings.Join(lfnParts, "")
			lfnParts = nil
			if name == "" {
				name = formatFATShortName(ent[0:11])
			}
			if name == "." || name == ".." || name == "" {
				continue
			}
			childClus := (uint32(binary.LittleEndian.Uint16(ent[20:22])) << 16) | uint32(binary.LittleEndian.Uint16(ent[26:28]))
			fileSize := int64(binary.LittleEndian.Uint32(ent[28:32]))
			isDir := attr&0x10 != 0
			kind := "file"
			if isDir {
				kind = "dir"
			}
			full := joinMountPath(mountLabel, relPath, name)
			capClus, capSize := childClus, fileSize
			out = append(out, fsEntryInternal{
				entry: FLREntry{
					Path:  full,
					Size:  fileSize,
					IsDir: isDir,
					Kind:  kind,
				},
				extract: func(dst io.Writer) (int64, error) {
					b, err := fs.readClusterChain(capClus, capSize)
					if err != nil {
						return 0, err
					}
					n, err := dst.Write(b)
					return int64(n), err
				},
			})
			if isDir && childClus >= 2 {
				subRel := name
				if relPath != "" {
					subRel = relPath + "/" + name
				}
				_ = walk(childClus, subRel)
			}
		}
		return nil
	}

	if err := walk(fs.rootClus, ""); err != nil {
		return nil, err
	}
	return out, nil
}

func decodeFATLFNChunk(ent []byte) string {
	var u []uint16
	for _, r := range [][2]int{{1, 11}, {14, 26}, {28, 32}} {
		for i := r[0]; i+1 < r[1]; i += 2 {
			v := binary.LittleEndian.Uint16(ent[i : i+2])
			if v == 0 || v == 0xFFFF {
				return string(utf16.Decode(u))
			}
			u = append(u, v)
		}
	}
	return string(utf16.Decode(u))
}

func formatFATShortName(raw []byte) string {
	base := strings.TrimRight(string(raw[0:8]), " ")
	ext := strings.TrimRight(string(raw[8:11]), " ")
	if ext != "" {
		return base + "." + ext
	}
	return base
}

// ============================================================================
// 3. NTFS Read-Only Reader ($MFT + $FILE_NAME + $DATA Data Runs)
// ============================================================================

func isNTFS(ra io.ReaderAt, size int64) bool {
	if size < 4096 {
		return false
	}
	var boot [512]byte
	if n, _ := ra.ReadAt(boot[:], 0); n < 512 {
		return false
	}
	return string(boot[3:11]) == "NTFS    "
}

type ntfsDataRun struct {
	lcn      int64
	clusters int64
}

type ntfsRecord struct {
	recNum   uint64
	parent   uint64
	name     string
	isDir    bool
	size     int64
	resident []byte
	runs     []ntfsDataRun
}

type ntfsFS struct {
	ra           io.ReaderAt
	partSize     int64
	clusBytes    int64
	mftOffset    int64
	recSize      int64
}

func openNTFS(ra io.ReaderAt, partSize int64) (*ntfsFS, error) {
	var boot [512]byte
	if _, err := ra.ReadAt(boot[:], 0); err != nil {
		return nil, err
	}
	if string(boot[3:11]) != "NTFS    " {
		return nil, errors.New("not NTFS")
	}
	bps := int64(binary.LittleEndian.Uint16(boot[11:13]))
	spc := int64(boot[13])
	if bps == 0 || spc == 0 {
		return nil, errors.New("invalid NTFS geometry")
	}
	clusBytes := bps * spc
	mftClus := binary.LittleEndian.Uint64(boot[48:56])
	cpr := int8(boot[64])
	var recSize int64
	if cpr < 0 {
		recSize = 1 << uint(-cpr)
	} else {
		recSize = int64(cpr) * clusBytes
	}
	if recSize < 512 || recSize > 16384 {
		recSize = 1024
	}
	return &ntfsFS{
		ra:        ra,
		partSize:  partSize,
		clusBytes: clusBytes,
		mftOffset: int64(mftClus) * clusBytes,
		recSize:   recSize,
	}, nil
}

func applyNTFSFixup(rec []byte) {
	if len(rec) < 48 {
		return
	}
	usaOff := int(binary.LittleEndian.Uint16(rec[4:6]))
	usaCnt := int(binary.LittleEndian.Uint16(rec[6:8]))
	if usaOff < 42 || usaCnt < 2 || usaOff+usaCnt*2 > len(rec) {
		return
	}
	usn := rec[usaOff : usaOff+2]
	for i := 1; i < usaCnt; i++ {
		secEnd := i*512 - 2
		if secEnd+2 <= len(rec) && rec[secEnd] == usn[0] && rec[secEnd+1] == usn[1] {
			rec[secEnd] = rec[usaOff+i*2]
			rec[secEnd+1] = rec[usaOff+i*2+1]
		}
	}
}

func parseNTFSRecord(recNum uint64, raw []byte) (ntfsRecord, bool) {
	if len(raw) < 48 || string(raw[0:4]) != "FILE" {
		return ntfsRecord{}, false
	}
	flags := binary.LittleEndian.Uint16(raw[22:24])
	if flags&0x01 == 0 { // not in use
		return ntfsRecord{}, false
	}
	buf := append([]byte(nil), raw...)
	applyNTFSFixup(buf)

	rec := ntfsRecord{recNum: recNum, isDir: flags&0x02 != 0}
	attrOff := int(binary.LittleEndian.Uint16(buf[20:22]))
	bestNamePri := -1

	for attrOff+16 <= len(buf) {
		attrType := binary.LittleEndian.Uint32(buf[attrOff : attrOff+4])
		if attrType == 0xFFFFFFFF {
			break
		}
		attrLen := int(binary.LittleEndian.Uint32(buf[attrOff+4 : attrOff+8]))
		if attrLen < 16 || attrOff+attrLen > len(buf) {
			break
		}
		nonRes := buf[attrOff+8]
		nameLen := int(buf[attrOff+9])

		switch attrType {
		case 0x30: // $FILE_NAME
			if nonRes == 0 && attrOff+24 <= len(buf) {
				valOff := int(binary.LittleEndian.Uint16(buf[attrOff+20 : attrOff+22]))
				valLen := int(binary.LittleEndian.Uint32(buf[attrOff+16 : attrOff+20]))
				fnOff := attrOff + valOff
				if fnOff+66 <= attrOff+attrLen && valLen >= 66 {
					parentRef := binary.LittleEndian.Uint64(buf[fnOff:fnOff+8]) & 0x0000FFFFFFFFFFFF
					fnNameLen := int(buf[fnOff+64])
					ns := int(buf[fnOff+65])
					pri := 1
					if ns == 1 || ns == 3 { // Win32 / Win32+DOS preferred over DOS-only (2)
						pri = 2
					}
					if fnOff+66+fnNameLen*2 <= attrOff+attrLen && pri > bestNamePri {
						bestNamePri = pri
						rec.parent = parentRef
						rec.name = decodeUTF16LE(buf[fnOff+66 : fnOff+66+fnNameLen*2])
					}
				}
			}
		case 0x80: // $DATA (unnamed stream)
			if nameLen == 0 {
				if nonRes == 0 && attrOff+24 <= len(buf) {
					valLen := int(binary.LittleEndian.Uint32(buf[attrOff+16 : attrOff+20]))
					valOff := int(binary.LittleEndian.Uint16(buf[attrOff+20 : attrOff+22]))
					if attrOff+valOff+valLen <= attrOff+attrLen {
						rec.size = int64(valLen)
						rec.resident = append([]byte(nil), buf[attrOff+valOff:attrOff+valOff+valLen]...)
					}
				} else if nonRes != 0 && attrOff+56 <= len(buf) {
					runOff := int(binary.LittleEndian.Uint16(buf[attrOff+32 : attrOff+34]))
					realSize := int64(binary.LittleEndian.Uint64(buf[attrOff+48 : attrOff+56]))
					rec.size = realSize
					if attrOff+runOff < attrOff+attrLen {
						rec.runs = parseNTFSDataRuns(buf[attrOff+runOff : attrOff+attrLen])
					}
				}
			}
		}
		attrOff += attrLen
	}
	return rec, rec.name != ""
}

func parseNTFSDataRuns(b []byte) []ntfsDataRun {
	var runs []ntfsDataRun
	var curLCN int64
	pos := 0
	for pos < len(b) {
		hdr := b[pos]
		pos++
		if hdr == 0 {
			break
		}
		lenSz := int(hdr & 0x0F)
		offSz := int((hdr >> 4) & 0x0F)
		if lenSz == 0 || pos+lenSz+offSz > len(b) {
			break
		}
		clusCount := decodeUnsignedLE(b[pos : pos+lenSz])
		pos += lenSz
		if offSz == 0 {
			// sparse run
			pos += offSz
			continue
		}
		relLCN := decodeSignedLE(b[pos : pos+offSz])
		pos += offSz
		curLCN += relLCN
		runs = append(runs, ntfsDataRun{lcn: curLCN, clusters: clusCount})
	}
	return runs
}

func decodeUnsignedLE(b []byte) int64 {
	var v uint64
	for i := len(b) - 1; i >= 0; i-- {
		v = (v << 8) | uint64(b[i])
	}
	return int64(v)
}

func decodeSignedLE(b []byte) int64 {
	if len(b) == 0 {
		return 0
	}
	var v uint64
	for i := len(b) - 1; i >= 0; i-- {
		v = (v << 8) | uint64(b[i])
	}
	if b[len(b)-1]&0x80 != 0 {
		for i := len(b); i < 8; i++ {
			v |= uint64(0xFF) << (i * 8)
		}
	}
	return int64(v)
}

func listNTFS(ra io.ReaderAt, partSize int64, mountLabel string, limit int) ([]fsEntryInternal, error) {
	nfs, err := openNTFS(ra, partSize)
	if err != nil {
		return nil, err
	}

	// Read record 0 ($MFT) to get its data runs so multi-extent MFTs are supported cleanly.
	rec0Buf := make([]byte, nfs.recSize)
	if _, err := ra.ReadAt(rec0Buf, nfs.mftOffset); err != nil {
		return nil, err
	}
	mftRec, _ := parseNTFSRecord(0, rec0Buf)
	maxRecords := uint64(1024)
	if mftRec.size > 0 {
		maxRecords = uint64(mftRec.size / nfs.recSize)
		if maxRecords > 16384 {
			maxRecords = 16384
		}
	}

	readMFTRecord := func(idx uint64) ([]byte, error) {
		buf := make([]byte, nfs.recSize)
		if len(mftRec.runs) > 0 {
			byteOff := int64(idx) * nfs.recSize
			var curOff int64
			for _, run := range mftRec.runs {
				runBytes := run.clusters * nfs.clusBytes
				if byteOff >= curOff && byteOff < curOff+runBytes {
					phys := run.lcn*nfs.clusBytes + (byteOff - curOff)
					_, err := ra.ReadAt(buf, phys)
					return buf, err
				}
				curOff += runBytes
			}
			return nil, io.EOF
		}
		_, err := ra.ReadAt(buf, nfs.mftOffset+int64(idx)*nfs.recSize)
		return buf, err
	}

	records := make(map[uint64]ntfsRecord)
	for i := uint64(0); i < maxRecords; i++ {
		raw, err := readMFTRecord(i)
		if err != nil {
			break
		}
		rec, ok := parseNTFSRecord(i, raw)
		if ok {
			records[i] = rec
		}
	}

	var resolveRel func(rec ntfsRecord, depth int) string
	resolveRel = func(rec ntfsRecord, depth int) string {
		if depth > 32 || rec.recNum == 5 {
			return ""
		}
		if rec.parent == 5 || rec.parent == rec.recNum {
			return rec.name
		}
		par, ok := records[rec.parent]
		if !ok {
			return rec.name
		}
		pRel := resolveRel(par, depth+1)
		if pRel == "" {
			return rec.name
		}
		return pRel + "/" + rec.name
	}

	var out []fsEntryInternal
	for recNum, rec := range records {
		if recNum < 24 && rec.name != "." && strings.HasPrefix(rec.name, "$") {
			continue // skip NTFS metadata files like $MFT, $Bitmap
		}
		if recNum == 5 || rec.name == "." {
			continue
		}
		rel := resolveRel(rec, 0)
		full := joinMountPath(mountLabel, "", rel)
		capRec := rec
		kind := "file"
		if rec.isDir {
			kind = "dir"
		}
		out = append(out, fsEntryInternal{
			entry: FLREntry{
				Path:  full,
				Size:  rec.size,
				IsDir: rec.isDir,
				Kind:  kind,
			},
			extract: func(dst io.Writer) (int64, error) {
				if len(capRec.runs) == 0 {
					n, err := dst.Write(capRec.resident)
					return int64(n), err
				}
				rem := capRec.size
				var total int64
				buf := make([]byte, nfs.clusBytes)
				for _, run := range capRec.runs {
					for c := int64(0); c < run.clusters && rem > 0; c++ {
						off := (run.lcn + c) * nfs.clusBytes
						if _, err := ra.ReadAt(buf, off); err != nil && !errors.Is(err, io.EOF) {
							return total, err
						}
						take := nfs.clusBytes
						if rem < take {
							take = rem
						}
						nw, wErr := dst.Write(buf[:take])
						total += int64(nw)
						if wErr != nil {
							return total, wErr
						}
						rem -= take
					}
				}
				return total, nil
			},
		})
	}

	sort.Slice(out, func(i, j int) bool { return out[i].entry.Path < out[j].entry.Path })
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

func joinMountPath(mountLabel, relDir, name string) string {
	parts := []string{}
	if mountLabel != "" {
		parts = append(parts, strings.Trim(mountLabel, "/"))
	}
	if relDir != "" {
		parts = append(parts, strings.Trim(relDir, "/"))
	}
	parts = append(parts, name)
	return strings.Join(parts, "/")
}
