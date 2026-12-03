package repo

import (
	"archive/tar"
	"encoding/binary"
	"fmt"
	"io"
	"strings"
	"time"
	"unicode/utf16"
)

// FLREntry represents a browseable file, directory, or raw partition inside a backup.
type FLREntry struct {
	Path       string    `json:"path"`
	Size       int64     `json:"size"`
	Mode       int64     `json:"mode,omitempty"`
	ModTimeUTC time.Time `json:"mod_time_utc,omitempty"`
	IsDir      bool      `json:"is_dir"`
	Kind       string    `json:"kind"` // "file" | "dir" | "partition"
}

// InspectBackupEntries inspects files (for tar/agent/PITR backups) or MBR/GPT partitions (for raw disk backups)
// directly from deduplicated encrypted chunks without extracting the full backup.
func (r *Repo) InspectBackupEntries(backupID string, diskIdx int, prefix string, limit int) ([]FLREntry, string, error) {
	if limit <= 0 {
		limit = 500
	}
	m, err := r.FindBackup(backupID)
	if err != nil {
		return nil, "", err
	}
	vd, err := r.OpenVirtualDisk(backupID, diskIdx)
	if err != nil {
		return nil, "", err
	}
	defer vd.Close()

	// Check if stream looks like a POSIX tar archive (magic "ustar" at offset 257).
	if looksLikeTar(vd) {
		entries, err := listTarEntries(vd, prefix, limit)
		return entries, "tar", err
	}

	// Otherwise inspect MBR / GPT partition layout and embedded filesystems (ext4/FAT32/NTFS).
	parts := inspectPartitionTable(vd)
	if len(parts) > 0 {
		var combined []FLREntry
		fsDetected := false
		for idx, p := range parts {
			combined = append(combined, p)
			sr := io.NewSectionReader(vd, p.Mode, p.Size)
			mountName := fmt.Sprintf("part%d", idx+1)
			fsEntries, _, _ := inspectPartitionFS(sr, p.Size, mountName, prefix, limit-len(combined))
			if len(fsEntries) > 0 {
				fsDetected = true
				combined = append(combined, fsEntries...)
			}
			if len(combined) >= limit {
				break
			}
		}
		if fsDetected {
			return combined, "partition-table+fs", nil
		}
		return parts, "partition-table", nil
	}

	// Also support unpartitioned raw disks formatted directly with ext4/FAT32/NTFS.
	if fsEntries, fsName, _ := inspectPartitionFS(vd, vd.Size(), "", prefix, limit); len(fsEntries) > 0 {
		return fsEntries, "raw-" + fsName, nil
	}

	// Fallback: return single virtual disk entry so it can still be downloaded/mounted via Live Mount.
	label := "disk.img"
	if diskIdx >= 0 && diskIdx < len(m.Disks) && m.Disks[diskIdx].FileName != "" {
		label = m.Disks[diskIdx].FileName
	}
	return []FLREntry{{
		Path:       label,
		Size:       vd.Size(),
		ModTimeUTC: m.CreatedUTC,
		Kind:       "file",
	}}, "raw-disk", nil
}

// ExtractBackupEntry streams a single file (by tar path) or full raw image directly to dst.
func (r *Repo) ExtractBackupEntry(backupID string, diskIdx int, entryPath string, dst io.Writer) (int64, error) {
	vd, err := r.OpenVirtualDisk(backupID, diskIdx)
	if err != nil {
		return 0, err
	}
	defer vd.Close()

	want := normalizeEntryPath(entryPath)
	if looksLikeTar(vd) {
		tr := tar.NewReader(vd.NewStreamReader())
		for {
			hdr, err := tr.Next()
			if err == io.EOF {
				break
			}
			if err != nil {
				return 0, err
			}
			if hdr.Typeflag != tar.TypeReg {
				continue
			}
			if normalizeEntryPath(hdr.Name) == want {
				return io.Copy(dst, tr)
			}
		}
		return 0, fmt.Errorf("file %q not found inside backup %s", entryPath, backupID)
	}

	// Raw disk extraction by partition offset ("partition-1") OR embedded ext4/FAT32/NTFS file ("part1/etc/...")
	parts := inspectPartitionTable(vd)
	for idx, p := range parts {
		if normalizeEntryPath(p.Path) == want {
			// Partition Mode stores start byte offset
			return io.Copy(dst, io.NewSectionReader(vd, p.Mode, p.Size))
		}
		mountName := fmt.Sprintf("part%d", idx+1)
		sr := io.NewSectionReader(vd, p.Mode, p.Size)
		if n, found, err := extractPartitionFSFile(sr, p.Size, mountName, want, dst); found {
			return n, err
		}
	}
	if n, found, err := extractPartitionFSFile(vd, vd.Size(), "", want, dst); found {
		return n, err
	}
	return 0, fmt.Errorf("entry %q not found inside backup %s", entryPath, backupID)
}

func looksLikeTar(vd *VirtualDisk) bool {
	if vd.Size() < 512 {
		return false
	}
	var hdr [512]byte
	n, _ := vd.ReadAt(hdr[:], 0)
	if n < 263 {
		return false
	}
	return string(hdr[257:262]) == "ustar"
}

func listTarEntries(vd *VirtualDisk, prefix string, limit int) ([]FLREntry, error) {
	tr := tar.NewReader(vd.NewStreamReader())
	normPrefix := normalizeEntryPath(prefix)
	var out []FLREntry
	for len(out) < limit {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return out, err
		}
		np := normalizeEntryPath(hdr.Name)
		if np == "" || np == "." {
			continue
		}
		if normPrefix != "" && !strings.HasPrefix(strings.ToLower(np), strings.ToLower(normPrefix)) {
			continue
		}
		isDir := hdr.Typeflag == tar.TypeDir
		kind := "file"
		if isDir {
			kind = "dir"
		}
		out = append(out, FLREntry{
			Path:       np,
			Size:       hdr.Size,
			Mode:       hdr.Mode,
			ModTimeUTC: hdr.ModTime.UTC(),
			IsDir:      isDir,
			Kind:       kind,
		})
	}
	return out, nil
}

func inspectPartitionTable(vd *VirtualDisk) []FLREntry {
	if vd.Size() < 1024 {
		return nil
	}
	var lba0 [512]byte
	if n, _ := vd.ReadAt(lba0[:], 0); n < 512 {
		return nil
	}
	if lba0[510] != 0x55 || lba0[511] != 0xAA {
		return nil
	}

	// Check GPT at LBA 1 (offset 512): signature "EFI PART"
	var lba1 [512]byte
	if n, _ := vd.ReadAt(lba1[:], 512); n >= 92 && string(lba1[0:8]) == "EFI PART" {
		partStartLBA := binary.LittleEndian.Uint64(lba1[72:80])
		numParts := binary.LittleEndian.Uint32(lba1[80:84])
		entrySize := binary.LittleEndian.Uint32(lba1[84:88])
		if entrySize >= 128 && numParts > 0 && numParts <= 128 {
			tableBytes := make([]byte, int(numParts*entrySize))
			if n, _ := vd.ReadAt(tableBytes, int64(partStartLBA)*512); n > 0 {
				var out []FLREntry
				for i := uint32(0); i < numParts; i++ {
					off := int(i * entrySize)
					if off+128 > n {
						break
					}
					ent := tableBytes[off : off+int(entrySize)]
					if allZero(ent[0:16]) {
						continue
					}
					firstLBA := binary.LittleEndian.Uint64(ent[32:40])
					lastLBA := binary.LittleEndian.Uint64(ent[40:48])
					if lastLBA < firstLBA {
						continue
					}
					name := decodeUTF16LE(ent[56:128])
					if name == "" {
						name = fmt.Sprintf("gpt-part-%d", len(out)+1)
					} else {
						name = fmt.Sprintf("gpt-part-%d-%s", len(out)+1, sanitizePartLabel(name))
					}
					out = append(out, FLREntry{
						Path: name + ".raw",
						Size: int64(lastLBA-firstLBA+1) * 512,
						Mode: int64(firstLBA) * 512,
						Kind: "partition",
					})
				}
				if len(out) > 0 {
					return out
				}
			}
		}
	}

	// Fallback: MBR 4 primary partition entries at offset 446
	var out []FLREntry
	for i := 0; i < 4; i++ {
		ent := lba0[446+i*16 : 446+(i+1)*16]
		partType := ent[4]
		startLBA := binary.LittleEndian.Uint32(ent[8:12])
		sectors := binary.LittleEndian.Uint32(ent[12:16])
		if partType == 0 || sectors == 0 {
			continue
		}
		out = append(out, FLREntry{
			Path: fmt.Sprintf("mbr-part-%d-type0x%02x.raw", i+1, partType),
			Size: int64(sectors) * 512,
			Mode: int64(startLBA) * 512,
			Kind: "partition",
		})
	}
	return out
}

func normalizeEntryPath(p string) string {
	p = strings.ReplaceAll(p, "\\", "/")
	p = strings.TrimLeft(p, "./")
	return strings.TrimRight(p, "/")
}

func allZero(b []byte) bool {
	for _, x := range b {
		if x != 0 {
			return false
		}
	}
	return true
}

func decodeUTF16LE(b []byte) string {
	var u16 []uint16
	for i := 0; i+1 < len(b); i += 2 {
		v := binary.LittleEndian.Uint16(b[i : i+2])
		if v == 0 {
			break
		}
		u16 = append(u16, v)
	}
	return strings.TrimSpace(string(utf16.Decode(u16)))
}

func sanitizePartLabel(s string) string {
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	return strings.Trim(b.String(), "_")
}
