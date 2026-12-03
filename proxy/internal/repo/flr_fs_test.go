package repo

import (
	"bytes"
	"encoding/binary"
	"testing"
	"unicode/utf16"
)

func buildMinimalExt4Image(fileName, fileBody string) []byte {
	const blkSize = 1024
	const totalBlks = 32
	img := make([]byte, blkSize*totalBlks)

	// Superblock at offset 1024 (block 1)
	sb := img[1024 : 1024+1024]
	binary.LittleEndian.PutUint32(sb[0x00:0x04], 16)     // s_inodes_count
	binary.LittleEndian.PutUint32(sb[0x04:0x08], totalBlks)
	binary.LittleEndian.PutUint32(sb[0x14:0x18], 1)      // s_first_data_block = 1 for 1K blocks
	binary.LittleEndian.PutUint32(sb[0x18:0x1C], 0)      // s_log_block_size = 0 => 1024 B
	binary.LittleEndian.PutUint32(sb[0x20:0x24], 8192)   // s_blocks_per_group
	binary.LittleEndian.PutUint32(sb[0x28:0x2C], 16)     // s_inodes_per_group
	binary.LittleEndian.PutUint16(sb[0x38:0x3A], 0xEF53) // EXT4 magic
	binary.LittleEndian.PutUint32(sb[0x4C:0x50], 1)      // s_rev_level = 1
	binary.LittleEndian.PutUint16(sb[0x58:0x5A], 128)    // s_inode_size

	// Block Group Descriptor at block 2 (offset 2048): inode table at block 5
	gdt := img[2048 : 2048+32]
	binary.LittleEndian.PutUint32(gdt[0x08:0x0C], 5)

	writeExtentInode := func(ino uint32, mode uint16, size int64, dataBlk uint32) {
		in := img[5*blkSize+int(ino-1)*128 : 5*blkSize+int(ino)*128]
		binary.LittleEndian.PutUint16(in[0x00:0x02], mode)
		binary.LittleEndian.PutUint32(in[0x04:0x08], uint32(size))
		binary.LittleEndian.PutUint32(in[0x10:0x14], 1700000000)
		binary.LittleEndian.PutUint32(in[0x20:0x24], 0x80000) // EXT4_EXTENTS_FL
		ext := in[0x28 : 0x28+60]
		binary.LittleEndian.PutUint16(ext[0:2], 0xF30A) // eh_magic
		binary.LittleEndian.PutUint16(ext[2:4], 1)      // eh_entries
		binary.LittleEndian.PutUint16(ext[4:6], 4)      // eh_max
		binary.LittleEndian.PutUint16(ext[6:8], 0)      // eh_depth = 0
		binary.LittleEndian.PutUint32(ext[12:16], 0)    // ee_block
		binary.LittleEndian.PutUint16(ext[16:18], 1)    // ee_len = 1 block
		binary.LittleEndian.PutUint16(ext[18:20], 0)    // ee_start_hi
		binary.LittleEndian.PutUint32(ext[20:24], dataBlk)
	}

	// Root dir inode 2 => block 10; file inode 12 => block 11
	writeExtentInode(2, 0x41ED, blkSize, 10)
	dir := img[10*blkSize : 11*blkSize]
	binary.LittleEndian.PutUint32(dir[0:4], 12)
	binary.LittleEndian.PutUint16(dir[4:6], blkSize)
	dir[6] = byte(len(fileName))
	dir[7] = 1
	copy(dir[8:], []byte(fileName))

	writeExtentInode(12, 0x81A4, int64(len(fileBody)), 11)
	copy(img[11*blkSize:], []byte(fileBody))
	return img
}

func buildMinimalFAT32Image(fileName, fileBody string) []byte {
	const bps = 512
	const spc = 1
	const rsvd = 2
	const numFATs = 1
	const fsz = 2
	img := make([]byte, 16*bps)

	bpb := img[0:bps]
	binary.LittleEndian.PutUint16(bpb[11:13], bps)
	bpb[13] = spc
	binary.LittleEndian.PutUint16(bpb[14:16], rsvd)
	bpb[16] = numFATs
	binary.LittleEndian.PutUint32(bpb[36:40], fsz)
	binary.LittleEndian.PutUint32(bpb[44:48], 2) // root cluster = 2
	copy(bpb[82:90], []byte("FAT32   "))
	bpb[510] = 0x55
	bpb[511] = 0xAA

	// FAT table at sector 2 (offset 1024)
	fat := img[rsvd*bps:]
	binary.LittleEndian.PutUint32(fat[2*4:3*4], 0x0FFFFFFF) // root cluster EOC
	binary.LittleEndian.PutUint32(fat[3*4:4*4], 0x0FFFFFFF) // file cluster 3 EOC

	dataOff := (rsvd + numFATs*fsz) * bps
	// Root directory at cluster 2 (dataOff + 0)
	ent := img[dataOff : dataOff+32]
	// 8.3 short name "BOOT    CFG"
	parts := bytes.Split([]byte(fileName), []byte("."))
	copy(ent[0:8], []byte("        "))
	copy(ent[0:8], parts[0])
	copy(ent[8:11], []byte("   "))
	if len(parts) > 1 {
		copy(ent[8:11], parts[1])
	}
	ent[11] = 0x20
	binary.LittleEndian.PutUint16(ent[26:28], 3) // cluster 3
	binary.LittleEndian.PutUint32(ent[28:32], uint32(len(fileBody)))

	copy(img[dataOff+bps:], []byte(fileBody))
	return img
}

func buildMinimalNTFSImage(fileName, fileBody string) []byte {
	const bps = 512
	const spc = 2 // 1024 B clusters
	const clusBytes = bps * spc
	const mftClus = 2
	img := make([]byte, 32*clusBytes)

	boot := img[0:bps]
	copy(boot[3:11], []byte("NTFS    "))
	binary.LittleEndian.PutUint16(boot[11:13], bps)
	boot[13] = spc
	binary.LittleEndian.PutUint64(boot[48:56], mftClus)
	boot[64] = 0xF6 // -10 => 1024 byte MFT records

	writeMFTRecord := func(idx int, name string, data []byte) {
		rec := img[mftClus*clusBytes+idx*1024 : mftClus*clusBytes+(idx+1)*1024]
		copy(rec[0:4], []byte("FILE"))
		binary.LittleEndian.PutUint16(rec[20:22], 48) // first attr offset
		binary.LittleEndian.PutUint16(rec[22:24], 1)  // in use

		// Attr 0x30 ($FILE_NAME) at offset 48
		off := 48
		u16 := utf16.Encode([]rune(name))
		fnBodyLen := 66 + len(u16)*2
		fnAttrLen := ((24 + fnBodyLen + 7) / 8) * 8
		binary.LittleEndian.PutUint32(rec[off:off+4], 0x30)
		binary.LittleEndian.PutUint32(rec[off+4:off+8], uint32(fnAttrLen))
		rec[off+8] = 0 // resident
		binary.LittleEndian.PutUint32(rec[off+16:off+20], uint32(fnBodyLen))
		binary.LittleEndian.PutUint16(rec[off+20:off+22], 24)
		fn := rec[off+24:]
		binary.LittleEndian.PutUint64(fn[0:8], 5) // parent = root dir 5
		fn[64] = byte(len(u16))
		fn[65] = 1 // Win32 namespace
		for i, c := range u16 {
			binary.LittleEndian.PutUint16(fn[66+i*2:68+i*2], c)
		}
		off += fnAttrLen

		if data != nil {
			dAttrLen := ((24 + len(data) + 7) / 8) * 8
			binary.LittleEndian.PutUint32(rec[off:off+4], 0x80)
			binary.LittleEndian.PutUint32(rec[off+4:off+8], uint32(dAttrLen))
			rec[off+8] = 0 // resident
			binary.LittleEndian.PutUint32(rec[off+16:off+20], uint32(len(data)))
			binary.LittleEndian.PutUint16(rec[off+20:off+22], 24)
			copy(rec[off+24:], data)
			off += dAttrLen
		}
		binary.LittleEndian.PutUint32(rec[off:off+4], 0xFFFFFFFF)
	}

	writeMFTRecord(0, "$MFT", nil)
	writeMFTRecord(25, fileName, []byte(fileBody))
	return img
}

func TestMBRMultiPartitionExt4FAT32AndNTFSFLR(t *testing.T) {
	ext4Img := buildMinimalExt4Image("dxvault.conf", "mode=ext4-flr\n")
	fat32Img := buildMinimalFAT32Image("BOOT.CFG", "mode=fat32-flr\n")
	ntfsImg := buildMinimalNTFSImage("secret.txt", "mode=ntfs-flr\n")

	// Assemble a single raw VM disk with MBR containing 3 partitions: ext4 (0x83), FAT32 (0x0C), NTFS (0x07)
	const sector = 512
	p1Off := 4 * sector
	p2Off := p1Off + len(ext4Img)
	p3Off := p2Off + len(fat32Img)
	totalLen := p3Off + len(ntfsImg)
	rawDisk := make([]byte, totalLen)

	rawDisk[510] = 0x55
	rawDisk[511] = 0xAA
	writeMBRPart := func(idx int, ptype byte, startByte, byteLen int) {
		ent := rawDisk[446+idx*16 : 446+(idx+1)*16]
		ent[4] = ptype
		binary.LittleEndian.PutUint32(ent[8:12], uint32(startByte/sector))
		binary.LittleEndian.PutUint32(ent[12:16], uint32(byteLen/sector))
	}
	writeMBRPart(0, 0x83, p1Off, len(ext4Img))
	writeMBRPart(1, 0x0C, p2Off, len(fat32Img))
	writeMBRPart(2, 0x07, p3Off, len(ntfsImg))

	copy(rawDisk[p1Off:], ext4Img)
	copy(rawDisk[p2Off:], fat32Img)
	copy(rawDisk[p3Off:], ntfsImg)

	rp, err := Init(t.TempDir(), "fs-pass")
	if err != nil {
		t.Fatal(err)
	}
	defer rp.Close()

	sess, _ := rp.BeginBackup("multi-fs-vm", "vm-99", "localhost", "snap-fs")
	sess.SetChainMetadata("full", "", "raw-cbt")
	md := ManifestDisk{Key: 0, Label: "Hard disk 1", FileName: "disk.raw", CapacityBytes: int64(len(rawDisk))}
	if _, err := sess.WriteExtent(&md, 0, bytes.NewReader(rawDisk)); err != nil {
		t.Fatal(err)
	}
	sess.AddDiskRecord(md)
	man, _, err := sess.Commit()
	if err != nil {
		t.Fatal(err)
	}

	entries, kind, err := rp.InspectBackupEntries(man.BackupID, 0, "", 200)
	if err != nil || kind != "partition-table+fs" {
		t.Fatalf("expected partition-table+fs, got kind=%s entries=%+v err=%v", kind, entries, err)
	}

	checkExtract := func(entryPath, wantBody string) {
		t.Helper()
		var out bytes.Buffer
		if _, err := rp.ExtractBackupEntry(man.BackupID, 0, entryPath, &out); err != nil {
			t.Fatalf("ExtractBackupEntry(%q) failed: %v", entryPath, err)
		}
		if out.String() != wantBody {
			t.Fatalf("ExtractBackupEntry(%q) = %q, want %q", entryPath, out.String(), wantBody)
		}
	}

	checkExtract("part1/dxvault.conf", "mode=ext4-flr\n")
	checkExtract("part2/BOOT.CFG", "mode=fat32-flr\n")
	checkExtract("part3/secret.txt", "mode=ntfs-flr\n")
}
