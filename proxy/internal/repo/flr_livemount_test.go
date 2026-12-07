package repo

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"testing"
	"time"
)

func TestFLRTarInspectExtractAndLiveMountHTTPAndNBD(t *testing.T) {
	rp, err := Init(t.TempDir(), "flr-pass")
	if err != nil {
		t.Fatal(err)
	}
	defer rp.Close()

	// 1. Create tar-backed backup for File-Level Recovery (FLR)
	var tarBuf bytes.Buffer
	tw := tar.NewWriter(&tarBuf)
	files := map[string]string{
		"etc/nginx/nginx.conf": "server { listen 80; }\n",
		"var/www/index.html":   "<h1>DXVault FLR OK</h1>",
	}
	for name, body := range files {
		_ = tw.WriteHeader(&tar.Header{
			Name:    name,
			Size:    int64(len(body)),
			Mode:    0o644,
			ModTime: time.Unix(1700000000, 0).UTC(),
		})
		_, _ = tw.Write([]byte(body))
	}
	_ = tw.Close()

	sess, err := rp.BeginBackup("web-01", "vm-10", "localhost", "snap-flr")
	if err != nil {
		t.Fatal(err)
	}
	sess.SetChainMetadata("full", "", "agent-tar")
	if _, err := sess.WriteDisk(0, "rootfs", "rootfs.tar", int64(tarBuf.Len()), &tarBuf); err != nil {
		t.Fatal(err)
	}
	man, _, err := sess.Commit()
	if err != nil {
		t.Fatal(err)
	}

	entries, kind, err := rp.InspectBackupEntries(man.BackupID, 0, "", 100)
	if err != nil || kind != "tar" || len(entries) != 2 {
		t.Fatalf("InspectBackupEntries failed: kind=%s entries=%+v err=%v", kind, entries, err)
	}
	var extracted bytes.Buffer
	if _, err := rp.ExtractBackupEntry(man.BackupID, 0, "etc/nginx/nginx.conf", &extracted); err != nil {
		t.Fatalf("ExtractBackupEntry failed: %v", err)
	}
	if extracted.String() != files["etc/nginx/nginx.conf"] {
		t.Fatalf("FLR mismatch: got %q", extracted.String())
	}

	// 2. Create sparse raw-cbt disk with MBR partition table + incremental overlay and verify Live Mount (HTTP Range + NBD)
	diskImg := make([]byte, 256*1024)
	// MBR boot signature + Partition 1 at LBA 10, 100 sectors
	diskImg[510] = 0x55
	diskImg[511] = 0xAA
	diskImg[446+4] = 0x83 // Linux partition
	binary.LittleEndian.PutUint32(diskImg[446+8:446+12], 10)
	binary.LittleEndian.PutUint32(diskImg[446+12:446+16], 100)
	copy(diskImg[10*512:], []byte("PART1-PAYLOAD"))

	s2, _ := rp.BeginBackup("db-raw", "vm-20", "localhost", "snap-raw")
	s2.SetChainMetadata("full", "", "raw-cbt")
	md := ManifestDisk{Key: 0, Label: "Hard disk 1", FileName: "disk.raw", CapacityBytes: int64(len(diskImg))}
	if _, err := s2.WriteExtent(&md, 0, bytes.NewReader(diskImg)); err != nil {
		t.Fatal(err)
	}
	s2.AddDiskRecord(md)
	rawMan, _, err := s2.Commit()
	if err != nil {
		t.Fatal(err)
	}

	parts, pKind, err := rp.InspectBackupEntries(rawMan.BackupID, 0, "", 50)
	if err != nil || pKind != "partition-table" || len(parts) != 1 {
		t.Fatalf("expected 1 MBR partition, got kind=%s parts=%+v err=%v", pKind, parts, err)
	}

	vd, err := rp.OpenVirtualDisk(rawMan.BackupID, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer vd.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Test Instant HTTP Range server
	httpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = ServeHTTPRange(ctx, httpLn, "disk.raw", vd) }()
	req, _ := http.NewRequest(http.MethodGet, "http://"+httpLn.Addr().String()+"/disk.raw", nil)
	req.Header.Set("Range", "bytes=5120-5132")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	rangeBody, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusPartialContent || string(rangeBody) != "PART1-PAYLOAD" {
		t.Fatalf("HTTP Range Live Mount mismatch: code=%d body=%q", resp.StatusCode, string(rangeBody))
	}

	// Test Instant NBD server protocol handshake + NBD_CMD_READ
	nbdLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = ServeNBD(ctx, nbdLn, vd) }()
	conn, err := net.Dial("tcp", nbdLn.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	var greet [18]byte
	if _, err := io.ReadFull(conn, greet[:]); err != nil {
		t.Fatal(err)
	}
	if binary.BigEndian.Uint64(greet[0:8]) != nbdMagic {
		t.Fatalf("bad NBD magic")
	}
	// Send client flags (NBD_FLAG_C_FIXED_NEWSTYLE | NBD_FLAG_C_NO_ZEROES)
	_ = binary.Write(conn, binary.BigEndian, uint32(3))
	// Send NBD_OPT_EXPORT_NAME (1) with empty name
	_ = binary.Write(conn, binary.BigEndian, nbdOptMagic)
	_ = binary.Write(conn, binary.BigEndian, nbdOptExportName)
	_ = binary.Write(conn, binary.BigEndian, uint32(0))
	var expResp [10]byte
	if _, err := io.ReadFull(conn, expResp[:]); err != nil {
		t.Fatal(err)
	}
	if int64(binary.BigEndian.Uint64(expResp[0:8])) != int64(len(diskImg)) {
		t.Fatalf("unexpected NBD exported size: %d", binary.BigEndian.Uint64(expResp[0:8]))
	}
	// Send NBD_CMD_READ at offset 5120, length 13 ("PART1-PAYLOAD")
	_ = binary.Write(conn, binary.BigEndian, nbdReqMagic)
	_ = binary.Write(conn, binary.BigEndian, uint16(0))
	_ = binary.Write(conn, binary.BigEndian, nbdCmdRead)
	_ = binary.Write(conn, binary.BigEndian, uint64(42))
	_ = binary.Write(conn, binary.BigEndian, uint64(5120))
	_ = binary.Write(conn, binary.BigEndian, uint32(13))

	var repHdr [16]byte
	if _, err := io.ReadFull(conn, repHdr[:]); err != nil {
		t.Fatal(err)
	}
	if binary.BigEndian.Uint32(repHdr[0:4]) != nbdSimpleReplyMagic || binary.BigEndian.Uint64(repHdr[8:16]) != 42 {
		t.Fatalf("unexpected NBD reply header")
	}
	nbdData := make([]byte, 13)
	if _, err := io.ReadFull(conn, nbdData); err != nil {
		t.Fatal(err)
	}
	if string(nbdData) != "PART1-PAYLOAD" {
		t.Fatalf("NBD read mismatch: got %q", string(nbdData))
	}
	// Send NBD_CMD_DISC
	_ = binary.Write(conn, binary.BigEndian, nbdReqMagic)
	_ = binary.Write(conn, binary.BigEndian, uint16(0))
	_ = binary.Write(conn, binary.BigEndian, nbdCmdDisc)
	_ = binary.Write(conn, binary.BigEndian, uint64(43))
	_ = binary.Write(conn, binary.BigEndian, uint64(0))
	_ = binary.Write(conn, binary.BigEndian, uint32(0))
}

func TestFLRExtractSelectedToTar(t *testing.T) {
	rp, err := Init(t.TempDir(), "flr-sel-pass")
	if err != nil {
		t.Fatal(err)
	}
	defer rp.Close()

	var tarBuf bytes.Buffer
	tw := tar.NewWriter(&tarBuf)
	files := map[string]string{
		"Finance/2026/budget.csv": "a,b,c\n1,2,3\n",
		"Finance/2026/notes.txt":  "notes-ok",
		"HR/salary.txt":           "should-not-match",
	}
	for name, body := range files {
		_ = tw.WriteHeader(&tar.Header{
			Name:    name,
			Size:    int64(len(body)),
			Mode:    0o644,
			ModTime: time.Unix(1700000000, 0).UTC(),
		})
		_, _ = tw.Write([]byte(body))
	}
	_ = tw.Close()

	sess, err := rp.BeginBackup("fs-01", "agent-fs-01", "agent://fs-01", "vss")
	if err != nil {
		t.Fatal(err)
	}
	sess.SetChainMetadata("full", "", "agent-tar")
	if _, err := sess.WriteDisk(0, "D:\\Shares", "D:\\Shares", int64(tarBuf.Len()), &tarBuf); err != nil {
		t.Fatal(err)
	}
	man, _, err := sess.Commit()
	if err != nil {
		t.Fatal(err)
	}

	var outTar bytes.Buffer
	written, count, err := rp.ExtractSelectedToTar(man.BackupID, 0, []string{"Finance/2026"}, &outTar)
	if err != nil {
		t.Fatalf("ExtractSelectedToTar: %v", err)
	}
	if count != 2 || written == 0 {
		t.Fatalf("expected 2 matched entries, got count=%d written=%d", count, written)
	}

	got := map[string]string{}
	tr := tar.NewReader(&outTar)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(tr)
		got[hdr.Name] = string(b)
	}
	if got["Finance/2026/budget.csv"] != files["Finance/2026/budget.csv"] || got["Finance/2026/notes.txt"] != files["Finance/2026/notes.txt"] {
		t.Fatalf("unexpected extracted files: %+v", got)
	}
	if _, exists := got["HR/salary.txt"]; exists {
		t.Fatalf("unselected file HR/salary.txt should not be present")
	}
}

func TestLiveMountNBDOptListAndGo(t *testing.T) {
	rp, err := Init(t.TempDir(), "nbd-pass")
	if err != nil {
		t.Fatal(err)
	}
	defer rp.Close()

	diskImg := make([]byte, 64*1024)
	copy(diskImg[4096:], []byte("HELLO-NBD-GO"))

	s, _ := rp.BeginBackup("vm-nbd", "vm-99", "localhost", "snap-nbd")
	s.SetChainMetadata("full", "", "raw-cbt")
	md := ManifestDisk{Key: 0, Label: "Hard disk 1", FileName: "disk.raw", CapacityBytes: int64(len(diskImg))}
	if _, err := s.WriteExtent(&md, 0, bytes.NewReader(diskImg)); err != nil {
		t.Fatal(err)
	}
	s.AddDiskRecord(md)
	man, _, err := s.Commit()
	if err != nil {
		t.Fatal(err)
	}

	vd, err := rp.OpenVirtualDisk(man.BackupID, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer vd.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = ServeNBD(ctx, ln, vd) }()

	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	var greet [18]byte
	if _, err := io.ReadFull(conn, greet[:]); err != nil {
		t.Fatal(err)
	}
	_ = binary.Write(conn, binary.BigEndian, uint32(3))

	// NBD_OPT_LIST (3) -> expects NBD_REP_SERVER then NBD_REP_ACK
	_ = binary.Write(conn, binary.BigEndian, nbdOptMagic)
	_ = binary.Write(conn, binary.BigEndian, nbdOptList)
	_ = binary.Write(conn, binary.BigEndian, uint32(0))
	for i, wantRep := range []uint32{nbdRepServer, nbdRepAck} {
		var rep [20]byte
		if _, err := io.ReadFull(conn, rep[:]); err != nil {
			t.Fatalf("list rep %d: %v", i, err)
		}
		if binary.BigEndian.Uint32(rep[12:16]) != wantRep {
			t.Fatalf("list rep %d got %d want %d", i, binary.BigEndian.Uint32(rep[12:16]), wantRep)
		}
		if plen := binary.BigEndian.Uint32(rep[16:20]); plen > 0 {
			skip := make([]byte, plen)
			if _, err := io.ReadFull(conn, skip); err != nil {
				t.Fatal(err)
			}
		}
	}

	// NBD_OPT_GO (7) with minimal empty-name payload -> expects NBD_REP_INFO + NBD_REP_ACK
	var goPayload [6]byte
	_ = binary.Write(conn, binary.BigEndian, nbdOptMagic)
	_ = binary.Write(conn, binary.BigEndian, nbdOptGo)
	_ = binary.Write(conn, binary.BigEndian, uint32(len(goPayload)))
	_, _ = conn.Write(goPayload[:])
	for i, wantRep := range []uint32{nbdRepInfo, nbdRepAck} {
		var rep [20]byte
		if _, err := io.ReadFull(conn, rep[:]); err != nil {
			t.Fatalf("go rep %d: %v", i, err)
		}
		if binary.BigEndian.Uint32(rep[12:16]) != wantRep {
			t.Fatalf("go rep %d got %d want %d", i, binary.BigEndian.Uint32(rep[12:16]), wantRep)
		}
		if plen := binary.BigEndian.Uint32(rep[16:20]); plen > 0 {
			skip := make([]byte, plen)
			if _, err := io.ReadFull(conn, skip); err != nil {
				t.Fatal(err)
			}
		}
	}

	// Read 12 bytes at 4096
	_ = binary.Write(conn, binary.BigEndian, nbdReqMagic)
	_ = binary.Write(conn, binary.BigEndian, uint16(0))
	_ = binary.Write(conn, binary.BigEndian, nbdCmdRead)
	_ = binary.Write(conn, binary.BigEndian, uint64(77))
	_ = binary.Write(conn, binary.BigEndian, uint64(4096))
	_ = binary.Write(conn, binary.BigEndian, uint32(12))
	var rh [16]byte
	if _, err := io.ReadFull(conn, rh[:]); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, 12)
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatal(err)
	}
	if string(got) != "HELLO-NBD-GO" {
		t.Fatalf("unexpected NBD_OPT_GO read: %q", string(got))
	}
}

func TestDetectBootFirmwareGPTAndMBR(t *testing.T) {
	rp, err := Init(t.TempDir(), "fw-pass")
	if err != nil {
		t.Fatal(err)
	}
	defer rp.Close()

	efiDisk := make([]byte, 64*1024)
	copy(efiDisk[512:], []byte("EFI PART"))
	binary.LittleEndian.PutUint32(efiDisk[512+80:512+84], 4)
	binary.LittleEndian.PutUint32(efiDisk[512+84:512+88], 128)
	// Put EFI System Partition GUID at entry 0 (offset 1024)
	espGUID := []byte{0x28, 0x73, 0x2a, 0xc1, 0x1f, 0xf8, 0xd2, 0x11, 0xba, 0x4b, 0x00, 0xa0, 0xc9, 0x3e, 0xc9, 0x3b}
	copy(efiDisk[1024:], espGUID)

	s1, _ := rp.BeginBackup("efi-vm", "vm-1", "vc", "snap-1")
	s1.SetChainMetadata("full", "", "raw-cbt")
	s1.SetVMHardwareMetadata("ubuntu64Guest", "efi", "pvscsi")
	d1 := ManifestDisk{Key: 0, Label: "Hard disk 1", FileName: "disk.raw", CapacityBytes: int64(len(efiDisk))}
	_, _ = s1.WriteExtent(&d1, 0, bytes.NewReader(efiDisk))
	s1.AddDiskRecord(d1)
	m1, _, err := s1.Commit()
	if err != nil {
		t.Fatal(err)
	}
	if m1.Firmware != "efi" || m1.GuestID != "ubuntu64Guest" || m1.Controller != "pvscsi" {
		t.Fatalf("expected manifest hardware metadata saved, got fw=%s gid=%s ctrl=%s", m1.Firmware, m1.GuestID, m1.Controller)
	}
	vd1, err := rp.OpenVirtualDisk(m1.BackupID, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer vd1.Close()
	if fw := vd1.DetectBootFirmware(); fw != "efi" {
		t.Fatalf("expected efi, got %s", fw)
	}

	mbrDisk := make([]byte, 64*1024)
	mbrDisk[510] = 0x55
	mbrDisk[511] = 0xAA
	s2, _ := rp.BeginBackup("bios-vm", "vm-2", "vc", "snap-2")
	s2.SetChainMetadata("full", "", "raw-cbt")
	d2 := ManifestDisk{Key: 0, Label: "Hard disk 1", FileName: "disk.raw", CapacityBytes: int64(len(mbrDisk))}
	_, _ = s2.WriteExtent(&d2, 0, bytes.NewReader(mbrDisk))
	s2.AddDiskRecord(d2)
	m2, _, err := s2.Commit()
	if err != nil {
		t.Fatal(err)
	}
	vd2, err := rp.OpenVirtualDisk(m2.BackupID, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer vd2.Close()
	if fw := vd2.DetectBootFirmware(); fw != "bios" {
		t.Fatalf("expected bios, got %s", fw)
	}
}
