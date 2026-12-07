package vpowernfs

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"net"
	"strings"
	"testing"

	"github.com/devaxion/dxvault/proxy/internal/repo"
)

func rpcRoundTrip(t *testing.T, conn net.Conn, prog, vers, proc uint32, body []byte) *xdrReader {
	t.Helper()
	msg := buildRPCCallMsg(prog, vers, proc, body)
	if err := writeRPCTCPMessage(conn, msg); err != nil {
		t.Fatalf("write rpc: %v", err)
	}
	rep, err := readRPCTCPMessage(bufio.NewReader(conn))
	if err != nil {
		t.Fatalf("read rpc: %v", err)
	}
	r := newXDRReader(rep)
	_, _ = r.readUint32() // xid
	mtype, _ := r.readUint32()
	rstat, _ := r.readUint32()
	if mtype != rpcMsgReply || rstat != replyAccepted {
		t.Fatalf("unexpected rpc reply status mtype=%d rstat=%d", mtype, rstat)
	}
	_ = r.skipAuth()
	astat, err := r.readUint32()
	if err != nil || astat != acceptSuccess {
		t.Fatalf("rpc call failed astat=%d err=%v", astat, err)
	}
	return r
}

func TestVPowerNFSExportReadCoWWriteAndDelete(t *testing.T) {
	rp, err := repo.Init(t.TempDir(), "vpower-pass")
	if err != nil {
		t.Fatal(err)
	}
	defer rp.Close()

	diskData := make([]byte, 128*1024)
	copy(diskData[0:], []byte("BOOT-SECTOR-ORIG"))
	copy(diskData[8192:], []byte("OS-SECTOR-ORIG"))

	sess, err := rp.BeginBackup("TINDA-TEST", "vm-101", "vcenter.local", "snap-1")
	if err != nil {
		t.Fatal(err)
	}
	sess.SetChainMetadata("full", "", "raw-cbt")
	md := repo.ManifestDisk{Key: 0, Label: "Hard disk 1", FileName: "disk.raw", CapacityBytes: int64(len(diskData))}
	if _, err := sess.WriteExtent(&md, 0, bytes.NewReader(diskData)); err != nil {
		t.Fatal(err)
	}
	sess.AddDiskRecord(md)
	man, _, err := sess.Commit()
	if err != nil {
		t.Fatal(err)
	}

	vd, err := rp.OpenVirtualDisk(man.BackupID, 0)
	if err != nil {
		t.Fatal(err)
	}

	srv, err := StartServer(ServerConfig{
		PortmapAddr: "", // skip privileged 111 in unit test; test PortmapDispatch directly too
		MountAddr:   "127.0.0.1:0",
		NFSAddr:     "127.0.0.1:0",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	exp, err := srv.AddExport(ExportSpec{
		ExportPath: "/dxvault/mnt01",
		MountID:    "mnt01",
		VMName:     "TINDA-TEST-live",
		OverlayDir: t.TempDir(),
		Disks:      []*repo.VirtualDisk{vd},
	})
	if err != nil {
		t.Fatal(err)
	}
	if exp.exportPath != "/dxvault/mnt01" {
		t.Fatalf("unexpected export path: %s", exp.exportPath)
	}

	// Verify Portmap dispatch lookup
	var pmReq xdrWriter
	pmReq.writeUint32(progNFS)
	pmReq.writeUint32(3)
	pmReq.writeUint32(ipProtoTCP)
	pmReq.writeUint32(0)
	pmRep := srv.PortmapDispatch(rpcCall{XID: 1, Prog: progPortmap, Vers: 2, Proc: 3, Body: newXDRReader(pmReq.bytes())}, nil)
	pmR := newXDRReader(pmRep)
	for i := 0; i < 6; i++ {
		_, _ = pmR.readUint32()
	}
	gotPort, _ := pmR.readUint32()
	if int(gotPort) != srv.NFSPort {
		t.Fatalf("portmap GETPORT got %d want %d", gotPort, srv.NFSPort)
	}

	// MOUNT v3 MNT
	mntConn, err := net.Dial("tcp", "127.0.0.1:"+itoa(srv.MountPort))
	if err != nil {
		t.Fatal(err)
	}
	defer mntConn.Close()

	var mntArgs xdrWriter
	mntArgs.writeString("/dxvault/mnt01")
	mr := rpcRoundTrip(t, mntConn, progMount, 3, mntProcMnt, mntArgs.bytes())
	mStat, _ := mr.readUint32()
	if mStat != 0 {
		t.Fatalf("MNT failed: %d", mStat)
	}
	rootFH, _ := mr.readOpaque()

	// NFSv3 LOOKUP VM directory -> disk-0.vmdk -> disk-0-flat.vmdk
	nfsConn, err := net.Dial("tcp", "127.0.0.1:"+itoa(srv.NFSPort))
	if err != nil {
		t.Fatal(err)
	}
	defer nfsConn.Close()

	lookup := func(dirFH []byte, name string) []byte {
		var w xdrWriter
		w.writeOpaque(dirFH)
		w.writeString(name)
		r := rpcRoundTrip(t, nfsConn, progNFS, 3, nfsProcLookup, w.bytes())
		st, _ := r.readUint32()
		if st != nfs3OK {
			t.Fatalf("LOOKUP %s status=%d", name, st)
		}
		fh, _ := r.readOpaque()
		return fh
	}

	vmDirFH := lookup(rootFH, "TINDA-TEST-live")
	vmdkFH := lookup(vmDirFH, "disk-0.vmdk")
	flatFH := lookup(vmDirFH, "disk-0-flat.vmdk")

	// Read VMDK descriptor and check ESXi createType="vmfs"
	var readVmdk xdrWriter
	readVmdk.writeOpaque(vmdkFH)
	readVmdk.writeUint64(0)
	readVmdk.writeUint32(4096)
	vr := rpcRoundTrip(t, nfsConn, progNFS, 3, nfsProcRead, readVmdk.bytes())
	if st, _ := vr.readUint32(); st != nfs3OK {
		t.Fatalf("READ vmdk status=%d", st)
	}
	skipPostOp(vr)
	_, _ = vr.readUint32()
	_, _ = vr.readBool()
	vmdkBody, _ := vr.readOpaque()
	if !strings.Contains(string(vmdkBody), `createType="vmfs"`) || !strings.Contains(string(vmdkBody), `RW 256 VMFS "disk-0-flat.vmdk"`) {
		t.Fatalf("unexpected VMDK descriptor:\n%s", string(vmdkBody))
	}

	// Read original OS-SECTOR-ORIG from flat disk over NFS
	var readFlat xdrWriter
	readFlat.writeOpaque(flatFH)
	readFlat.writeUint64(8192)
	readFlat.writeUint32(14)
	fr := rpcRoundTrip(t, nfsConn, progNFS, 3, nfsProcRead, readFlat.bytes())
	if st, _ := fr.readUint32(); st != nfs3OK {
		t.Fatalf("READ flat status=%d", st)
	}
	skipPostOp(fr)
	_, _ = fr.readUint32()
	_, _ = fr.readBool()
	gotOrig, _ := fr.readOpaque()
	if string(gotOrig) != "OS-SECTOR-ORIG" {
		t.Fatalf("flat read mismatch: got %q", string(gotOrig))
	}

	// Write CoW overlay at offset 8192+3 -> verify reads back patched bytes while offset 0 remains BOOT-SECTOR-ORIG
	var wrArgs xdrWriter
	wrArgs.writeOpaque(flatFH)
	wrArgs.writeUint64(8192)
	wrArgs.writeUint32(6)
	wrArgs.writeUint32(2)
	wrArgs.writeOpaque([]byte("PATCHD"))
	wr := rpcRoundTrip(t, nfsConn, progNFS, 3, nfsProcWrite, wrArgs.bytes())
	if st, _ := wr.readUint32(); st != nfs3OK {
		t.Fatalf("WRITE flat status=%d", st)
	}

	var readPatched xdrWriter
	readPatched.writeOpaque(flatFH)
	readPatched.writeUint64(8192)
	readPatched.writeUint32(14)
	pr := rpcRoundTrip(t, nfsConn, progNFS, 3, nfsProcRead, readPatched.bytes())
	_, _ = pr.readUint32()
	skipPostOp(pr)
	_, _ = pr.readUint32()
	_, _ = pr.readBool()
	gotPatched, _ := pr.readOpaque()
	if string(gotPatched) != "PATCHDTOR-ORIG" {
		t.Fatalf("expected CoW patched read 'PATCHDTOR-ORIG', got %q", string(gotPatched))
	}

	// CREATE EXCLUSIVE lock file then REMOVE it
	var crArgs xdrWriter
	crArgs.writeOpaque(vmDirFH)
	crArgs.writeString(".lck-1234")
	crArgs.writeUint32(2) // EXCLUSIVE
	crArgs.writeUint64(0x1122334455667788)
	cr := rpcRoundTrip(t, nfsConn, progNFS, 3, nfsProcCreate, crArgs.bytes())
	if st, _ := cr.readUint32(); st != nfs3OK {
		t.Fatalf("CREATE EXCLUSIVE failed: %d", st)
	}

	// Duplicate EXCLUSIVE create must fail with NFS3ERR_EXIST (17)
	cr2 := rpcRoundTrip(t, nfsConn, progNFS, 3, nfsProcCreate, crArgs.bytes())
	if st, _ := cr2.readUint32(); st != nfs3ErrExist {
		t.Fatalf("expected NFS3ERR_EXIST on duplicate lock, got %d", st)
	}

	var rmArgs xdrWriter
	rmArgs.writeOpaque(vmDirFH)
	rmArgs.writeString(".lck-1234")
	rm := rpcRoundTrip(t, nfsConn, progNFS, 3, nfsProcRemove, rmArgs.bytes())
	if st, _ := rm.readUint32(); st != nfs3OK {
		t.Fatalf("REMOVE lock failed: %d", st)
	}
}

func skipPostOp(r *xdrReader) {
	ok, _ := r.readBool()
	if !ok {
		return
	}
	// fattr3 is 21 uint32-sized words (84 bytes): read 21 uint32 words
	for i := 0; i < 21; i++ {
		_, _ = r.readUint32()
	}
}

func itoa(v int) string {
	var b [16]byte
	i := len(b)
	for v > 0 {
		i--
		b[i] = byte('0' + v%10)
		v /= 10
	}
	return string(b[i:])
}

var _ = binary.BigEndian
