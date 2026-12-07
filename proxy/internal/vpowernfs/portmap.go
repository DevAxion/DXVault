package vpowernfs

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"net"
	"runtime"
	"sync/atomic"
	"time"
)

const (
	progPortmap uint32 = 100000
	progNFS     uint32 = 100003
	progMount   uint32 = 100005

	ipProtoTCP uint32 = 6
	ipProtoUDP uint32 = 17
)

type portmapRegistry struct {
	nfsPort   uint32
	mountPort uint32
	uaddrIP   string
}

func (p *portmapRegistry) lookup(prog, vers, prot uint32) uint32 {
	switch prog {
	case progPortmap:
		return 111
	case progNFS:
		if vers == 3 || vers == 0 {
			if prot == 0 || prot == ipProtoTCP {
				return p.nfsPort
			}
		}
	case progMount:
		if vers == 1 || vers == 2 || vers == 3 || vers == 0 {
			if prot == 0 || prot == ipProtoTCP || prot == ipProtoUDP {
				return p.mountPort
			}
		}
	}
	return 0
}

func (p *portmapRegistry) dispatch(call rpcCall, _ net.Addr) []byte {
	if call.Prog != progPortmap {
		return buildRPCReply(call.XID, acceptProgUnavail, nil)
	}

	if call.Proc == 0 { // NULL
		return buildRPCReply(call.XID, acceptSuccess, nil)
	}

	switch call.Vers {
	case 2:
		switch call.Proc {
		case 1, 2: // SET / UNSET (read-only built-in responder; reply FALSE cleanly)
			var w xdrWriter
			w.writeBool(false)
			return buildRPCReply(call.XID, acceptSuccess, w.bytes())
		case 3: // PMAPPROC_GETPORT
			prog, err1 := call.Body.readUint32()
			vers, err2 := call.Body.readUint32()
			prot, err3 := call.Body.readUint32()
			_, err4 := call.Body.readUint32() // port ignored
			if err1 != nil || err2 != nil || err3 != nil || err4 != nil {
				return buildRPCReply(call.XID, acceptGarbageArgs, nil)
			}
			var w xdrWriter
			w.writeUint32(p.lookup(prog, vers, prot))
			return buildRPCReply(call.XID, acceptSuccess, w.bytes())
		case 4: // PMAPPROC_DUMP
			type mapping struct{ prog, vers, prot, port uint32 }
			entries := []mapping{
				{progPortmap, 2, ipProtoTCP, 111},
				{progPortmap, 2, ipProtoUDP, 111},
				{progMount, 1, ipProtoTCP, p.mountPort},
				{progMount, 1, ipProtoUDP, p.mountPort},
				{progMount, 3, ipProtoTCP, p.mountPort},
				{progMount, 3, ipProtoUDP, p.mountPort},
				{progNFS, 3, ipProtoTCP, p.nfsPort},
			}
			var w xdrWriter
			for _, e := range entries {
				w.writeBool(true)
				w.writeUint32(e.prog)
				w.writeUint32(e.vers)
				w.writeUint32(e.prot)
				w.writeUint32(e.port)
			}
			w.writeBool(false)
			return buildRPCReply(call.XID, acceptSuccess, w.bytes())
		default:
			return buildRPCReply(call.XID, acceptProcUnavail, nil)
		}

	case 3, 4: // RPCBIND GETADDR (proc 3) / DUMP (proc 4)
		switch call.Proc {
		case 3: // RPCBPROC_GETADDR: r_prog, r_vers, r_netid, r_addr, r_owner
			prog, err1 := call.Body.readUint32()
			vers, err2 := call.Body.readUint32()
			netid, err3 := call.Body.readString()
			_, err4 := call.Body.readString() // r_addr
			_, err5 := call.Body.readString() // r_owner
			if err1 != nil || err2 != nil || err3 != nil || err4 != nil || err5 != nil {
				return buildRPCReply(call.XID, acceptGarbageArgs, nil)
			}
			prot := ipProtoTCP
			if netid == "udp" || netid == "udp6" {
				prot = ipProtoUDP
			}
			port := p.lookup(prog, vers, prot)
			uaddr := ""
			if port > 0 {
				ip := p.uaddrIP
				if ip == "" {
					ip = "0.0.0.0"
				}
				uaddr = fmt.Sprintf("%s.%d.%d", ip, port>>8, port&0xff)
			}
			var w xdrWriter
			w.writeString(uaddr)
			return buildRPCReply(call.XID, acceptSuccess, w.bytes())
		default:
			return buildRPCReply(call.XID, acceptProcUnavail, nil)
		}
	default:
		return buildRPCProgMismatch(call.XID, 2, 4)
	}
}

var clientXID atomic.Uint32

// registerWithSystemRpcbind registers MOUNT and NFS ports with an already-running OS rpcbind daemon.
// It tries /run/rpcbind.sock (root UNIX socket RPCB v3) first on Linux, then loopback PMAP v2.
func registerWithSystemRpcbind(mountPort, nfsPort uint32) error {
	regs := []struct {
		prog, vers, prot, port uint32
		netid                  string
	}{
		{progMount, 1, ipProtoUDP, mountPort, "udp"},
		{progMount, 1, ipProtoTCP, mountPort, "tcp"},
		{progMount, 3, ipProtoUDP, mountPort, "udp"},
		{progMount, 3, ipProtoTCP, mountPort, "tcp"},
		{progNFS, 3, ipProtoTCP, nfsPort, "tcp"},
	}

	if runtime.GOOS == "linux" {
		for _, sockPath := range []string{"/run/rpcbind.sock", "/var/run/rpcbind.sock"} {
			if c, err := net.DialTimeout("unix", sockPath, 2*time.Second); err == nil {
				okAll := true
				for _, r := range regs {
					// Unset then set cleanly
					_, _ = callRpcbUnix(c, 2, r.prog, r.vers, r.netid, "")
					uaddr := fmt.Sprintf("0.0.0.0.%d.%d", r.port>>8, r.port&0xff)
					if ok, sErr := callRpcbUnix(c, 1, r.prog, r.vers, r.netid, uaddr); sErr != nil || !ok {
						okAll = false
					}
				}
				_ = c.Close()
				if okAll {
					return nil
				}
			}
		}
	}

	// Fallback: loopback TCP PMAP v2 SET (works when rpcbind allows local loopback SET)
	c, err := net.DialTimeout("tcp", "127.0.0.1:111", 2*time.Second)
	if err != nil {
		return fmt.Errorf("cannot reach local rpcbind on 127.0.0.1:111: %w", err)
	}
	defer c.Close()
	for _, r := range regs {
		_, _ = callPmapTCP(c, 2, r.prog, r.vers, r.prot, 0)
		ok, sErr := callPmapTCP(c, 1, r.prog, r.vers, r.prot, r.port)
		if sErr != nil || !ok {
			return fmt.Errorf("rpcbind PMAP_SET rejected (prog=%d vers=%d port=%d): %v", r.prog, r.vers, r.port, sErr)
		}
	}
	return nil
}

func unregisterFromSystemRpcbind() {
	regs := []struct {
		prog, vers, prot uint32
		netid            string
	}{
		{progMount, 1, ipProtoUDP, "udp"},
		{progMount, 1, ipProtoTCP, "tcp"},
		{progMount, 3, ipProtoUDP, "udp"},
		{progMount, 3, ipProtoTCP, "tcp"},
		{progNFS, 3, ipProtoTCP, "tcp"},
	}
	if runtime.GOOS == "linux" {
		for _, sockPath := range []string{"/run/rpcbind.sock", "/var/run/rpcbind.sock"} {
			if c, err := net.DialTimeout("unix", sockPath, time.Second); err == nil {
				for _, r := range regs {
					_, _ = callRpcbUnix(c, 2, r.prog, r.vers, r.netid, "")
				}
				_ = c.Close()
				return
			}
		}
	}
	if c, err := net.DialTimeout("tcp", "127.0.0.1:111", time.Second); err == nil {
		for _, r := range regs {
			_, _ = callPmapTCP(c, 2, r.prog, r.vers, r.prot, 0)
		}
		_ = c.Close()
	}
}

func buildRPCCallMsg(prog, vers, proc uint32, body []byte) []byte {
	var w xdrWriter
	w.writeUint32(clientXID.Add(1))
	w.writeUint32(rpcMsgCall)
	w.writeUint32(rpcVersion)
	w.writeUint32(prog)
	w.writeUint32(vers)
	w.writeUint32(proc)
	w.writeUint32(authNull)
	w.writeUint32(0)
	w.writeUint32(authNull)
	w.writeUint32(0)
	w.buf.Write(body)
	return w.bytes()
}

func callPmapTCP(c net.Conn, proc, prog, vers, prot, port uint32) (bool, error) {
	var b xdrWriter
	b.writeUint32(prog)
	b.writeUint32(vers)
	b.writeUint32(prot)
	b.writeUint32(port)
	if err := writeRPCTCPMessage(c, buildRPCCallMsg(progPortmap, 2, proc, b.bytes())); err != nil {
		return false, err
	}
	rep, err := readRPCTCPMessage(bufio.NewReader(c))
	if err != nil {
		return false, err
	}
	return parseBoolRPCReply(rep)
}

func callRpcbUnix(c net.Conn, proc, prog, vers uint32, netid, uaddr string) (bool, error) {
	var b xdrWriter
	b.writeUint32(prog)
	b.writeUint32(vers)
	b.writeString(netid)
	b.writeString(uaddr)
	b.writeString("superuser")
	msg := buildRPCCallMsg(progPortmap, 3, proc, b.bytes())
	if err := writeRPCTCPMessage(c, msg); err != nil {
		return false, err
	}
	rep, err := readRPCTCPMessage(bufio.NewReader(c))
	if err != nil {
		return false, err
	}
	return parseBoolRPCReply(rep)
}

func parseBoolRPCReply(pkt []byte) (bool, error) {
	r := newXDRReader(pkt)
	_, err := r.readUint32() // xid
	if err != nil {
		return false, err
	}
	mtype, _ := r.readUint32()
	rstat, _ := r.readUint32()
	if mtype != rpcMsgReply || rstat != replyAccepted {
		return false, fmt.Errorf("rpc reply rejected (mtype=%d rstat=%d)", mtype, rstat)
	}
	if err := r.skipAuth(); err != nil {
		return false, err
	}
	astat, err := r.readUint32()
	if err != nil || astat != acceptSuccess {
		return false, fmt.Errorf("rpc call failed (acceptStat=%d err=%v)", astat, err)
	}
	return r.readBool()
}

// Helper kept referenced for potential explicit port encoding checks.
func _() { _ = binary.BigEndian }
