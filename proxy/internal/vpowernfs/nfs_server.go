package vpowernfs

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	nfsPortDefault   = 2049
	mountPortDefault = 20048
	portmapPort      = 111
)

// NFSv3 procedure numbers (RFC 1813)
const (
	nfsProcNull        uint32 = 0
	nfsProcGetattr     uint32 = 1
	nfsProcSetattr     uint32 = 2
	nfsProcLookup      uint32 = 3
	nfsProcAccess      uint32 = 4
	nfsProcReadlink    uint32 = 5
	nfsProcRead        uint32 = 6
	nfsProcWrite       uint32 = 7
	nfsProcCreate      uint32 = 8
	nfsProcMkdir       uint32 = 9
	nfsProcSymlink     uint32 = 10
	nfsProcRemove      uint32 = 12
	nfsProcRmdir       uint32 = 13
	nfsProcRename      uint32 = 14
	nfsProcReaddir     uint32 = 16
	nfsProcReaddirPlus uint32 = 17
	nfsProcFsstat      uint32 = 18
	nfsProcFsinfo      uint32 = 19
	nfsProcPathconf    uint32 = 20
	nfsProcCommit      uint32 = 21
)

// NFSv3 status codes
const (
	nfs3OK          uint32 = 0
	nfs3ErrNoEnt    uint32 = 2
	nfs3ErrIO       uint32 = 5
	nfs3ErrAcces    uint32 = 13
	nfs3ErrExist    uint32 = 17
	nfs3ErrNotDir   uint32 = 20
	nfs3ErrIsDir    uint32 = 21
	nfs3ErrInval    uint32 = 22
	nfs3ErrNotEmpty uint32 = 66
	nfs3ErrStale    uint32 = 70
	nfs3ErrNotSupp  uint32 = 10004
)

// File types
const (
	nf3Reg uint32 = 1
	nf3Dir uint32 = 2
)

// Mount v3 procedures (RFC 1813 Appendix I)
const (
	mntProcNull uint32 = 0
	mntProcMnt  uint32 = 1
	mntProcDump uint32 = 2
	mntProcUmnt uint32 = 3
	mntProcUAll uint32 = 4
	mntProcExp  uint32 = 5
)

// ServerConfig configures ports for vPower NFSv3 + MOUNTv3 + Portmap.
type ServerConfig struct {
	PortmapAddr string // default "0.0.0.0:111"; empty skips built-in portmap
	MountAddr   string // default "0.0.0.0:20048"
	NFSAddr     string // default "0.0.0.0:2049"
	AdvertiseIP string // optional IP used by RPCBIND v3 GETADDR
}

// Server hosts multiple dynamic VirtualExport instances over a shared NFSv3 + MOUNTv3 port.
type Server struct {
	mu           sync.RWMutex
	nextExportID uint64
	exportsByID  map[uint64]*VirtualExport
	exportsByPth map[string]*VirtualExport

	nfsLn      net.Listener
	mntTCPLn   net.Listener
	mntUDPPc   net.PacketConn
	pmapTCPLn  net.Listener
	pmapUDPPc  net.PacketConn
	usingSysPM bool

	NFSPort   int
	MountPort int
}

func StartServer(cfg ServerConfig) (*Server, error) {
	if cfg.MountAddr == "" {
		cfg.MountAddr = fmt.Sprintf("0.0.0.0:%d", mountPortDefault)
	}
	if cfg.NFSAddr == "" {
		cfg.NFSAddr = fmt.Sprintf("0.0.0.0:%d", nfsPortDefault)
	}

	nfsLn, err := net.Listen("tcp", cfg.NFSAddr)
	if err != nil {
		return nil, fmt.Errorf("listen NFSv3 on %s: %w", cfg.NFSAddr, err)
	}
	mntTCPLn, err := net.Listen("tcp", cfg.MountAddr)
	if err != nil {
		_ = nfsLn.Close()
		return nil, fmt.Errorf("listen MOUNTv3 TCP on %s: %w", cfg.MountAddr, err)
	}
	mntPort := mntTCPLn.Addr().(*net.TCPAddr).Port
	mntUDPHost, _, _ := net.SplitHostPort(cfg.MountAddr)
	mntUDPPc, err := net.ListenPacket("udp", net.JoinHostPort(mntUDPHost, fmt.Sprintf("%d", mntPort)))
	if err != nil {
		_ = mntTCPLn.Close()
		_ = nfsLn.Close()
		return nil, fmt.Errorf("listen MOUNTv3 UDP on %d: %w", mntPort, err)
	}

	s := &Server{
		nextExportID: 1,
		exportsByID:  make(map[uint64]*VirtualExport),
		exportsByPth: make(map[string]*VirtualExport),
		nfsLn:        nfsLn,
		mntTCPLn:     mntTCPLn,
		mntUDPPc:     mntUDPPc,
		NFSPort:      nfsLn.Addr().(*net.TCPAddr).Port,
		MountPort:    mntPort,
	}

	pmapReg := &portmapRegistry{
		nfsPort:   uint32(s.NFSPort),
		mountPort: uint32(s.MountPort),
		uaddrIP:   cfg.AdvertiseIP,
	}

	if cfg.PortmapAddr != "" {
		pmTCP, tcpErr := net.Listen("tcp", cfg.PortmapAddr)
		pmUDP, udpErr := net.ListenPacket("udp", cfg.PortmapAddr)
		if tcpErr == nil && udpErr == nil {
			s.pmapTCPLn = pmTCP
			s.pmapUDPPc = pmUDP
			go func() { _ = serveRPCTCP(pmTCP, pmapReg.dispatch) }()
			go func() { _ = serveRPCUDP(pmUDP, pmapReg.dispatch) }()
		} else {
			if tcpErr == nil {
				_ = pmTCP.Close()
			}
			if udpErr == nil {
				_ = pmUDP.Close()
			}
			// Port 111 is likely owned by OS rpcbind; register our MOUNT/NFS ports with it.
			if regErr := registerWithSystemRpcbind(uint32(s.MountPort), uint32(s.NFSPort)); regErr != nil {
				_ = s.Close()
				return nil, fmt.Errorf("port 111 busy and rpcbind registration failed (%v): %w", tcpErr, regErr)
			}
			s.usingSysPM = true
		}
	}

	go func() { _ = serveRPCTCP(s.nfsLn, s.dispatchNFS) }()
	go func() { _ = serveRPCTCP(s.mntTCPLn, s.dispatchMount) }()
	go func() { _ = serveRPCUDP(s.mntUDPPc, s.dispatchMount) }()
	return s, nil
}

func (s *Server) PortmapDispatch(call rpcCall, addr net.Addr) []byte {
	return (&portmapRegistry{nfsPort: uint32(s.NFSPort), mountPort: uint32(s.MountPort)}).dispatch(call, addr)
}

func (s *Server) AddExport(spec ExportSpec) (*VirtualExport, error) {
	s.mu.Lock()
	expID := s.nextExportID
	s.nextExportID++
	s.mu.Unlock()

	exp, err := NewVirtualExport(expID, spec)
	if err != nil {
		return nil, err
	}

	s.mu.Lock()
	if old, exists := s.exportsByPth[exp.exportPath]; exists {
		delete(s.exportsByID, old.id)
		go old.Close()
	}
	s.exportsByID[exp.id] = exp
	s.exportsByPth[exp.exportPath] = exp
	s.mu.Unlock()
	return exp, nil
}

func (s *Server) RemoveExport(exportPath string) bool {
	p := normalizeExportPath(exportPath)
	s.mu.Lock()
	exp, ok := s.exportsByPth[p]
	if ok {
		delete(s.exportsByPth, p)
		delete(s.exportsByID, exp.id)
	}
	s.mu.Unlock()
	if ok {
		exp.Close()
	}
	return ok
}

func (s *Server) Close() error {
	if s.nfsLn != nil {
		_ = s.nfsLn.Close()
	}
	if s.mntTCPLn != nil {
		_ = s.mntTCPLn.Close()
	}
	if s.mntUDPPc != nil {
		_ = s.mntUDPPc.Close()
	}
	if s.pmapTCPLn != nil {
		_ = s.pmapTCPLn.Close()
	}
	if s.pmapUDPPc != nil {
		_ = s.pmapUDPPc.Close()
	}
	if s.usingSysPM {
		unregisterFromSystemRpcbind()
	}

	s.mu.Lock()
	exps := make([]*VirtualExport, 0, len(s.exportsByID))
	for _, e := range s.exportsByID {
		exps = append(exps, e)
	}
	s.exportsByID = make(map[uint64]*VirtualExport)
	s.exportsByPth = make(map[string]*VirtualExport)
	s.mu.Unlock()

	for _, e := range exps {
		e.Close()
	}
	return nil
}

func (s *Server) RunUntilContextDone(ctx context.Context) {
	<-ctx.Done()
	_ = s.Close()
}

// --- FileHandle helpers: 16 bytes [exportID uint64][nodeID uint64] ---

func encodeFH(exportID, nodeID uint64) []byte {
	var b [16]byte
	binary.BigEndian.PutUint64(b[0:8], exportID)
	binary.BigEndian.PutUint64(b[8:16], nodeID)
	return b[:]
}

func (s *Server) resolveFH(fh []byte) (*VirtualExport, *fsNode, bool) {
	if len(fh) != 16 {
		return nil, nil, false
	}
	expID := binary.BigEndian.Uint64(fh[0:8])
	nodeID := binary.BigEndian.Uint64(fh[8:16])

	s.mu.RLock()
	exp := s.exportsByID[expID]
	s.mu.RUnlock()
	if exp == nil {
		return nil, nil, false
	}

	exp.mu.Lock()
	n := exp.byID[nodeID]
	exp.mu.Unlock()
	if n == nil {
		return exp, nil, false
	}
	return exp, n, true
}

// --- MOUNT v1/v3 Dispatcher ---

func (s *Server) dispatchMount(call rpcCall, _ net.Addr) []byte {
	if call.Prog != progMount {
		return buildRPCReply(call.XID, acceptProgUnavail, nil)
	}
	if call.Vers != 1 && call.Vers != 3 {
		return buildRPCProgMismatch(call.XID, 1, 3)
	}

	switch call.Proc {
	case mntProcNull:
		return buildRPCReply(call.XID, acceptSuccess, nil)

	case mntProcMnt:
		dirPath, err := call.Body.readString()
		if err != nil {
			return buildRPCReply(call.XID, acceptGarbageArgs, nil)
		}
		norm := normalizeExportPath(dirPath)
		s.mu.RLock()
		exp := s.exportsByPth[norm]
		s.mu.RUnlock()

		var w xdrWriter
		if exp == nil {
			w.writeUint32(nfs3ErrAcces)
			return buildRPCReply(call.XID, acceptSuccess, w.bytes())
		}
		fh := encodeFH(exp.id, 1)
		w.writeUint32(0) // MNT3_OK
		if call.Vers == 1 {
			var fh1 [32]byte
			copy(fh1[:], fh)
			w.buf.Write(fh1[:])
		} else {
			w.writeOpaque(fh)
			w.writeUint32(2) // 2 auth flavors
			w.writeUint32(authNull)
			w.writeUint32(authUnix)
		}
		return buildRPCReply(call.XID, acceptSuccess, w.bytes())

	case mntProcDump:
		var w xdrWriter
		w.writeBool(false)
		return buildRPCReply(call.XID, acceptSuccess, w.bytes())

	case mntProcUmnt, mntProcUAll:
		return buildRPCReply(call.XID, acceptSuccess, nil)

	case mntProcExp:
		s.mu.RLock()
		paths := make([]string, 0, len(s.exportsByPth))
		for p := range s.exportsByPth {
			paths = append(paths, p)
		}
		s.mu.RUnlock()
		sort.Strings(paths)
		var w xdrWriter
		for _, p := range paths {
			w.writeBool(true)
			w.writeString(p)
			w.writeBool(false) // empty groups list => everyone
		}
		w.writeBool(false)
		return buildRPCReply(call.XID, acceptSuccess, w.bytes())

	default:
		return buildRPCReply(call.XID, acceptProcUnavail, nil)
	}
}

// --- NFSv3 Dispatcher ---

func (s *Server) dispatchNFS(call rpcCall, _ net.Addr) []byte {
	if call.Prog != progNFS {
		return buildRPCReply(call.XID, acceptProgUnavail, nil)
	}
	if call.Vers != 3 {
		return buildRPCProgMismatch(call.XID, 3, 3)
	}

	switch call.Proc {
	case nfsProcNull:
		return buildRPCReply(call.XID, acceptSuccess, nil)
	case nfsProcGetattr:
		return s.nfsGetattr(call)
	case nfsProcSetattr:
		return s.nfsSetattr(call)
	case nfsProcLookup:
		return s.nfsLookup(call)
	case nfsProcAccess:
		return s.nfsAccess(call)
	case nfsProcReadlink:
		return s.nfsNotSupp(call)
	case nfsProcRead:
		return s.nfsRead(call)
	case nfsProcWrite:
		return s.nfsWrite(call)
	case nfsProcCreate:
		return s.nfsCreate(call)
	case nfsProcMkdir:
		return s.nfsMkdir(call)
	case nfsProcSymlink:
		return s.nfsNotSupp(call)
	case nfsProcRemove:
		return s.nfsRemove(call, false)
	case nfsProcRmdir:
		return s.nfsRemove(call, true)
	case nfsProcRename:
		return s.nfsRename(call)
	case nfsProcReaddir:
		return s.nfsReaddir(call, false)
	case nfsProcReaddirPlus:
		return s.nfsReaddir(call, true)
	case nfsProcFsstat:
		return s.nfsFsstat(call)
	case nfsProcFsinfo:
		return s.nfsFsinfo(call)
	case nfsProcPathconf:
		return s.nfsPathconf(call)
	case nfsProcCommit:
		return s.nfsCommit(call)
	default:
		return buildRPCReply(call.XID, acceptProcUnavail, nil)
	}
}

func (s *Server) nfsNotSupp(call rpcCall) []byte {
	var w xdrWriter
	w.writeUint32(nfs3ErrNotSupp)
	w.writeBool(false)
	return buildRPCReply(call.XID, acceptSuccess, w.bytes())
}

func nodeStat(exp *VirtualExport, n *fsNode) (isDir bool, mode uint32, size uint64, mtime time.Time, ok bool) {
	if n.disk != nil {
		sz, mt := n.disk.Info()
		return false, 0o644, uint64(sz), mt, true
	}
	hp := exp.hostPath(n.rel)
	st, err := os.Stat(hp)
	if err != nil {
		return false, 0, 0, time.Time{}, false
	}
	mode = uint32(st.Mode().Perm())
	if mode == 0 {
		if st.IsDir() {
			mode = 0o755
		} else {
			mode = 0o644
		}
	}
	return st.IsDir(), mode, uint64(st.Size()), st.ModTime(), true
}

func writeFattr3(w *xdrWriter, exp *VirtualExport, n *fsNode) bool {
	isDir, mode, size, mtime, ok := nodeStat(exp, n)
	if !ok {
		return false
	}
	if isDir {
		w.writeUint32(nf3Dir)
		w.writeUint32(mode | 0o755)
		w.writeUint32(2)
	} else {
		w.writeUint32(nf3Reg)
		w.writeUint32(mode | 0o644)
		w.writeUint32(1)
	}
	w.writeUint32(0) // uid root
	w.writeUint32(0) // gid root
	w.writeUint64(size)
	w.writeUint64((size + 4095) &^ 4095) // used
	w.writeUint32(0)                    // rdev spec1
	w.writeUint32(0)                    // rdev spec2
	w.writeUint64(exp.id)               // fsid
	w.writeUint64(n.id)                 // fileid

	sec := uint32(max(mtime.Unix(), 0))
	nsec := uint32(max(mtime.Nanosecond(), 0))
	for i := 0; i < 3; i++ { // atime, mtime, ctime
		w.writeUint32(sec)
		w.writeUint32(nsec)
	}
	return true
}

func writePostOpAttr(w *xdrWriter, exp *VirtualExport, n *fsNode) {
	if exp == nil || n == nil {
		w.writeBool(false)
		return
	}
	var tmp xdrWriter
	if !writeFattr3(&tmp, exp, n) {
		w.writeBool(false)
		return
	}
	w.writeBool(true)
	w.buf.Write(tmp.bytes())
}

func writeWccData(w *xdrWriter, exp *VirtualExport, n *fsNode) {
	w.writeBool(false) // pre_op_attr
	writePostOpAttr(w, exp, n)
}

func mapErrno(err error) uint32 {
	if err == nil {
		return nfs3OK
	}
	switch {
	case errors.Is(err, os.ErrNotExist):
		return nfs3ErrNoEnt
	case errors.Is(err, os.ErrExist):
		return nfs3ErrExist
	case errors.Is(err, os.ErrPermission):
		return nfs3ErrAcces
	default:
		msg := strings.ToLower(err.Error())
		if strings.Contains(msg, "not empty") {
			return nfs3ErrNotEmpty
		}
		return nfs3ErrIO
	}
}

func safeChildRel(parentRel, name string) (string, bool) {
	if name == "" || name == "." || name == ".." || strings.ContainsAny(name, `/\`) {
		return "", false
	}
	if parentRel == "" {
		return name, true
	}
	return parentRel + "/" + name, true
}

type sattr3 struct {
	hasMode bool
	mode    uint32
	hasSize bool
	size    uint64
}

func readSattr3(r *xdrReader) (sattr3, error) {
	var sa sattr3
	var err error
	if sa.hasMode, err = r.readBool(); err != nil {
		return sa, err
	}
	if sa.hasMode {
		if sa.mode, err = r.readUint32(); err != nil {
			return sa, err
		}
	}
	for i := 0; i < 2; i++ { // uid, gid
		has, err := r.readBool()
		if err != nil {
			return sa, err
		}
		if has {
			if _, err := r.readUint32(); err != nil {
				return sa, err
			}
		}
	}
	if sa.hasSize, err = r.readBool(); err != nil {
		return sa, err
	}
	if sa.hasSize {
		if sa.size, err = r.readUint64(); err != nil {
			return sa, err
		}
	}
	for i := 0; i < 2; i++ { // atime, mtime (set_how enum: 0=DONT_CHANGE,1=SERVER,2=CLIENT)
		how, err := r.readUint32()
		if err != nil {
			return sa, err
		}
		if how == 2 {
			if _, err := r.readUint32(); err != nil {
				return sa, err
			}
			if _, err := r.readUint32(); err != nil {
				return sa, err
			}
		}
	}
	return sa, nil
}

func (s *Server) nfsGetattr(call rpcCall) []byte {
	fh, err := call.Body.readOpaque()
	if err != nil {
		return buildRPCReply(call.XID, acceptGarbageArgs, nil)
	}
	exp, n, ok := s.resolveFH(fh)
	var w xdrWriter
	if !ok {
		w.writeUint32(nfs3ErrStale)
		return buildRPCReply(call.XID, acceptSuccess, w.bytes())
	}
	var attr xdrWriter
	if !writeFattr3(&attr, exp, n) {
		w.writeUint32(nfs3ErrNoEnt)
		return buildRPCReply(call.XID, acceptSuccess, w.bytes())
	}
	w.writeUint32(nfs3OK)
	w.buf.Write(attr.bytes())
	return buildRPCReply(call.XID, acceptSuccess, w.bytes())
}

func (s *Server) nfsSetattr(call rpcCall) []byte {
	fh, err := call.Body.readOpaque()
	if err != nil {
		return buildRPCReply(call.XID, acceptGarbageArgs, nil)
	}
	sa, err := readSattr3(call.Body)
	if err != nil {
		return buildRPCReply(call.XID, acceptGarbageArgs, nil)
	}
	if hasGuard, err := call.Body.readBool(); err == nil && hasGuard {
		_, _ = call.Body.readUint32()
		_, _ = call.Body.readUint32()
	}

	exp, n, ok := s.resolveFH(fh)
	var w xdrWriter
	if !ok {
		w.writeUint32(nfs3ErrStale)
		writeWccData(&w, nil, nil)
		return buildRPCReply(call.XID, acceptSuccess, w.bytes())
	}

	if n.disk != nil {
		if sa.hasSize {
			n.disk.SetSize(int64(sa.size))
		}
		w.writeUint32(nfs3OK)
		writeWccData(&w, exp, n)
		return buildRPCReply(call.XID, acceptSuccess, w.bytes())
	}

	hp := exp.hostPath(n.rel)
	if sa.hasSize {
		if err := os.Truncate(hp, int64(sa.size)); err != nil {
			w.writeUint32(mapErrno(err))
			writeWccData(&w, exp, n)
			return buildRPCReply(call.XID, acceptSuccess, w.bytes())
		}
	}
	if sa.hasMode {
		_ = os.Chmod(hp, os.FileMode(sa.mode&0o777))
	}
	w.writeUint32(nfs3OK)
	writeWccData(&w, exp, n)
	return buildRPCReply(call.XID, acceptSuccess, w.bytes())
}

func (s *Server) nfsLookup(call rpcCall) []byte {
	fh, err1 := call.Body.readOpaque()
	name, err2 := call.Body.readString()
	if err1 != nil || err2 != nil {
		return buildRPCReply(call.XID, acceptGarbageArgs, nil)
	}
	exp, dir, ok := s.resolveFH(fh)
	var w xdrWriter
	if !ok {
		w.writeUint32(nfs3ErrStale)
		writePostOpAttr(&w, nil, nil)
		return buildRPCReply(call.XID, acceptSuccess, w.bytes())
	}

	var childRel string
	switch name {
	case ".":
		childRel = dir.rel
	case "..":
		if dir.rel == "" || !strings.Contains(dir.rel, "/") {
			childRel = ""
		} else {
			childRel = filepath.ToSlash(filepath.Dir(dir.rel))
		}
	default:
		var valid bool
		childRel, valid = safeChildRel(dir.rel, name)
		if !valid {
			w.writeUint32(nfs3ErrNoEnt)
			writePostOpAttr(&w, exp, dir)
			return buildRPCReply(call.XID, acceptSuccess, w.bytes())
		}
	}

	exp.mu.Lock()
	child := exp.byRel[childRel]
	if child == nil {
		if _, err := os.Stat(exp.hostPath(childRel)); err == nil {
			child = exp.getOrCreateNodeLocked(childRel)
		}
	}
	exp.mu.Unlock()

	if child == nil {
		w.writeUint32(nfs3ErrNoEnt)
		writePostOpAttr(&w, exp, dir)
		return buildRPCReply(call.XID, acceptSuccess, w.bytes())
	}
	w.writeUint32(nfs3OK)
	w.writeOpaque(encodeFH(exp.id, child.id))
	writePostOpAttr(&w, exp, child)
	writePostOpAttr(&w, exp, dir)
	return buildRPCReply(call.XID, acceptSuccess, w.bytes())
}

func (s *Server) nfsAccess(call rpcCall) []byte {
	fh, err1 := call.Body.readOpaque()
	accessBits, err2 := call.Body.readUint32()
	if err1 != nil || err2 != nil {
		return buildRPCReply(call.XID, acceptGarbageArgs, nil)
	}
	exp, n, ok := s.resolveFH(fh)
	var w xdrWriter
	if !ok {
		w.writeUint32(nfs3ErrStale)
		writePostOpAttr(&w, nil, nil)
		return buildRPCReply(call.XID, acceptSuccess, w.bytes())
	}
	w.writeUint32(nfs3OK)
	writePostOpAttr(&w, exp, n)
	w.writeUint32(accessBits)
	return buildRPCReply(call.XID, acceptSuccess, w.bytes())
}

func (s *Server) nfsRead(call rpcCall) []byte {
	fh, err1 := call.Body.readOpaque()
	offset, err2 := call.Body.readUint64()
	count, err3 := call.Body.readUint32()
	if err1 != nil || err2 != nil || err3 != nil {
		return buildRPCReply(call.XID, acceptGarbageArgs, nil)
	}
	if count > 4*1024*1024 {
		count = 4 * 1024 * 1024
	}
	exp, n, ok := s.resolveFH(fh)
	var w xdrWriter
	if !ok {
		w.writeUint32(nfs3ErrStale)
		writePostOpAttr(&w, nil, nil)
		return buildRPCReply(call.XID, acceptSuccess, w.bytes())
	}

	var data []byte
	var eof bool
	if n.disk != nil {
		var rErr error
		data, eof, rErr = n.disk.ReadAt(int64(offset), count)
		if rErr != nil {
			w.writeUint32(nfs3ErrIO)
			writePostOpAttr(&w, exp, n)
			return buildRPCReply(call.XID, acceptSuccess, w.bytes())
		}
	} else {
		f, err := os.Open(exp.hostPath(n.rel))
		if err != nil {
			w.writeUint32(mapErrno(err))
			writePostOpAttr(&w, exp, n)
			return buildRPCReply(call.XID, acceptSuccess, w.bytes())
		}
		st, _ := f.Stat()
		buf := make([]byte, count)
		rn, rErr := f.ReadAt(buf, int64(offset))
		_ = f.Close()
		if rn > 0 {
			data = buf[:rn]
		}
		if st != nil && int64(offset)+int64(rn) >= st.Size() {
			eof = true
		} else if rErr != nil {
			eof = true
		}
	}

	w.writeUint32(nfs3OK)
	writePostOpAttr(&w, exp, n)
	w.writeUint32(uint32(len(data)))
	w.writeBool(eof)
	w.writeOpaque(data)
	return buildRPCReply(call.XID, acceptSuccess, w.bytes())
}

func (s *Server) nfsWrite(call rpcCall) []byte {
	fh, err1 := call.Body.readOpaque()
	offset, err2 := call.Body.readUint64()
	count, err3 := call.Body.readUint32()
	_, err4 := call.Body.readUint32() // stable_how
	data, err5 := call.Body.readOpaque()
	if err1 != nil || err2 != nil || err3 != nil || err4 != nil || err5 != nil {
		return buildRPCReply(call.XID, acceptGarbageArgs, nil)
	}
	if uint32(len(data)) > count {
		data = data[:count]
	}

	exp, n, ok := s.resolveFH(fh)
	var w xdrWriter
	if !ok {
		w.writeUint32(nfs3ErrStale)
		writeWccData(&w, nil, nil)
		return buildRPCReply(call.XID, acceptSuccess, w.bytes())
	}

	if n.disk != nil {
		if err := n.disk.WriteAt(int64(offset), data); err != nil {
			w.writeUint32(nfs3ErrIO)
			writeWccData(&w, exp, n)
			return buildRPCReply(call.XID, acceptSuccess, w.bytes())
		}
	} else {
		f, err := os.OpenFile(exp.hostPath(n.rel), os.O_RDWR|os.O_CREATE, 0o644)
		if err != nil {
			w.writeUint32(mapErrno(err))
			writeWccData(&w, exp, n)
			return buildRPCReply(call.XID, acceptSuccess, w.bytes())
		}
		_, wErr := f.WriteAt(data, int64(offset))
		_ = f.Close()
		if wErr != nil {
			w.writeUint32(mapErrno(wErr))
			writeWccData(&w, exp, n)
			return buildRPCReply(call.XID, acceptSuccess, w.bytes())
		}
	}

	w.writeUint32(nfs3OK)
	writeWccData(&w, exp, n)
	w.writeUint32(uint32(len(data)))
	w.writeUint32(2) // FILE_SYNC
	var verf [8]byte
	binary.BigEndian.PutUint64(verf[:], exp.id)
	w.buf.Write(verf[:])
	return buildRPCReply(call.XID, acceptSuccess, w.bytes())
}

func (s *Server) nfsCreate(call rpcCall) []byte {
	fh, err1 := call.Body.readOpaque()
	name, err2 := call.Body.readString()
	how, err3 := call.Body.readUint32()
	if err1 != nil || err2 != nil || err3 != nil {
		return buildRPCReply(call.XID, acceptGarbageArgs, nil)
	}
	var sa sattr3
	if how == 2 { // EXCLUSIVE
		for i := 0; i < 2; i++ {
			if _, err := call.Body.readUint32(); err != nil {
				return buildRPCReply(call.XID, acceptGarbageArgs, nil)
			}
		}
	} else {
		var err error
		if sa, err = readSattr3(call.Body); err != nil {
			return buildRPCReply(call.XID, acceptGarbageArgs, nil)
		}
	}

	exp, dir, ok := s.resolveFH(fh)
	var w xdrWriter
	if !ok {
		w.writeUint32(nfs3ErrStale)
		writeWccData(&w, nil, nil)
		return buildRPCReply(call.XID, acceptSuccess, w.bytes())
	}
	childRel, valid := safeChildRel(dir.rel, name)
	if !valid {
		w.writeUint32(nfs3ErrInval)
		writeWccData(&w, exp, dir)
		return buildRPCReply(call.XID, acceptSuccess, w.bytes())
	}
	hp := exp.hostPath(childRel)
	flags := os.O_CREATE | os.O_RDWR
	if how == 1 || how == 2 {
		flags |= os.O_EXCL
	} else {
		flags |= os.O_TRUNC
	}
	mode := os.FileMode(0o644)
	if sa.hasMode && sa.mode != 0 {
		mode = os.FileMode(sa.mode & 0o777)
	}
	f, err := os.OpenFile(hp, flags, mode)
	if err != nil {
		w.writeUint32(mapErrno(err))
		writeWccData(&w, exp, dir)
		return buildRPCReply(call.XID, acceptSuccess, w.bytes())
	}
	_ = f.Close()

	exp.mu.Lock()
	child := exp.getOrCreateNodeLocked(childRel)
	exp.mu.Unlock()

	w.writeUint32(nfs3OK)
	w.writeBool(true)
	w.writeOpaque(encodeFH(exp.id, child.id))
	writePostOpAttr(&w, exp, child)
	writeWccData(&w, exp, dir)
	return buildRPCReply(call.XID, acceptSuccess, w.bytes())
}

func (s *Server) nfsMkdir(call rpcCall) []byte {
	fh, err1 := call.Body.readOpaque()
	name, err2 := call.Body.readString()
	sa, err3 := readSattr3(call.Body)
	if err1 != nil || err2 != nil || err3 != nil {
		return buildRPCReply(call.XID, acceptGarbageArgs, nil)
	}
	exp, dir, ok := s.resolveFH(fh)
	var w xdrWriter
	if !ok {
		w.writeUint32(nfs3ErrStale)
		writeWccData(&w, nil, nil)
		return buildRPCReply(call.XID, acceptSuccess, w.bytes())
	}
	childRel, valid := safeChildRel(dir.rel, name)
	if !valid {
		w.writeUint32(nfs3ErrInval)
		writeWccData(&w, exp, dir)
		return buildRPCReply(call.XID, acceptSuccess, w.bytes())
	}
	mode := os.FileMode(0o755)
	if sa.hasMode && sa.mode != 0 {
		mode = os.FileMode(sa.mode & 0o777)
	}
	if err := os.Mkdir(exp.hostPath(childRel), mode); err != nil {
		w.writeUint32(mapErrno(err))
		writeWccData(&w, exp, dir)
		return buildRPCReply(call.XID, acceptSuccess, w.bytes())
	}
	exp.mu.Lock()
	child := exp.getOrCreateNodeLocked(childRel)
	exp.mu.Unlock()

	w.writeUint32(nfs3OK)
	w.writeBool(true)
	w.writeOpaque(encodeFH(exp.id, child.id))
	writePostOpAttr(&w, exp, child)
	writeWccData(&w, exp, dir)
	return buildRPCReply(call.XID, acceptSuccess, w.bytes())
}

func (s *Server) nfsRemove(call rpcCall, isDir bool) []byte {
	fh, err1 := call.Body.readOpaque()
	name, err2 := call.Body.readString()
	if err1 != nil || err2 != nil {
		return buildRPCReply(call.XID, acceptGarbageArgs, nil)
	}
	exp, dir, ok := s.resolveFH(fh)
	var w xdrWriter
	if !ok {
		w.writeUint32(nfs3ErrStale)
		writeWccData(&w, nil, nil)
		return buildRPCReply(call.XID, acceptSuccess, w.bytes())
	}
	childRel, valid := safeChildRel(dir.rel, name)
	if !valid {
		w.writeUint32(nfs3ErrInval)
		writeWccData(&w, exp, dir)
		return buildRPCReply(call.XID, acceptSuccess, w.bytes())
	}
	hp := exp.hostPath(childRel)
	st, err := os.Stat(hp)
	if err != nil {
		w.writeUint32(mapErrno(err))
		writeWccData(&w, exp, dir)
		return buildRPCReply(call.XID, acceptSuccess, w.bytes())
	}
	if isDir && !st.IsDir() {
		w.writeUint32(nfs3ErrNotDir)
		writeWccData(&w, exp, dir)
		return buildRPCReply(call.XID, acceptSuccess, w.bytes())
	}
	if !isDir && st.IsDir() {
		w.writeUint32(nfs3ErrIsDir)
		writeWccData(&w, exp, dir)
		return buildRPCReply(call.XID, acceptSuccess, w.bytes())
	}
	if err := os.Remove(hp); err != nil {
		w.writeUint32(mapErrno(err))
		writeWccData(&w, exp, dir)
		return buildRPCReply(call.XID, acceptSuccess, w.bytes())
	}
	exp.mu.Lock()
	if n, ok := exp.byRel[childRel]; ok {
		delete(exp.byRel, childRel)
		delete(exp.byID, n.id)
	}
	exp.mu.Unlock()

	w.writeUint32(nfs3OK)
	writeWccData(&w, exp, dir)
	return buildRPCReply(call.XID, acceptSuccess, w.bytes())
}

func (s *Server) nfsRename(call rpcCall) []byte {
	fromFH, err1 := call.Body.readOpaque()
	fromName, err2 := call.Body.readString()
	toFH, err3 := call.Body.readOpaque()
	toName, err4 := call.Body.readString()
	if err1 != nil || err2 != nil || err3 != nil || err4 != nil {
		return buildRPCReply(call.XID, acceptGarbageArgs, nil)
	}
	exp, fromDir, ok1 := s.resolveFH(fromFH)
	exp2, toDir, ok2 := s.resolveFH(toFH)
	var w xdrWriter
	if !ok1 || !ok2 || exp.id != exp2.id {
		w.writeUint32(nfs3ErrStale)
		writeWccData(&w, nil, nil)
		writeWccData(&w, nil, nil)
		return buildRPCReply(call.XID, acceptSuccess, w.bytes())
	}
	fromRel, v1 := safeChildRel(fromDir.rel, fromName)
	toRel, v2 := safeChildRel(toDir.rel, toName)
	if !v1 || !v2 {
		w.writeUint32(nfs3ErrInval)
		writeWccData(&w, exp, fromDir)
		writeWccData(&w, exp, toDir)
		return buildRPCReply(call.XID, acceptSuccess, w.bytes())
	}
	if err := os.Rename(exp.hostPath(fromRel), exp.hostPath(toRel)); err != nil {
		w.writeUint32(mapErrno(err))
		writeWccData(&w, exp, fromDir)
		writeWccData(&w, exp, toDir)
		return buildRPCReply(call.XID, acceptSuccess, w.bytes())
	}
	exp.mu.Lock()
	if prevDest, exists := exp.byRel[toRel]; exists {
		delete(exp.byID, prevDest.id)
		delete(exp.byRel, toRel)
	}
	if n, exists := exp.byRel[fromRel]; exists {
		delete(exp.byRel, fromRel)
		n.rel = toRel
		exp.byRel[toRel] = n
	}
	exp.mu.Unlock()

	w.writeUint32(nfs3OK)
	writeWccData(&w, exp, fromDir)
	writeWccData(&w, exp, toDir)
	return buildRPCReply(call.XID, acceptSuccess, w.bytes())
}

func (s *Server) nfsReaddir(call rpcCall, plus bool) []byte {
	fh, err1 := call.Body.readOpaque()
	cookie, err2 := call.Body.readUint64()
	_, err3 := call.Body.readUint64() // cookieverf
	if plus {
		_, _ = call.Body.readUint32() // dircount
	}
	maxCount, err4 := call.Body.readUint32()
	if err1 != nil || err2 != nil || err3 != nil || err4 != nil {
		return buildRPCReply(call.XID, acceptGarbageArgs, nil)
	}
	if maxCount == 0 || maxCount > 1024*1024 {
		maxCount = 64 * 1024
	}
	exp, dir, ok := s.resolveFH(fh)
	var w xdrWriter
	if !ok {
		w.writeUint32(nfs3ErrStale)
		writePostOpAttr(&w, nil, nil)
		return buildRPCReply(call.XID, acceptSuccess, w.bytes())
	}

	dirEntries, err := os.ReadDir(exp.hostPath(dir.rel))
	if err != nil {
		w.writeUint32(mapErrno(err))
		writePostOpAttr(&w, exp, dir)
		return buildRPCReply(call.XID, acceptSuccess, w.bytes())
	}

	type rdItem struct {
		name string
		node *fsNode
	}
	var items []rdItem
	exp.mu.Lock()
	var parentNode *fsNode
	if dir.rel == "" {
		parentNode = dir
	} else if !strings.Contains(dir.rel, "/") {
		parentNode = exp.byRel[""]
	} else {
		parentNode = exp.getOrCreateNodeLocked(filepath.ToSlash(filepath.Dir(dir.rel)))
	}
	items = append(items, rdItem{".", dir}, rdItem{"..", parentNode})
	for _, de := range dirEntries {
		rel, valid := safeChildRel(dir.rel, de.Name())
		if !valid {
			continue
		}
		items = append(items, rdItem{de.Name(), exp.getOrCreateNodeLocked(rel)})
	}
	exp.mu.Unlock()

	w.writeUint32(nfs3OK)
	writePostOpAttr(&w, exp, dir)
	w.writeUint64(exp.id) // cookieverf

	start := int(cookie)
	if start < 0 {
		start = 0
	}
	eof := true
	approxBytes := 64
	for i := start; i < len(items); i++ {
		if approxBytes >= int(maxCount)-512 {
			eof = false
			break
		}
		it := items[i]
		w.writeBool(true)
		w.writeUint64(it.node.id)
		w.writeString(it.name)
		w.writeUint64(uint64(i + 1))
		if plus {
			writePostOpAttr(&w, exp, it.node)
			w.writeBool(true)
			w.writeOpaque(encodeFH(exp.id, it.node.id))
			approxBytes += 140 + len(it.name)
		} else {
			approxBytes += 28 + len(it.name)
		}
	}
	w.writeBool(false) // no more entries
	w.writeBool(eof)
	return buildRPCReply(call.XID, acceptSuccess, w.bytes())
}

func (s *Server) nfsFsstat(call rpcCall) []byte {
	fh, err := call.Body.readOpaque()
	if err != nil {
		return buildRPCReply(call.XID, acceptGarbageArgs, nil)
	}
	exp, n, ok := s.resolveFH(fh)
	var w xdrWriter
	if !ok {
		w.writeUint32(nfs3ErrStale)
		writePostOpAttr(&w, nil, nil)
		return buildRPCReply(call.XID, acceptSuccess, w.bytes())
	}
	total := uint64(max(exp.totalDiskB+64*1024*1024*1024, 100*1024*1024*1024))
	free := uint64(64 * 1024 * 1024 * 1024)
	w.writeUint32(nfs3OK)
	writePostOpAttr(&w, exp, n)
	w.writeUint64(total) // tbytes
	w.writeUint64(free)  // fbytes
	w.writeUint64(free)  // abytes
	w.writeUint64(1024)  // tfiles
	w.writeUint64(512)   // ffiles
	w.writeUint64(512)   // afiles
	w.writeUint32(0)     // invarsec
	return buildRPCReply(call.XID, acceptSuccess, w.bytes())
}

func (s *Server) nfsFsinfo(call rpcCall) []byte {
	fh, err := call.Body.readOpaque()
	if err != nil {
		return buildRPCReply(call.XID, acceptGarbageArgs, nil)
	}
	exp, n, ok := s.resolveFH(fh)
	var w xdrWriter
	if !ok {
		w.writeUint32(nfs3ErrStale)
		writePostOpAttr(&w, nil, nil)
		return buildRPCReply(call.XID, acceptSuccess, w.bytes())
	}
	w.writeUint32(nfs3OK)
	writePostOpAttr(&w, exp, n)
	w.writeUint32(1024 * 1024)       // rtmax
	w.writeUint32(256 * 1024)        // rtpref
	w.writeUint32(4096)              // rtmult
	w.writeUint32(1024 * 1024)       // wtmax
	w.writeUint32(256 * 1024)        // wtpref
	w.writeUint32(4096)              // wtmult
	w.writeUint32(64 * 1024)         // dtpref
	w.writeUint64(16 * 1024 * 1024 * 1024 * 1024) // maxfilesize (16 TiB)
	w.writeUint32(0)                 // time_delta sec
	w.writeUint32(1000000)           // time_delta nsec (1ms)
	w.writeUint32(0x1b)              // FSF3_LINK | FSF3_HOMOGENEOUS | FSF3_CANSETTIME
	return buildRPCReply(call.XID, acceptSuccess, w.bytes())
}

func (s *Server) nfsPathconf(call rpcCall) []byte {
	fh, err := call.Body.readOpaque()
	if err != nil {
		return buildRPCReply(call.XID, acceptGarbageArgs, nil)
	}
	exp, n, ok := s.resolveFH(fh)
	var w xdrWriter
	if !ok {
		w.writeUint32(nfs3ErrStale)
		writePostOpAttr(&w, nil, nil)
		return buildRPCReply(call.XID, acceptSuccess, w.bytes())
	}
	w.writeUint32(nfs3OK)
	writePostOpAttr(&w, exp, n)
	w.writeUint32(32)   // linkmax
	w.writeUint32(255)  // name_max
	w.writeBool(true)   // no_trunc
	w.writeBool(false)  // chown_restricted
	w.writeBool(false)  // case_insensitive
	w.writeBool(true)   // case_preserving
	return buildRPCReply(call.XID, acceptSuccess, w.bytes())
}

func (s *Server) nfsCommit(call rpcCall) []byte {
	fh, err1 := call.Body.readOpaque()
	_, err2 := call.Body.readUint64() // offset
	_, err3 := call.Body.readUint32() // count
	if err1 != nil || err2 != nil || err3 != nil {
		return buildRPCReply(call.XID, acceptGarbageArgs, nil)
	}
	exp, n, ok := s.resolveFH(fh)
	var w xdrWriter
	if !ok {
		w.writeUint32(nfs3ErrStale)
		writeWccData(&w, nil, nil)
		return buildRPCReply(call.XID, acceptSuccess, w.bytes())
	}
	w.writeUint32(nfs3OK)
	writeWccData(&w, exp, n)
	var verf [8]byte
	binary.BigEndian.PutUint64(verf[:], exp.id)
	w.buf.Write(verf[:])
	return buildRPCReply(call.XID, acceptSuccess, w.bytes())
}
