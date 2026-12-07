package repo

import (
	"bufio"
	"bytes"
	"container/list"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"sync"
	"time"
)

type extentLayer struct {
	offset       int64
	length       int64
	chunks       []ManifestChunkRef
	chunkOffsets []int64
}

// VirtualDisk provides lock-free-friendly, LRU-cached random-access ReadAt over any backed-up disk
// (both sequential FastCDC chunk streams and sparse CBT/EBS incremental extent chains) with zero full extraction.
type VirtualDisk struct {
	repo       *Repo
	diskFormat string
	size       int64
	layers     []extentLayer // ordered chronologically; later extents override earlier ones at overlapping offsets
	openPacks  map[string]*os.File

	mu      sync.Mutex
	lruList *list.List
	lruMap  map[string]*list.Element
	maxLRU  int
}

type cachedChunk struct {
	hash string
	data []byte
}

// DiskFormat returns the underlying backup disk format (e.g. raw-cbt, stream-vmdk, kvm-qcow2).
func (v *VirtualDisk) DiskFormat() string { return v.diskFormat }

// DetectBootFirmware inspects GPT partition table LBA 1..63 of a raw virtual disk for an EFI System Partition.
func (v *VirtualDisk) DetectBootFirmware() string {
	if v == nil || v.size < 4096 {
		return "bios"
	}
	var hdr [32768]byte
	n, _ := v.ReadAt(hdr[:], 0)
	if n < 1024 || string(hdr[512:520]) != "EFI PART" {
		return "bios"
	}
	// GPT EFI System Partition GUID C12A7328-F81F-11D2-BA4B-00A0C93EC93B (little-endian mixed bytes)
	espGUID := []byte{0x28, 0x73, 0x2a, 0xc1, 0x1f, 0xf8, 0xd2, 0x11, 0xba, 0x4b, 0x00, 0xa0, 0xc9, 0x3e, 0xc9, 0x3b}
	numEntries := int(binary.LittleEndian.Uint32(hdr[512+80 : 512+84]))
	entrySize := int(binary.LittleEndian.Uint32(hdr[512+84 : 512+88]))
	if entrySize < 128 || entrySize > 512 || numEntries <= 0 {
		return "bios"
	}
	for i := 0; i < numEntries; i++ {
		off := 1024 + i*entrySize
		if off+16 > n {
			break
		}
		if bytes.Equal(hdr[off:off+16], espGUID) {
			return "efi"
		}
	}
	return "bios"
}

// OpenVirtualDisk opens an instant random-access reader over backupID[diskIdx].
func (r *Repo) OpenVirtualDisk(backupID string, diskIdx int) (*VirtualDisk, error) {
	m, err := r.FindBackup(backupID)
	if err != nil {
		return nil, err
	}
	if diskIdx < 0 || diskIdx >= len(m.Disks) {
		return nil, fmt.Errorf("disk index %d out of range (0..%d)", diskIdx, len(m.Disks)-1)
	}

	var chain []BackupManifest
	if m.ParentBackupID != "" || len(m.Disks[diskIdx].Extents) > 0 {
		chain, err = r.ResolveChain(backupID)
		if err != nil {
			return nil, fmt.Errorf("resolve backup chain: %w", err)
		}
	} else {
		chain = []BackupManifest{m}
	}

	var layers []extentLayer
	var totalSize int64
	for _, step := range chain {
		if diskIdx >= len(step.Disks) {
			continue
		}
		d := step.Disks[diskIdx]
		if d.CapacityBytes > totalSize {
			totalSize = d.CapacityBytes
		}
		if d.StreamBytes > totalSize && len(d.Extents) == 0 {
			totalSize = d.StreamBytes
		}
		if len(d.Extents) > 0 {
			for _, ext := range d.Extents {
				offsets := make([]int64, len(ext.Chunks))
				var cur int64
				for i, c := range ext.Chunks {
					offsets[i] = cur
					cur += int64(c.RawLen)
				}
				if ext.Offset+ext.Length > totalSize {
					totalSize = ext.Offset + ext.Length
				}
				layers = append(layers, extentLayer{
					offset:       ext.Offset,
					length:       ext.Length,
					chunks:       ext.Chunks,
					chunkOffsets: offsets,
				})
			}
		} else if len(d.Chunks) > 0 {
			offsets := make([]int64, len(d.Chunks))
			var cur int64
			for i, c := range d.Chunks {
				offsets[i] = cur
				cur += int64(c.RawLen)
			}
			if cur > totalSize {
				totalSize = cur
			}
			layers = append(layers, extentLayer{
				offset:       0,
				length:       cur,
				chunks:       d.Chunks,
				chunkOffsets: offsets,
			})
		}
	}

	if totalSize <= 0 {
		return nil, fmt.Errorf("backup %s disk #%d has 0 bytes (empty)", backupID, diskIdx)
	}

	return &VirtualDisk{
		repo:       r,
		diskFormat: m.DiskFormat,
		size:       totalSize,
		layers:     layers,
		openPacks:  make(map[string]*os.File),
		lruList:    list.New(),
		lruMap:     make(map[string]*list.Element),
		maxLRU:     32,
	}, nil
}

// Size returns the virtual disk byte capacity.
func (v *VirtualDisk) Size() int64 { return v.size }

// Close releases cached pack file handles.
func (v *VirtualDisk) Close() error {
	v.mu.Lock()
	defer v.mu.Unlock()
	for k, f := range v.openPacks {
		_ = f.Close()
		delete(v.openPacks, k)
	}
	v.lruList.Init()
	v.lruMap = map[string]*list.Element{}
	return nil
}

// ReadAt satisfies io.ReaderAt against the virtual disk with zero-fill on sparse gaps.
func (v *VirtualDisk) ReadAt(p []byte, off int64) (int, error) {
	if off < 0 {
		return 0, errors.New("negative offset")
	}
	if off >= v.size {
		return 0, io.EOF
	}
	want := len(p)
	if off+int64(want) > v.size {
		want = int(v.size - off)
	}

	written := 0
	for written < want {
		curOff := off + int64(written)
		chunkData, inChunkOff, nextBoundary, ok, err := v.readAtOffset(curOff)
		if err != nil {
			return written, err
		}
		if !ok {
			// Sparse zero hole until nextBoundary (or end of read buffer).
			holeLen := want - written
			if nextBoundary > curOff && int64(holeLen) > nextBoundary-curOff {
				holeLen = int(nextBoundary - curOff)
			}
			for i := 0; i < holeLen; i++ {
				p[written+i] = 0
			}
			written += holeLen
			continue
		}
		avail := len(chunkData) - inChunkOff
		need := want - written
		if need > avail {
			need = avail
		}
		copy(p[written:written+need], chunkData[inChunkOff:inChunkOff+need])
		written += need
	}

	if written < len(p) {
		return written, io.EOF
	}
	return written, nil
}

func (v *VirtualDisk) readAtOffset(off int64) (data []byte, inChunkOff int, nextBoundary int64, found bool, err error) {
	nextBoundary = v.size
	// Scan layers newest-to-oldest so incremental extents shadow base layers cleanly.
	for li := len(v.layers) - 1; li >= 0; li-- {
		lay := v.layers[li]
		end := lay.offset + lay.length
		if off < lay.offset {
			if lay.offset < nextBoundary {
				nextBoundary = lay.offset
			}
			continue
		}
		if off >= end {
			continue
		}
		rel := off - lay.offset
		// Binary search chunkOffsets within layer.
		lo, hi := 0, len(lay.chunkOffsets)-1
		idx := -1
		for lo <= hi {
			mid := (lo + hi) / 2
			cStart := lay.chunkOffsets[mid]
			cEnd := cStart + int64(lay.chunks[mid].RawLen)
			if rel < cStart {
				hi = mid - 1
			} else if rel >= cEnd {
				lo = mid + 1
			} else {
				idx = mid
				break
			}
		}
		if idx < 0 {
			continue
		}
		chunkBytes, err := v.getChunk(lay.chunks[idx])
		if err != nil {
			return nil, 0, 0, false, err
		}
		inOff := int(rel - lay.chunkOffsets[idx])
		// Do not read past nextBoundary, where a newer incremental layer shadows this base chunk.
		if maxAvail := nextBoundary - off; maxAvail > 0 && int64(len(chunkBytes)-inOff) > maxAvail {
			endIdx := inOff + int(maxAvail)
			chunkBytes = chunkBytes[:endIdx:endIdx]
		}
		return chunkBytes, inOff, 0, true, nil
	}
	return nil, 0, nextBoundary, false, nil
}

func (v *VirtualDisk) getChunk(ref ManifestChunkRef) ([]byte, error) {
	v.mu.Lock()
	if el, ok := v.lruMap[ref.Hash]; ok {
		v.lruList.MoveToFront(el)
		data := el.Value.(cachedChunk).data
		v.mu.Unlock()
		return data, nil
	}
	plain, err := v.repo.readAndVerifyChunk(v.openPacks, ref)
	if err != nil {
		v.mu.Unlock()
		return nil, err
	}
	el := v.lruList.PushFront(cachedChunk{hash: ref.Hash, data: plain})
	v.lruMap[ref.Hash] = el
	for v.lruList.Len() > v.maxLRU {
		tail := v.lruList.Back()
		if tail == nil {
			break
		}
		v.lruList.Remove(tail)
		delete(v.lruMap, tail.Value.(cachedChunk).hash)
	}
	v.mu.Unlock()
	return plain, nil
}

// NewStreamReader returns a sequential io.Reader over the full virtual disk.
func (v *VirtualDisk) NewStreamReader() io.Reader {
	return io.NewSectionReader(v, 0, v.size)
}

// ServeHTTPRange exposes vd as an instant random-access HTTP Range disk endpoint.
func ServeHTTPRange(ctx context.Context, ln net.Listener, diskName string, vd *VirtualDisk) error {
	if diskName == "" {
		diskName = "disk.img"
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		sr := io.NewSectionReader(vd, 0, vd.Size())
		w.Header().Set("X-DXVault-LiveMount", "instant-http-range")
		http.ServeContent(w, r, diskName, time.Unix(0, 0), sr)
	})
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	go func() {
		<-ctx.Done()
		_ = srv.Shutdown(context.Background())
	}()
	err := srv.Serve(ln)
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

// --- NBD (Network Block Device) Fixed Newstyle Protocol Server ---

const (
	nbdMagic            uint64 = 0x4e42444d41474943 // "NBDMAGIC"
	nbdOptMagic         uint64 = 0x49484156454f5054 // "IHAVEOPT"
	nbdRepMagic         uint64 = 0x0003e889045565a9
	nbdReqMagic         uint32 = 0x25609513
	nbdSimpleReplyMagic uint32 = 0x67446698

	nbdFlagFixedNewstyle uint16 = 1 << 0
	nbdFlagNoZeroes      uint16 = 1 << 1
	nbdFlagHasFlags      uint16 = 1 << 0
	nbdFlagReadOnly      uint16 = 1 << 1

	nbdOptExportName uint32 = 1
	nbdOptAbort      uint32 = 2
	nbdOptList       uint32 = 3
	nbdOptInfo       uint32 = 6
	nbdOptGo         uint32 = 7
	nbdRepAck        uint32 = 1
	nbdRepServer     uint32 = 2
	nbdRepInfo       uint32 = 3
	nbdInfoExport    uint16 = 0

	nbdCmdRead  uint16 = 0
	nbdCmdWrite uint16 = 1
	nbdCmdDisc  uint16 = 2
	nbdCmdFlush uint16 = 3
)

// ServeNBD exposes vd instantaneously over the standard Linux NBD Fixed-Newstyle read-only protocol.
func ServeNBD(ctx context.Context, ln net.Listener, vd *VirtualDisk) error {
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		go handleNBDConn(ctx, conn, vd)
	}
}

func handleNBDConn(ctx context.Context, conn net.Conn, vd *VirtualDisk) {
	defer conn.Close()

	// 1. Initial server greeting (Fixed Newstyle)
	var greet [18]byte
	binary.BigEndian.PutUint64(greet[0:8], nbdMagic)
	binary.BigEndian.PutUint64(greet[8:16], nbdOptMagic)
	binary.BigEndian.PutUint16(greet[16:18], nbdFlagFixedNewstyle|nbdFlagNoZeroes)
	if _, err := conn.Write(greet[:]); err != nil {
		return
	}

	var clientFlags uint32
	if err := binary.Read(conn, binary.BigEndian, &clientFlags); err != nil {
		return
	}
	noZeroes := (clientFlags & uint32(nbdFlagNoZeroes)) != 0

	// 2. Option negotiation loop
	enteredTransmission := false
	for !enteredTransmission {
		var hdr struct {
			Magic  uint64
			Option uint32
			Len    uint32
		}
		if err := binary.Read(conn, binary.BigEndian, &hdr); err != nil || hdr.Magic != nbdOptMagic {
			return
		}
		if hdr.Len > 1024*1024 {
			return
		}
		payload := make([]byte, hdr.Len)
		if hdr.Len > 0 {
			if _, err := io.ReadFull(conn, payload); err != nil {
				return
			}
		}

		switch hdr.Option {
		case nbdOptExportName:
			var exp [10]byte
			binary.BigEndian.PutUint64(exp[0:8], uint64(vd.Size()))
			binary.BigEndian.PutUint16(exp[8:10], nbdFlagHasFlags|nbdFlagReadOnly)
			if _, err := conn.Write(exp[:]); err != nil {
				return
			}
			if !noZeroes {
				var zeros [124]byte
				_, _ = conn.Write(zeros[:])
			}
			enteredTransmission = true
		case nbdOptList:
			// Advertise single unnamed default export so `nbd-client -l` works cleanly.
			var srv [4]byte
			binary.BigEndian.PutUint32(srv[0:4], 0)
			if err := writeNBDOptReply(conn, hdr.Option, nbdRepServer, srv[:]); err != nil {
				return
			}
			if err := writeNBDOptReply(conn, hdr.Option, nbdRepAck, nil); err != nil {
				return
			}
		case nbdOptInfo, nbdOptGo:
			// Send NBD_REP_INFO (NBD_INFO_EXPORT) + NBD_REP_ACK
			var infoPayload [12]byte
			binary.BigEndian.PutUint16(infoPayload[0:2], nbdInfoExport)
			binary.BigEndian.PutUint64(infoPayload[2:10], uint64(vd.Size()))
			binary.BigEndian.PutUint16(infoPayload[10:12], nbdFlagHasFlags|nbdFlagReadOnly)
			if err := writeNBDOptReply(conn, hdr.Option, nbdRepInfo, infoPayload[:]); err != nil {
				return
			}
			if err := writeNBDOptReply(conn, hdr.Option, nbdRepAck, nil); err != nil {
				return
			}
			if hdr.Option == nbdOptGo {
				enteredTransmission = true
			}
		case nbdOptAbort:
			_ = writeNBDOptReply(conn, hdr.Option, nbdRepAck, nil)
			return
		default:
			// NBD_REP_ERR_UNSUP = (1<<31) | 1
			_ = writeNBDOptReply(conn, hdr.Option, 0x80000001, nil)
		}
	}

	// 3. Transmission phase (NBD_REQUEST -> NBD_SIMPLE_REPLY)
	bw := bufio.NewWriterSize(conn, 256*1024)
	var readBuf []byte
	for ctx.Err() == nil {
		var req struct {
			Magic  uint32
			Flags  uint16
			Type   uint16
			Handle uint64
			Offset uint64
			Length uint32
		}
		if err := binary.Read(conn, binary.BigEndian, &req); err != nil || req.Magic != nbdReqMagic {
			return
		}
		switch req.Type {
		case nbdCmdDisc:
			return
		case nbdCmdFlush:
			if err := writeNBDSimpleReply(bw, 0, req.Handle, nil); err != nil {
				return
			}
		case nbdCmdRead:
			if req.Length > 32*1024*1024 {
				_ = writeNBDSimpleReply(bw, 22, req.Handle, nil) // EINVAL
				continue
			}
			if cap(readBuf) < int(req.Length) {
				readBuf = make([]byte, req.Length)
			}
			buf := readBuf[:req.Length]
			n, rErr := vd.ReadAt(buf, int64(req.Offset))
			if rErr != nil && !errors.Is(rErr, io.EOF) {
				if err := writeNBDSimpleReply(bw, 5, req.Handle, nil); err != nil { // EIO
					return
				}
				continue
			}
			if n < len(buf) {
				for i := n; i < len(buf); i++ {
					buf[i] = 0
				}
			}
			if err := writeNBDSimpleReply(bw, 0, req.Handle, buf); err != nil {
				return
			}
		case nbdCmdWrite:
			if req.Length > 0 && req.Length <= 32*1024*1024 {
				_, _ = io.CopyN(io.Discard, conn, int64(req.Length))
			}
			if err := writeNBDSimpleReply(bw, 1, req.Handle, nil); err != nil { // EPERM (read-only)
				return
			}
		default:
			if err := writeNBDSimpleReply(bw, 22, req.Handle, nil); err != nil {
				return
			}
		}
	}
}

func writeNBDOptReply(w io.Writer, option, repType uint32, data []byte) error {
	var hdr [20]byte
	binary.BigEndian.PutUint64(hdr[0:8], nbdRepMagic)
	binary.BigEndian.PutUint32(hdr[8:12], option)
	binary.BigEndian.PutUint32(hdr[12:16], repType)
	binary.BigEndian.PutUint32(hdr[16:20], uint32(len(data)))
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	if len(data) > 0 {
		_, err := w.Write(data)
		return err
	}
	return nil
}

func writeNBDSimpleReply(bw *bufio.Writer, errCode uint32, handle uint64, payload []byte) error {
	var hdr [16]byte
	binary.BigEndian.PutUint32(hdr[0:4], nbdSimpleReplyMagic)
	binary.BigEndian.PutUint32(hdr[4:8], errCode)
	binary.BigEndian.PutUint64(hdr[8:16], handle)
	if _, err := bw.Write(hdr[:]); err != nil {
		return err
	}
	if len(payload) > 0 {
		if _, err := bw.Write(payload); err != nil {
			return err
		}
	}
	return bw.Flush()
}
