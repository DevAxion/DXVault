package vpowernfs

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
)

// ONC-RPC v2 message constants (RFC 5531 / RFC 1831)
const (
	rpcMsgCall  uint32 = 0
	rpcMsgReply uint32 = 1

	rpcVersion uint32 = 2

	replyAccepted uint32 = 0
	replyDenied   uint32 = 1

	acceptSuccess      uint32 = 0
	acceptProgUnavail  uint32 = 1
	acceptProgMismatch uint32 = 2
	acceptProcUnavail  uint32 = 3
	acceptGarbageArgs  uint32 = 4

	authNull uint32 = 0
	authUnix uint32 = 1
)

type xdrReader struct {
	r *bytes.Reader
}

func newXDRReader(b []byte) *xdrReader {
	return &xdrReader{r: bytes.NewReader(b)}
}

func (x *xdrReader) remaining() int { return x.r.Len() }

func (x *xdrReader) readUint32() (uint32, error) {
	var v uint32
	if err := binary.Read(x.r, binary.BigEndian, &v); err != nil {
		return 0, err
	}
	return v, nil
}

func (x *xdrReader) readUint64() (uint64, error) {
	var v uint64
	if err := binary.Read(x.r, binary.BigEndian, &v); err != nil {
		return 0, err
	}
	return v, nil
}

func (x *xdrReader) readBool() (bool, error) {
	v, err := x.readUint32()
	return v != 0, err
}

func (x *xdrReader) readOpaque() ([]byte, error) {
	n, err := x.readUint32()
	if err != nil {
		return nil, err
	}
	if n > 16*1024*1024 {
		return nil, errors.New("xdr opaque exceeds 16 MiB limit")
	}
	buf := make([]byte, n)
	if n > 0 {
		if _, err := io.ReadFull(x.r, buf); err != nil {
			return nil, err
		}
	}
	if pad := (4 - (n % 4)) % 4; pad > 0 {
		var tmp [4]byte
		if _, err := io.ReadFull(x.r, tmp[:pad]); err != nil {
			return nil, err
		}
	}
	return buf, nil
}

func (x *xdrReader) readString() (string, error) {
	b, err := x.readOpaque()
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func (x *xdrReader) skipAuth() error {
	if _, err := x.readUint32(); err != nil { // flavor
		return err
	}
	_, err := x.readOpaque()
	return err
}

type xdrWriter struct {
	buf bytes.Buffer
}

func (w *xdrWriter) writeUint32(v uint32) {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], v)
	w.buf.Write(b[:])
}

func (w *xdrWriter) writeUint64(v uint64) {
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], v)
	w.buf.Write(b[:])
}

func (w *xdrWriter) writeBool(v bool) {
	if v {
		w.writeUint32(1)
	} else {
		w.writeUint32(0)
	}
}

func (w *xdrWriter) writeOpaque(b []byte) {
	w.writeUint32(uint32(len(b)))
	if len(b) > 0 {
		w.buf.Write(b)
	}
	if pad := (4 - (len(b) % 4)) % 4; pad > 0 {
		var zero [4]byte
		w.buf.Write(zero[:pad])
	}
}

func (w *xdrWriter) writeFixedOpaque(b []byte) {
	w.buf.Write(b)
	if pad := (4 - (len(b) % 4)) % 4; pad > 0 {
		var zero [4]byte
		w.buf.Write(zero[:pad])
	}
}

func (w *xdrWriter) writeString(s string) {
	w.writeOpaque([]byte(s))
}

func (w *xdrWriter) bytes() []byte { return w.buf.Bytes() }

type rpcCall struct {
	XID  uint32
	Prog uint32
	Vers uint32
	Proc uint32
	Body *xdrReader
}

func parseRPCCall(pkt []byte) (rpcCall, error) {
	r := newXDRReader(pkt)
	xid, err := r.readUint32()
	if err != nil {
		return rpcCall{}, err
	}
	mtype, err := r.readUint32()
	if err != nil || mtype != rpcMsgCall {
		return rpcCall{}, errors.New("not an RPC CALL")
	}
	rpcvers, err := r.readUint32()
	if err != nil || rpcvers != rpcVersion {
		return rpcCall{}, errors.New("unsupported RPC version")
	}
	prog, err := r.readUint32()
	if err != nil {
		return rpcCall{}, err
	}
	vers, err := r.readUint32()
	if err != nil {
		return rpcCall{}, err
	}
	proc, err := r.readUint32()
	if err != nil {
		return rpcCall{}, err
	}
	if err := r.skipAuth(); err != nil {
		return rpcCall{}, err
	}
	if err := r.skipAuth(); err != nil {
		return rpcCall{}, err
	}
	return rpcCall{XID: xid, Prog: prog, Vers: vers, Proc: proc, Body: r}, nil
}

func buildRPCReply(xid uint32, acceptStat uint32, payload []byte) []byte {
	var w xdrWriter
	w.writeUint32(xid)
	w.writeUint32(rpcMsgReply)
	w.writeUint32(replyAccepted)
	w.writeUint32(authNull) // verifier flavor
	w.writeUint32(0)        // verifier len
	w.writeUint32(acceptStat)
	if acceptStat == acceptSuccess && len(payload) > 0 {
		w.buf.Write(payload)
	}
	return w.bytes()
}

func buildRPCProgMismatch(xid uint32, low, high uint32) []byte {
	var w xdrWriter
	w.writeUint32(xid)
	w.writeUint32(rpcMsgReply)
	w.writeUint32(replyAccepted)
	w.writeUint32(authNull)
	w.writeUint32(0)
	w.writeUint32(acceptProgMismatch)
	w.writeUint32(low)
	w.writeUint32(high)
	return w.bytes()
}

// readRPCTCPMessage reads one ONC-RPC record-marked message over TCP.
func readRPCTCPMessage(r *bufio.Reader) ([]byte, error) {
	var msg bytes.Buffer
	for {
		var fragHdr uint32
		if err := binary.Read(r, binary.BigEndian, &fragHdr); err != nil {
			return nil, err
		}
		last := (fragHdr & 0x80000000) != 0
		fragLen := fragHdr & 0x7fffffff
		if fragLen > 16*1024*1024 {
			return nil, errors.New("rpc fragment exceeds 16 MiB")
		}
		if fragLen > 0 {
			chunk := make([]byte, fragLen)
			if _, err := io.ReadFull(r, chunk); err != nil {
				return nil, err
			}
			msg.Write(chunk)
		}
		if last {
			break
		}
	}
	return msg.Bytes(), nil
}

func writeRPCTCPMessage(w io.Writer, msg []byte) error {
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(msg))|0x80000000)
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	_, err := w.Write(msg)
	return err
}

type rpcDispatcher func(call rpcCall, remoteAddr net.Addr) []byte

func serveRPCTCP(ln net.Listener, dispatch rpcDispatcher) error {
	for {
		conn, err := ln.Accept()
		if err != nil {
			return err
		}
		go func(c net.Conn) {
			defer c.Close()
			br := bufio.NewReaderSize(c, 256*1024)
			bw := bufio.NewWriterSize(c, 256*1024)
			for {
				pkt, err := readRPCTCPMessage(br)
				if err != nil {
					return
				}
				call, err := parseRPCCall(pkt)
				if err != nil {
					return
				}
				reply := dispatch(call, c.RemoteAddr())
				if len(reply) == 0 {
					continue
				}
				if err := writeRPCTCPMessage(bw, reply); err != nil {
					return
				}
				if err := bw.Flush(); err != nil {
					return
				}
			}
		}(conn)
	}
}

func serveRPCUDP(pc net.PacketConn, dispatch rpcDispatcher) error {
	buf := make([]byte, 64*1024)
	for {
		n, addr, err := pc.ReadFrom(buf)
		if err != nil {
			return err
		}
		pkt := make([]byte, n)
		copy(pkt, buf[:n])
		go func(p []byte, a net.Addr) {
			call, err := parseRPCCall(p)
			if err != nil {
				return
			}
			reply := dispatch(call, a)
			if len(reply) > 0 {
				_, _ = pc.WriteTo(reply, a)
			}
		}(pkt, addr)
	}
}
