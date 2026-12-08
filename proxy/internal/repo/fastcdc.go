package repo

import (
	"crypto/sha256"
	"encoding/binary"
	"io"
	"sync"
)

const (
	DefaultMinChunk = 256 * 1024      // 256 KiB
	DefaultAvgChunk = 1024 * 1024     // 1 MiB
	DefaultMaxChunk = 4 * 1024 * 1024 // 4 MiB
)

// gearTable holds deterministic 64-bit pseudo-random constants for FastCDC rolling hash.
var gearTable = func() [256]uint64 {
	var t [256]uint64
	for i := 0; i < 256; i++ {
		var buf [8]byte
		buf[0] = byte(i)
		copy(buf[1:], "dxvault")
		sum := sha256.Sum256(buf[:])
		t[i] = binary.LittleEndian.Uint64(sum[:8])
	}
	return t
}()

// Chunker splits an input stream into content-defined chunks using FastCDC.
type Chunker struct {
	minSize int
	avgSize int
	maxSize int
	maskS   uint64
	maskL   uint64
	bufs    sync.Pool
}

// NewChunker creates a FastCDC chunker with the specified bounds.
func NewChunker(minSize, avgSize, maxSize int) *Chunker {
	if minSize <= 0 {
		minSize = DefaultMinChunk
	}
	if avgSize < minSize {
		avgSize = DefaultAvgChunk
	}
	if maxSize < avgSize {
		maxSize = DefaultMaxChunk
	}

	bits := 0
	for v := avgSize; v > 1; v >>= 1 {
		bits++
	}
	// Normalized chunking (NC level 2): tighter mask before avg, looser after avg.
	maskS := (uint64(1) << (bits + 1)) - 1
	maskL := (uint64(1) << max(bits-1, 1)) - 1

	c := &Chunker{
		minSize: minSize,
		avgSize: avgSize,
		maxSize: maxSize,
		maskS:   maskS,
		maskL:   maskL,
	}
	c.bufs.New = func() any { b := make([]byte, c.maxSize); return &b }
	return c
}

// Split reads from r and invokes fn for each chunk slice.
// The slice passed to fn is reused across calls, so fn must copy or consume it before returning.
func (c *Chunker) Split(r io.Reader, fn func(chunk []byte) error) error {
	// Buffers are pooled: file-share backups call Split once per file, and a fresh
	// max-size buffer per small file kept the garbage collector busy.
	bp := c.bufs.Get().(*[]byte)
	defer c.bufs.Put(bp)
	buf := *bp
	filled := 0

	for {
		if filled < c.maxSize {
			n, err := io.ReadFull(r, buf[filled:])
			filled += n
			if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
				return err
			}
			if filled == 0 {
				return nil
			}
		}

		cut := c.cutPoint(buf[:filled])
		if err := fn(buf[:cut]); err != nil {
			return err
		}

		if cut < filled {
			copy(buf, buf[cut:filled])
		}
		filled -= cut

		if filled == 0 {
			// Probe for EOF cleanly on next iteration.
			n, err := r.Read(buf[:1])
			if n > 0 {
				filled = n
			} else if err == io.EOF {
				return nil
			} else if err != nil {
				return err
			}
		}
	}
}

func (c *Chunker) cutPoint(data []byte) int {
	n := len(data)
	if n <= c.minSize {
		return n
	}
	limit := min(n, c.maxSize)
	normal := min(c.avgSize, limit)

	var h uint64
	i := c.minSize

	for ; i < normal; i++ {
		h = (h << 1) + gearTable[data[i]]
		if (h & c.maskS) == 0 {
			return i + 1
		}
	}
	for ; i < limit; i++ {
		h = (h << 1) + gearTable[data[i]]
		if (h & c.maskL) == 0 {
			return i + 1
		}
	}
	return limit
}
