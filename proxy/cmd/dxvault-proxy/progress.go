package main

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

type progressPayload struct {
	DiskIndex      int     `json:"disk_index"`
	DiskLabel      string  `json:"disk_label"`
	BytesProcessed int64   `json:"bytes_processed"`
	TotalBytes     int64   `json:"total_bytes"`
	Percent        float64 `json:"percent"`
	SpeedMBs       float64 `json:"speed_mb_s"`
}

// jobController coordinates pause/resume/cancel commands received via stdin.
type jobController struct {
	ctx    context.Context
	cancel context.CancelFunc

	mu     sync.Mutex
	cond   *sync.Cond
	paused bool
}

func newJobController(parent context.Context) *jobController {
	ctx, cancel := context.WithCancel(parent)
	jc := &jobController{ctx: ctx, cancel: cancel}
	jc.cond = sync.NewCond(&jc.mu)
	return jc
}

func (jc *jobController) startStdinListener() {
	go func() {
		sc := bufio.NewScanner(os.Stdin)
		for sc.Scan() {
			switch sc.Text() {
			case "pause":
				jc.setPaused(true)
			case "resume":
				jc.setPaused(false)
			case "cancel":
				jc.Cancel()
				return
			}
		}
	}()
}

func (jc *jobController) Cancel() {
	jc.cancel()
	jc.setPaused(false)
}

func (jc *jobController) setPaused(p bool) {
	jc.mu.Lock()
	jc.paused = p
	jc.mu.Unlock()
	jc.cond.Broadcast()
}

func (jc *jobController) waitIfPaused() error {
	jc.mu.Lock()
	for jc.paused {
		if jc.ctx.Err() != nil {
			jc.mu.Unlock()
			return jc.ctx.Err()
		}
		jc.cond.Wait()
	}
	jc.mu.Unlock()
	return jc.ctx.Err()
}

// controlledProgressReader wraps a disk stream to support pause/cancel and periodic stderr PROGRESS lines.
type controlledProgressReader struct {
	src        io.Reader
	ctrl       *jobController
	diskIndex  int
	diskLabel  string
	baseOffset int64
	totalBytes int64
	readBytes  atomic.Int64
	startedAt  time.Time
	lastEmit   time.Time
}

func newControlledProgressReader(
	src io.Reader,
	ctrl *jobController,
	diskIndex int,
	diskLabel string,
	baseOffset int64,
	totalBytes int64,
) *controlledProgressReader {
	now := time.Now()
	return &controlledProgressReader{
		src:        src,
		ctrl:       ctrl,
		diskIndex:  diskIndex,
		diskLabel:  diskLabel,
		baseOffset: baseOffset,
		totalBytes: totalBytes,
		startedAt:  now,
		lastEmit:   now.Add(-2 * time.Second), // emit promptly on first read
	}
}

func (r *controlledProgressReader) Read(p []byte) (int, error) {
	if err := r.ctrl.waitIfPaused(); err != nil {
		return 0, err
	}

	n, err := r.src.Read(p)
	if n > 0 {
		cur := r.readBytes.Add(int64(n))
		now := time.Now()
		if now.Sub(r.lastEmit) >= 900*time.Millisecond {
			r.lastEmit = now
			r.emit(r.baseOffset + cur)
		}
	}
	if err == io.EOF {
		r.emit(r.baseOffset + r.readBytes.Load())
	}
	return n, err
}

func (r *controlledProgressReader) emit(overallBytes int64) {
	elapsed := time.Since(r.startedAt).Seconds()
	var speed float64
	if elapsed > 0.1 {
		speed = float64(r.readBytes.Load()) / (1024 * 1024) / elapsed
	}
	pct := 0.0
	if r.totalBytes > 0 {
		pct = (float64(overallBytes) / float64(r.totalBytes)) * 100.0
		if pct > 99.5 {
			pct = 99.5
		}
	}
	payload := progressPayload{
		DiskIndex:      r.diskIndex,
		DiskLabel:      r.diskLabel,
		BytesProcessed: overallBytes,
		TotalBytes:     r.totalBytes,
		Percent:        pct,
		SpeedMBs:       speed,
	}
	if b, err := json.Marshal(payload); err == nil {
		fmtLine := "PROGRESS " + string(b) + "\n"
		_, _ = os.Stderr.WriteString(fmtLine)
	}
}
