package repo

import (
	"runtime"
	"sync"
)

// sealPipe compresses and encrypts new chunks on several cores while a single writer
// appends them to the pack files in submission order. The repository format is unchanged:
// records, offsets and index entries are exactly what the sequential path produced, only
// the CPU work (zstd + AES-GCM + entropy sampling) runs in parallel.
type sealPipe struct {
	jobs  chan *sealJob // to workers
	order chan *sealJob // to the writer, in submission order

	workers    sync.WaitGroup
	writerDone chan struct{}

	mu  sync.Mutex
	err error
}

type sealJob struct {
	hash string
	raw  []byte // owned copy of the chunk

	nonce      []byte
	sealed     []byte
	compressed bool
	entropy    float64
	done       chan struct{}
}

func sealWorkers() int {
	n := runtime.NumCPU()
	if n > 8 {
		n = 8
	}
	if n < 1 {
		n = 1
	}
	return n
}

func (s *BackupSession) startSealPipe() {
	n := sealWorkers()
	p := &sealPipe{
		jobs:       make(chan *sealJob, n*2),
		order:      make(chan *sealJob, n*4), // bounds memory: at most ~n*6 chunks in flight
		writerDone: make(chan struct{}),
	}
	for i := 0; i < n; i++ {
		p.workers.Add(1)
		go func() {
			defer p.workers.Done()
			for j := range p.jobs {
				s.sealChunk(j)
				close(j.done)
			}
		}()
	}
	go func() {
		defer close(p.writerDone)
		for j := range p.order {
			<-j.done
			if p.failed() != nil {
				continue // drain; the first error is reported
			}
			if err := s.appendSealed(j); err != nil {
				p.fail(err)
			}
			j.raw, j.sealed = nil, nil
		}
	}()
	s.pipe = p
}

func (p *sealPipe) fail(err error) {
	p.mu.Lock()
	if p.err == nil {
		p.err = err
	}
	p.mu.Unlock()
}

func (p *sealPipe) failed() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.err
}

// submit queues a new chunk; raw is copied because the chunker reuses its buffer.
func (s *BackupSession) submitChunk(hashHex string, chunk []byte) error {
	if s.pipe == nil {
		s.startSealPipe()
	}
	if err := s.pipe.failed(); err != nil {
		return err
	}
	j := &sealJob{hash: hashHex, raw: append([]byte(nil), chunk...), done: make(chan struct{})}
	s.pipe.order <- j
	s.pipe.jobs <- j
	return nil
}

// drainSealPipe waits until every queued chunk is written and returns the first write error.
func (s *BackupSession) drainSealPipe() error {
	p := s.pipe
	if p == nil {
		return nil
	}
	s.pipe = nil
	close(p.jobs)
	close(p.order)
	p.workers.Wait()
	<-p.writerDone
	return p.failed()
}

// sealChunk runs on a worker: entropy sample, zstd, AES-GCM.
func (s *BackupSession) sealChunk(j *sealJob) {
	sample := j.raw
	if len(sample) > 64*1024 {
		sample = sample[:64*1024]
	}
	j.entropy = shannonEntropy(sample)

	payload := j.raw
	if comp := s.repo.encoder.EncodeAll(j.raw, nil); len(comp) < len(j.raw) {
		payload = comp
		j.compressed = true
	}
	j.nonce = randomBytes(s.repo.aead.NonceSize())
	aad := []byte(s.repo.cfg.RepoID + ":" + j.hash)
	j.sealed = s.repo.aead.Seal(nil, j.nonce, payload, aad)
}

// appendSealed runs on the writer goroutine only: pack rotation, write, index entry.
func (s *BackupSession) appendSealed(j *sealJob) error {
	if s.packFile == nil || s.packOffset >= s.repo.cfg.PackTargetBytes {
		if err := s.rotatePack(); err != nil {
			return err
		}
	}
	offset := s.packOffset
	if _, err := s.packFile.Write(j.nonce); err != nil {
		return err
	}
	if _, err := s.packFile.Write(j.sealed); err != nil {
		return err
	}
	recordLen := int64(len(j.nonce) + len(j.sealed))
	s.packOffset += recordLen
	s.stats.StoredBytes += recordLen
	s.entropySum += j.entropy
	s.pendingIdx = append(s.pendingIdx, ChunkIndexEntry{
		Hash:       j.hash,
		PackID:     s.packID,
		Offset:     offset,
		StoredLen:  len(j.sealed),
		RawLen:     len(j.raw),
		Compressed: j.compressed,
	})
	return nil
}
