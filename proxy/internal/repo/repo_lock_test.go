package repo

import (
	"bytes"
	"sync"
	"testing"
)

func TestConcurrentRepoHandlesCommitAndGCWithFileLock(t *testing.T) {
	dir := t.TempDir()
	rp0, err := Init(dir, "lock-pass")
	if err != nil {
		t.Fatal(err)
	}
	_ = rp0.Close()

	// Open two independent Repo handles (simulating concurrent processes) and commit + GC concurrently.
	var wg sync.WaitGroup
	errs := make(chan error, 4)
	for i := 0; i < 3; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			r, err := Open(dir, "lock-pass")
			if err != nil {
				errs <- err
				return
			}
			defer r.Close()

			sess, err := r.BeginBackup("vm-concurrent", "vm-c", "localhost", "snap-c")
			if err != nil {
				errs <- err
				return
			}
			payload := bytes.Repeat([]byte{byte('A' + idx)}, 32*1024)
			if _, err := sess.WriteDisk(0, "disk", "disk.raw", int64(len(payload)), bytes.NewReader(payload)); err != nil {
				errs <- err
				return
			}
			if _, _, err := sess.Commit(); err != nil {
				errs <- err
				return
			}
			if _, err := r.GC(); err != nil {
				errs <- err
				return
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for e := range errs {
		if e != nil {
			t.Fatalf("concurrent repo commit/GC error: %v", e)
		}
	}

	ver, err := Open(dir, "lock-pass")
	if err != nil {
		t.Fatal(err)
	}
	defer ver.Close()
	list, err := ver.ListBackups()
	if err != nil || len(list) != 3 {
		t.Fatalf("expected all 3 concurrent backups preserved after GC, got %d err=%v", len(list), err)
	}
}
