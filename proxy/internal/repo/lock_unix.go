//go:build !windows

package repo

import (
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

// acquireFileLock takes an exclusive OS advisory lock on <repo>/.dxvault.lock
// so separate dxvault-proxy/dxvault-agent processes cannot mutate chunks.idx or GC concurrently.
func (r *Repo) acquireFileLock() (func(), error) {
	lockPath := filepath.Join(r.root, ".dxvault.lock")
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o640)
	if err != nil {
		return nil, fmt.Errorf("open repo lock: %w", err)
	}
	if err := unix.Flock(int(f.Fd()), unix.LOCK_EX); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("flock repo %s: %w", lockPath, err)
	}
	return func() {
		_ = unix.Flock(int(f.Fd()), unix.LOCK_UN)
		_ = f.Close()
	}, nil
}
