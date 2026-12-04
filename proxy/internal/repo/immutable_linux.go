//go:build linux

package repo

import (
	"os"

	"golang.org/x/sys/unix"
)

// fsImmutableFL is FS_IMMUTABLE_FL from <linux/fs.h> (chattr +i).
const fsImmutableFL = 0x00000010

// setImmutable toggles the kernel immutable attribute. An immutable file cannot be
// modified, renamed or deleted — not even by root — until the flag is cleared
// (which needs CAP_LINUX_IMMUTABLE). Supported on ext4, XFS and btrfs.
func setImmutable(path string, on bool) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	flags, err := unix.IoctlGetUint32(int(f.Fd()), unix.FS_IOC_GETFLAGS)
	if err != nil {
		return err
	}
	next := flags &^ fsImmutableFL
	if on {
		next = flags | fsImmutableFL
	}
	if next == flags {
		return nil
	}
	return unix.IoctlSetPointerInt(int(f.Fd()), unix.FS_IOC_SETFLAGS, int(next))
}

func isImmutable(path string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	flags, err := unix.IoctlGetUint32(int(f.Fd()), unix.FS_IOC_GETFLAGS)
	return err == nil && flags&fsImmutableFL != 0
}

// ImmutabilitySupported reports whether kernel-level WORM (chattr +i) is available.
func ImmutabilitySupported() bool { return true }
