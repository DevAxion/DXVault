package vddk

import (
	"context"
	"errors"
	"io"
	"os"
)

// ErrUnavailable is returned when the binary was built without VDDK CGO support or VDDK libs are missing.
var ErrUnavailable = errors.New("VMware VDDK transport is unavailable in this build (requires Linux x64 + -tags vddk + libvixDiskLib.so)")

// Config configures a VDDK NBD/HotAdd disk connection to vCenter or ESXi.
type Config struct {
	Endpoint      string
	Username      string
	Password      string
	Thumbprint    string
	VMMoRef       string
	SnapshotMoRef string
	DiskVMDKPath  string // e.g. "[datastore1] vm/vm.vmdk"
	TransportMode string // "nbdssl", "nbd", "hotadd", "san" (default "nbdssl:nbd")
	LibDir        string // optional path to VMware VDDK lib64 directory
}

// DiskReader reads raw 512-byte-aligned disk ranges over VDDK NBD/HotAdd.
type DiskReader interface {
	OpenRange(ctx context.Context, offset int64, length int64) (io.ReadCloser, error)
	Close() error
}

// DefaultLibDir returns the configured VDDK library path if present.
func DefaultLibDir() string {
	if v := os.Getenv("DXVAULT_VDDK_LIBDIR"); v != "" {
		return v
	}
	const std = "/usr/lib/vmware-vix-disklib/lib64"
	if _, err := os.Stat(std); err == nil {
		return std
	}
	return ""
}
