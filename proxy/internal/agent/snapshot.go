package agent

import "context"

// VolumeInfo describes a mounted filesystem or drive discovered on the guest machine.
type VolumeInfo struct {
	Path       string `json:"path"`
	Label      string `json:"label,omitempty"`
	FSType     string `json:"fs_type,omitempty"`
	TotalBytes int64  `json:"total_bytes"`
	FreeBytes  int64  `json:"free_bytes"`
}

// SnapshotHandle represents an active in-guest filesystem snapshot (VSS on Windows, LVM on Linux).
type SnapshotHandle struct {
	Tech        string // "VSS", "LVM", or "Direct"
	SourcePath  string // Path to read files from (shadow device path, mounted LV, or original path)
	BlockDevice string // Raw block device path for bare-metal imaging (VSS device or LVM snap LV)
	Note        string // Warning/info when falling back to Direct
	Cleanup     func() error
}

// AcquireSnapshot creates a consistent point-in-time snapshot for targetPath when supported,
// or falls back to direct live filesystem access with a clear note.
func AcquireSnapshot(ctx context.Context, targetPath string, useSnapshot bool) (SnapshotHandle, error) {
	if !useSnapshot {
		return SnapshotHandle{
			Tech:       "Direct",
			SourcePath: targetPath,
			Cleanup:    func() error { return nil },
		}, nil
	}
	return acquirePlatformSnapshot(ctx, targetPath)
}
