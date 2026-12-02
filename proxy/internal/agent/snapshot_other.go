//go:build !windows && !linux

package agent

import "context"

func SnapshotTechName() string { return "Direct" }

func DiscoverVolumes(_ context.Context) []VolumeInfo { return nil }

func acquirePlatformSnapshot(_ context.Context, targetPath string) (SnapshotHandle, error) {
	return SnapshotHandle{
		Tech:       "Direct",
		SourcePath: targetPath,
		Cleanup:    func() error { return nil },
	}, nil
}
