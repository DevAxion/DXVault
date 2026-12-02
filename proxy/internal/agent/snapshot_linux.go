//go:build linux

package agent

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

func SnapshotTechName() string { return "LVM" }

func DiscoverVolumes(ctx context.Context) []VolumeInfo {
	out, err := exec.CommandContext(ctx, "df", "-B1", "-PT").Output()
	if err != nil {
		return nil
	}
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	var list []VolumeInfo
	for i, line := range lines {
		if i == 0 {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 7 {
			continue
		}
		fsType := fields[1]
		if fsType == "tmpfs" || fsType == "devtmpfs" || fsType == "overlay" || fsType == "squashfs" {
			continue
		}
		total, _ := strconv.ParseInt(fields[2], 10, 64)
		avail, _ := strconv.ParseInt(fields[4], 10, 64)
		list = append(list, VolumeInfo{
			Path:       fields[6],
			Label:      fields[0],
			FSType:     fsType,
			TotalBytes: total,
			FreeBytes:  avail,
		})
	}
	if len(list) == 0 {
		var st syscall.Statfs_t
		if syscall.Statfs("/", &st) == nil {
			list = append(list, VolumeInfo{
				Path:       "/",
				TotalBytes: int64(st.Blocks) * int64(st.Bsize),
				FreeBytes:  int64(st.Bavail) * int64(st.Bsize),
			})
		}
	}
	return list
}

func acquirePlatformSnapshot(ctx context.Context, targetPath string) (SnapshotHandle, error) {
	abs, err := filepath.Abs(targetPath)
	if err != nil {
		return SnapshotHandle{}, err
	}

	// Detect mount point and block device via findmnt.
	mntOut, err := exec.CommandContext(ctx, "findmnt", "-no", "SOURCE,TARGET", "--target", abs).Output()
	if err != nil {
		return SnapshotHandle{Tech: "Direct", SourcePath: abs, Note: "findmnt unavailable; reading live filesystem", Cleanup: func() error { return nil }}, nil
	}
	parts := strings.Fields(strings.TrimSpace(string(mntOut)))
	if len(parts) < 2 {
		return SnapshotHandle{Tech: "Direct", SourcePath: abs, Cleanup: func() error { return nil }}, nil
	}
	srcDev, mntRoot := parts[0], parts[1]

	// Check if srcDev is an LVM logical volume.
	lvOut, err := exec.CommandContext(ctx, "lvs", "--noheadings", "-o", "vg_name,lv_name", srcDev).Output()
	if err != nil {
		return SnapshotHandle{Tech: "Direct", SourcePath: abs, Note: "Not an LVM volume; reading live filesystem", Cleanup: func() error { return nil }}, nil
	}
	lvFields := strings.Fields(strings.TrimSpace(string(lvOut)))
	if len(lvFields) < 2 {
		return SnapshotHandle{Tech: "Direct", SourcePath: abs, Cleanup: func() error { return nil }}, nil
	}
	vgName, lvName := lvFields[0], lvFields[1]
	snapName := fmt.Sprintf("dxvault_snap_%d", time.Now().Unix())
	snapDev := fmt.Sprintf("/dev/%s/%s", vgName, snapName)

	if out, err := exec.CommandContext(ctx, "lvcreate", "-s", "-L", "1G", "-n", snapName, fmt.Sprintf("%s/%s", vgName, lvName)).CombinedOutput(); err != nil {
		return SnapshotHandle{
			Tech:       "Direct",
			SourcePath: abs,
			Note:       fmt.Sprintf("lvcreate failed (%s); reading live filesystem", strings.TrimSpace(string(out))),
			Cleanup:    func() error { return nil },
		}, nil
	}

	mntDir, err := os.MkdirTemp("", "dxvault-lvm-*")
	if err != nil {
		_ = exec.Command("lvremove", "-f", snapDev).Run()
		return SnapshotHandle{}, err
	}

	if out, err := exec.CommandContext(ctx, "mount", "-o", "ro,nouuid", snapDev, mntDir).CombinedOutput(); err != nil {
		_ = os.RemoveAll(mntDir)
		_ = exec.Command("lvremove", "-f", snapDev).Run()
		return SnapshotHandle{
			Tech:       "Direct",
			SourcePath: abs,
			Note:       fmt.Sprintf("mount snapshot failed (%s); reading live filesystem", strings.TrimSpace(string(out))),
			Cleanup:    func() error { return nil },
		}, nil
	}

	rel, _ := filepath.Rel(mntRoot, abs)
	srcPath := filepath.Join(mntDir, rel)
	cleanup := func() error {
		_ = exec.Command("umount", mntDir).Run()
		_ = os.RemoveAll(mntDir)
		return exec.Command("lvremove", "-f", snapDev).Run()
	}

	return SnapshotHandle{
		Tech:        "LVM",
		SourcePath:  srcPath,
		BlockDevice: snapDev,
		Cleanup:     cleanup,
	}, nil
}
