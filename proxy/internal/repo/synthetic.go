package repo

import (
	"fmt"
	"io"
	"sort"
	"strings"
)

type byteInterval struct {
	Start int64
	End   int64
}

func mergeByteIntervals(ivs []byteInterval) []byteInterval {
	if len(ivs) == 0 {
		return nil
	}
	sort.Slice(ivs, func(i, j int) bool {
		if ivs[i].Start == ivs[j].Start {
			return ivs[i].End < ivs[j].End
		}
		return ivs[i].Start < ivs[j].Start
	})
	out := []byteInterval{ivs[0]}
	for _, iv := range ivs[1:] {
		last := &out[len(out)-1]
		if iv.Start <= last.End {
			if iv.End > last.End {
				last.End = iv.End
			}
		} else {
			out = append(out, iv)
		}
	}
	return out
}

// CreateSyntheticFull synthesizes a standalone full manifest ("raw-cbt" or "raw-ssh")
// from an existing incremental chain inside the repository with zero hypervisor traffic.
// Because chunks are content-addressed in chunks.idx, existing chunks are deduplicated automatically.
func (r *Repo) CreateSyntheticFull(sourceBackupID string) (BackupManifest, BackupStats, error) {
	src, err := r.FindBackup(sourceBackupID)
	if err != nil {
		return BackupManifest{}, BackupStats{}, err
	}
	if src.DiskFormat != "raw-cbt" && src.DiskFormat != "raw-ssh" && src.DiskFormat != "agent-raw" {
		return BackupManifest{}, BackupStats{}, fmt.Errorf("synthetic full yalnız blok backup-ları (raw-cbt / raw-ssh / agent-raw) üçündür (bu backup: %s)", src.DiskFormat)
	}
	chain, err := r.ResolveChain(sourceBackupID)
	if err != nil {
		return BackupManifest{}, BackupStats{}, fmt.Errorf("resolve chain for synthetic full: %w", err)
	}

	guestID, firmware, controller := src.GuestID, src.Firmware, src.Controller
	for i := len(chain) - 1; i >= 0; i-- {
		if guestID == "" {
			guestID = chain[i].GuestID
		}
		if firmware == "" {
			firmware = chain[i].Firmware
		}
		if controller == "" {
			controller = chain[i].Controller
		}
	}

	sess, err := r.BeginBackup(src.VMName, src.VMMoRef, src.TargetEndpoint, "synth-"+sourceBackupID)
	if err != nil {
		return BackupManifest{}, BackupStats{}, err
	}
	sess.SetChainMetadata("full", "", src.DiskFormat)
	sess.SetVMHardwareMetadata(guestID, firmware, controller)
	committed := false
	defer func() {
		if !committed {
			sess.Abort()
		}
	}()

	for diskIdx, srcDisk := range src.Disks {
		vd, err := r.OpenVirtualDisk(sourceBackupID, diskIdx)
		if err != nil {
			return BackupManifest{}, BackupStats{}, fmt.Errorf("open virtual disk #%d: %w", diskIdx, err)
		}

		var intervals []byteInterval
		for _, step := range chain {
			if diskIdx >= len(step.Disks) {
				continue
			}
			sd := step.Disks[diskIdx]
			if len(sd.Extents) > 0 {
				for _, ext := range sd.Extents {
					if ext.Length > 0 {
						intervals = append(intervals, byteInterval{Start: ext.Offset, End: ext.Offset + ext.Length})
					}
				}
			} else if len(sd.Chunks) > 0 {
				var cur int64
				for _, c := range sd.Chunks {
					cur += int64(c.RawLen)
				}
				if cur > 0 {
					intervals = append(intervals, byteInterval{Start: 0, End: cur})
				}
			}
		}

		merged := mergeByteIntervals(intervals)
		outDisk := ManifestDisk{
			Key:           srcDisk.Key,
			Label:         srcDisk.Label,
			FileName:      srcDisk.FileName,
			CapacityBytes: max(srcDisk.CapacityBytes, vd.Size()),
			ChangeID:      srcDisk.ChangeID,
		}

		for _, iv := range merged {
			length := iv.End - iv.Start
			if length <= 0 {
				continue
			}
			sr := io.NewSectionReader(vd, iv.Start, length)
			if _, err := sess.WriteExtent(&outDisk, iv.Start, sr); err != nil {
				_ = vd.Close()
				return BackupManifest{}, BackupStats{}, fmt.Errorf("synthesize extent %d..%d on disk #%d: %w", iv.Start, iv.End, diskIdx, err)
			}
		}
		_ = vd.Close()
		sess.AddDiskRecord(outDisk)
	}

	manifest, stats, err := sess.Commit()
	if err != nil {
		return BackupManifest{}, BackupStats{}, err
	}
	committed = true

	// Ensure created timestamp stays cleanly ordered strictly after sourceBackupID even on fast clocks.
	if !manifest.CreatedUTC.After(src.CreatedUTC) && strings.TrimSpace(src.BackupID) != "" {
		manifest.CreatedUTC = src.CreatedUTC.Add(1e6) // +1ms
	}
	return manifest, stats, nil
}
