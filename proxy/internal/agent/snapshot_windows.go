//go:build windows

package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os/exec"
	"path/filepath"
	"strings"
)

func SnapshotTechName() string { return "VSS" }

func DiscoverVolumes(ctx context.Context) []VolumeInfo {
	ps := `Get-CimInstance Win32_LogicalDisk -Filter "DriveType=3" | Select-Object DeviceID, VolumeName, FileSystem, Size, FreeSpace | ConvertTo-Json -Compress`
	cmd := exec.CommandContext(ctx, "powershell", "-NoProfile", "-NonInteractive", "-Command", ps)
	out, err := cmd.Output()
	if err != nil {
		return nil
	}
	trimmed := bytes.TrimSpace(out)
	if len(trimmed) == 0 {
		return nil
	}

	type rawDisk struct {
		DeviceID   string `json:"DeviceID"`
		VolumeName string `json:"VolumeName"`
		FileSystem string `json:"FileSystem"`
		Size       int64  `json:"Size"`
		FreeSpace  int64  `json:"FreeSpace"`
	}
	var items []rawDisk
	if trimmed[0] == '[' {
		_ = json.Unmarshal(trimmed, &items)
	} else {
		var single rawDisk
		if json.Unmarshal(trimmed, &single) == nil {
			items = append(items, single)
		}
	}

	outList := make([]VolumeInfo, 0, len(items))
	for _, it := range items {
		outList = append(outList, VolumeInfo{
			Path:       it.DeviceID + `\`,
			Label:      it.VolumeName,
			FSType:     it.FileSystem,
			TotalBytes: it.Size,
			FreeBytes:  it.FreeSpace,
		})
	}
	return outList
}

func acquirePlatformSnapshot(ctx context.Context, targetPath string) (SnapshotHandle, error) {
	abs, err := filepath.Abs(targetPath)
	if err != nil {
		return SnapshotHandle{}, err
	}
	vol := filepath.VolumeName(abs)
	if vol == "" {
		return SnapshotHandle{Tech: "Direct", SourcePath: abs, Cleanup: func() error { return nil }}, nil
	}
	volRoot := vol + `\`
	rel := strings.TrimPrefix(abs, volRoot)

	// Create a Windows VSS shadow copy via WMI/CIM (requires Administrator privileges).
	createPS := fmt.Sprintf(
		`$r = (Invoke-CimMethod -ClassName Win32_ShadowCopy -MethodName Create -Arguments @{Volume='%s'; Context='ClientAccessible'}); if ($r.ReturnValue -ne 0) { throw "VSS ReturnValue=$($r.ReturnValue)" }; $s = Get-CimInstance Win32_ShadowCopy -Filter "ID='$($r.ShadowID)'"; Write-Output "$($r.ShadowID)|$($s.DeviceObject)"`,
		strings.ReplaceAll(volRoot, "'", "''"),
	)
	cmd := exec.CommandContext(ctx, "powershell", "-NoProfile", "-NonInteractive", "-Command", createPS)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return SnapshotHandle{
			Tech:       "Direct",
			SourcePath: abs,
			Note:       fmt.Sprintf("VSS unavailable (%v); reading live filesystem", strings.TrimSpace(string(out))),
			Cleanup:    func() error { return nil },
		}, nil
	}

	parts := strings.SplitN(strings.TrimSpace(string(out)), "|", 2)
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return SnapshotHandle{
			Tech:       "Direct",
			SourcePath: abs,
			Note:       "VSS output unexpected; reading live filesystem",
			Cleanup:    func() error { return nil },
		}, nil
	}

	shadowID := strings.TrimSpace(parts[0])
	deviceObj := strings.TrimRight(strings.TrimSpace(parts[1]), `\`)
	srcPath := deviceObj + `\`
	if rel != "" {
		srcPath = filepath.Join(srcPath, rel)
	}

	cleanup := func() error {
		delPS := fmt.Sprintf(`Get-CimInstance Win32_ShadowCopy -Filter "ID='%s'" | Remove-CimInstance`, strings.ReplaceAll(shadowID, "'", "''"))
		return exec.Command("powershell", "-NoProfile", "-NonInteractive", "-Command", delPS).Run()
	}

	return SnapshotHandle{
		Tech:        "VSS",
		SourcePath:  srcPath,
		BlockDevice: deviceObj,
		Cleanup:     cleanup,
	}, nil
}
