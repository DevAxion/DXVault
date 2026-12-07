package repo

import (
	"testing"
	"time"
)

func TestKeepWithinDaysKeepsEveryBackupInWindow(t *testing.T) {
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	var bs []BackupManifest
	// one backup every 2 hours for 90 days
	for i := 0; i < 90*12; i++ {
		bs = append(bs, BackupManifest{BackupID: now.Add(-time.Duration(i) * 2 * time.Hour).Format(time.RFC3339), CreatedUTC: now.Add(-time.Duration(i) * 2 * time.Hour)})
	}
	kept := map[string]bool{}
	for _, id := range selectGFSKeptIDs(bs, RetentionPolicy{KeepWithinDays: 60, KeepMonthly: 12}) {
		kept[id] = true
	}
	inWindow := 0
	for _, b := range bs {
		if now.Sub(b.CreatedUTC) <= 60*24*time.Hour {
			inWindow++
			if !kept[b.BackupID] {
				t.Fatalf("backup %s inside 60 days was not kept", b.BackupID)
			}
		}
	}
	// outside the window only the monthly representatives survive
	if extra := len(kept) - inWindow; extra < 1 || extra > 2 {
		t.Fatalf("expected 1-2 monthly points outside window, got %d", extra)
	}
}
