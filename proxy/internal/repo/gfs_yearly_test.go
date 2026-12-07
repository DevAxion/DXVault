package repo

import (
	"sort"
	"testing"
	"time"
)

func TestGFSYearlyKeepsNewestBackupOfEachYear(t *testing.T) {
	var bs []BackupManifest
	// Monthly backups (15th, noon local) from Jan 2023 to Dec 2026.
	for y := 2023; y <= 2026; y++ {
		for m := 1; m <= 12; m++ {
			ts := time.Date(y, time.Month(m), 15, 12, 0, 0, 0, time.Local).UTC()
			bs = append(bs, BackupManifest{BackupID: ts.Format("2006-01"), CreatedUTC: ts})
		}
	}
	kept := selectGFSKeptIDs(bs, RetentionPolicy{KeepMonthly: 6, KeepYearly: 3})
	sort.Strings(kept)
	want := []string{"2024-12", "2025-12", "2026-07", "2026-08", "2026-09", "2026-10", "2026-11", "2026-12"}
	if len(kept) != len(want) {
		t.Fatalf("kept %v, want %v", kept, want)
	}
	for i := range want {
		if kept[i] != want[i] {
			t.Fatalf("kept %v, want %v", kept, want)
		}
	}
	// Yearly alone also counts as a policy (no fallback to keep-last 1).
	if k := selectGFSKeptIDs(bs, RetentionPolicy{KeepYearly: 10}); len(k) != 4 {
		t.Fatalf("yearly=10 over 4 years kept %d", len(k))
	}
}
