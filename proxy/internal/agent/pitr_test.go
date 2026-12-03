package agent

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/devaxion/dxvault/proxy/internal/repo"
)

func TestPostgreSQLWALArchivingAndPointInTimeCutoffRestore(t *testing.T) {
	rp, err := repo.Init(t.TempDir(), "pitr-pass")
	if err != nil {
		t.Fatal(err)
	}
	defer rp.Close()

	walDir := t.TempDir()
	t1 := time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)
	t2 := time.Date(2026, 12, 2, 10, 15, 0, 0, time.UTC)
	t3 := time.Date(2026, 12, 2, 10, 45, 0, 0, time.UTC) // After target cutoff!

	writeWAL := func(name string, content string, mtime time.Time) {
		p := filepath.Join(walDir, name)
		if err := os.WriteFile(p, []byte(content), 0o640); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(p, mtime, mtime); err != nil {
			t.Fatal(err)
		}
	}

	writeWAL("000000010000000000000001", "WAL-SEG-1", t1)
	writeWAL("000000010000000000000002", "WAL-SEG-2", t2)

	res1, err := ArchiveWALSegments(context.Background(), rp, PITRArchiveConfig{
		Engine:   "postgres",
		HostName: "pg-prod-01",
		LogDir:   walDir,
	})
	if err != nil {
		t.Fatalf("ArchiveWALSegments #1 failed: %v", err)
	}
	if res1.SegmentsArchived != 2 {
		t.Fatalf("expected 2 segments archived, got %d", res1.SegmentsArchived)
	}

	// Second run with no new segments must archive 0.
	resIdle, err := ArchiveWALSegments(context.Background(), rp, PITRArchiveConfig{
		Engine:   "postgres",
		HostName: "pg-prod-01",
		LogDir:   walDir,
	})
	if err != nil || resIdle.SegmentsArchived != 0 {
		t.Fatalf("expected 0 new segments on second scan, got %+v err=%v", resIdle, err)
	}

	// Add a third WAL segment occurring AFTER target recovery time.
	writeWAL("000000010000000000000003", "WAL-SEG-3-AFTER-DROP-TABLE", t3)
	res2, err := ArchiveWALSegments(context.Background(), rp, PITRArchiveConfig{
		Engine:   "postgres",
		HostName: "pg-prod-01",
		LogDir:   walDir,
	})
	if err != nil || res2.SegmentsArchived != 1 {
		t.Fatalf("expected 1 new segment archived, got %+v err=%v", res2, err)
	}

	outDir := filepath.Join(t.TempDir(), "pitr-out")
	cutoff := time.Date(2026, 12, 2, 10, 20, 0, 0, time.UTC)
	restored, err := RestoreDBPointInTime(context.Background(), rp, PITRRestoreConfig{
		Engine:     "postgres",
		HostName:   "pg-prod-01",
		TargetTime: cutoff,
		OutDir:     outDir,
	})
	if err != nil {
		t.Fatalf("RestoreDBPointInTime failed: %v", err)
	}
	if len(restored.RestoredSegments) != 2 || restored.SkippedAfterTarget != 1 {
		t.Fatalf("expected 2 restored segments and 1 skipped post-target, got %+v", restored)
	}
	if _, err := os.Stat(filepath.Join(outDir, "recovery.signal")); err != nil {
		t.Fatalf("missing recovery.signal: %v", err)
	}
	confBytes, err := os.ReadFile(restored.RecoveryConfigPath)
	if err != nil || !strings.Contains(string(confBytes), "recovery_target_time = '2026-12-02 10:20:00.000Z'") {
		t.Fatalf("unexpected recovery config %q: %v", string(confBytes), err)
	}
}
