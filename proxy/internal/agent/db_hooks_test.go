package agent

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestResolveAppQuiesceCommands(t *testing.T) {
	pgLook := func(bin string) (string, error) {
		if bin == "psql" {
			return "/usr/bin/psql", nil
		}
		return "", errors.New("not found")
	}
	pg := ResolveAppQuiesceCommands(QuiesceConfig{Mode: "auto"}, pgLook)
	if pg.Engine != "PostgreSQL" || pg.PreCmd == "" || pg.PostCmd == "" {
		t.Fatalf("expected PostgreSQL hook spec, got %+v", pg)
	}

	myLook := func(bin string) (string, error) {
		if bin == "mysql" {
			return "/usr/bin/mysql", nil
		}
		return "", errors.New("not found")
	}
	my := ResolveAppQuiesceCommands(QuiesceConfig{Mode: "auto"}, myLook)
	if my.Engine != "MySQL/MariaDB" || my.PostCmd == "" {
		t.Fatalf("expected MySQL hook spec, got %+v", my)
	}

	none := ResolveAppQuiesceCommands(QuiesceConfig{Mode: "auto"}, func(string) (string, error) {
		return "", errors.New("not found")
	})
	if none.Engine != "" {
		t.Fatalf("expected empty hook spec when no DB present, got %+v", none)
	}
}

func TestPrepareAppQuiesceCustomScript(t *testing.T) {
	dir := t.TempDir()
	marker := filepath.Join(dir, "quiesce.txt")
	eng, thaw, err := PrepareAppQuiesce(context.Background(), QuiesceConfig{
		Mode:       "custom",
		PreScript:  "echo PRE > \"" + marker + "\"",
		PostScript: "echo POST >> \"" + marker + "\"",
	})
	if err != nil || eng != "custom" {
		t.Fatalf("PrepareAppQuiesce failed: eng=%q err=%v", eng, err)
	}
	thaw()
	raw, _ := os.ReadFile(marker)
	if len(raw) == 0 {
		t.Fatal("expected custom pre/post quiesce marker output")
	}
}
