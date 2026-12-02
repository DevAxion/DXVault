package agent

import (
	"context"
	"fmt"
	"os/exec"
	"runtime"
	"strings"
)

// QuiesceConfig configures database / application-aware pre-freeze and post-thaw hooks.
type QuiesceConfig struct {
	Mode       string // "" (none), "auto", "postgres", "mysql", "mssql", "custom"
	PreScript  string
	PostScript string
}

// AppHookSpec describes the resolved OS commands used for application quiesce.
type AppHookSpec struct {
	Engine  string
	PreCmd  string
	PostCmd string
}

// ResolveAppQuiesceCommands inspects installed DB CLIs (or custom scripts) and returns pre/post commands.
func ResolveAppQuiesceCommands(cfg QuiesceConfig, lookPath func(string) (string, error)) AppHookSpec {
	if lookPath == nil {
		lookPath = exec.LookPath
	}
	mode := strings.ToLower(strings.TrimSpace(cfg.Mode))
	if mode == "" {
		return AppHookSpec{}
	}
	if mode == "custom" || strings.TrimSpace(cfg.PreScript) != "" {
		return AppHookSpec{Engine: "custom", PreCmd: strings.TrimSpace(cfg.PreScript), PostCmd: strings.TrimSpace(cfg.PostScript)}
	}

	if mode == "postgres" || mode == "auto" {
		if p, err := lookPath("psql"); err == nil && p != "" {
			return AppHookSpec{
				Engine:  "PostgreSQL",
				PreCmd:  `psql -U postgres -v ON_ERROR_STOP=1 -c "CHECKPOINT; SELECT pg_backup_start('dxvault', true);"`,
				PostCmd: `psql -U postgres -c "SELECT pg_backup_stop();"`,
			}
		}
	}
	if mode == "mysql" || mode == "auto" {
		if p, err := lookPath("mysql"); err == nil && p != "" {
			return AppHookSpec{
				Engine:  "MySQL/MariaDB",
				PreCmd:  `mysql -e "FLUSH TABLES WITH READ LOCK;"`,
				PostCmd: `mysql -e "UNLOCK TABLES;"`,
			}
		}
	}
	if mode == "mssql" || mode == "auto" {
		if p, err := lookPath("sqlcmd"); err == nil && p != "" {
			return AppHookSpec{
				Engine:  "MSSQL",
				PreCmd:  `sqlcmd -Q "CHECKPOINT;"`,
				PostCmd: ``,
			}
		}
	}
	return AppHookSpec{}
}

// PrepareAppQuiesce executes the pre-backup DB/script quiesce hook and returns a thaw cleanup callback.
func PrepareAppQuiesce(ctx context.Context, cfg QuiesceConfig) (engine string, thaw func(), err error) {
	spec := ResolveAppQuiesceCommands(cfg, exec.LookPath)
	if spec.Engine == "" {
		return "", func() {}, nil
	}
	if spec.PreCmd != "" {
		if runErr := runShellCommand(ctx, spec.PreCmd); runErr != nil {
			return spec.Engine, func() {}, fmt.Errorf("app-quiesce (%s) pre-hook failed: %w", spec.Engine, runErr)
		}
	}
	thawFn := func() {
		if spec.PostCmd != "" {
			_ = runShellCommand(context.Background(), spec.PostCmd)
		}
	}
	return spec.Engine, thawFn, nil
}

func runShellCommand(ctx context.Context, command string) error {
	var cmd *exec.Cmd
	if runtime.GOOS == "windows" {
		cmd = exec.CommandContext(ctx, "powershell", "-NoProfile", "-NonInteractive", "-Command", command)
	} else {
		cmd = exec.CommandContext(ctx, "sh", "-c", command)
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}
