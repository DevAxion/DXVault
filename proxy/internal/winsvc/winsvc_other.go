//go:build !windows

package winsvc

import (
	"context"
	"errors"
)

func IsWindowsService() bool { return false }

func RunService(_ string, run func(ctx context.Context) error) error {
	return run(context.Background())
}

func InstallAndStart(_, _, _, _ string, _ ...string) error {
	return errors.New("Windows Service installation is only supported on Windows")
}

func Uninstall(_ string) error {
	return errors.New("Windows Service uninstallation is only supported on Windows")
}
