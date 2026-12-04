//go:build !linux

package repo

// On non-Linux platforms only the read-only file attribute is used.
func setImmutable(path string, on bool) error { return nil }

func isImmutable(path string) bool { return false }

// ImmutabilitySupported reports whether kernel-level WORM (chattr +i) is available.
func ImmutabilitySupported() bool { return false }
