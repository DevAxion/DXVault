//go:build !windows

package agent

import "os"

func fileAttributes(string) uint32     { return 0 }
func setFileAttributes(string, uint32) {}
func readACL(string) string            { return "" }
func writeACL(string, string) error    { return nil }
func clearReadOnly(p string) {
	if st, err := os.Stat(p); err == nil && st.Mode().Perm()&0o200 == 0 {
		_ = os.Chmod(p, st.Mode().Perm()|0o200)
	}
}
