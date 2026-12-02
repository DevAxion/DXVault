//go:build !linux || !cgo || !vddk

package vddk

import "context"

// Available reports whether VDDK native transport is compiled and ready.
func Available() bool {
	return false
}

// SupportedTransports returns the active VDDK transport modes if available.
func SupportedTransports() []string {
	return nil
}

// Open connects to a VMware snapshot disk using VDDK (stub when built without -tags vddk).
func Open(_ context.Context, _ Config) (DiskReader, error) {
	return nil, ErrUnavailable
}
