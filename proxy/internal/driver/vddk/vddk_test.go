package vddk

import "testing"

func TestResolveTransportChain(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"", "san:hotadd:nbdssl:nbd"},
		{"auto", "san:hotadd:nbdssl:nbd"},
		{"SAN", "san"},
		{"hotadd", "hotadd"},
		{"nbdssl", "nbdssl:nbd"},
		{"nbd", "nbd"},
		{"san:hotadd", "san:hotadd"},
	}
	for _, tc := range cases {
		if got := ResolveTransportChain(tc.in); got != tc.want {
			t.Fatalf("ResolveTransportChain(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}
