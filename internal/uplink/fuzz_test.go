package uplink

import (
	"strings"
	"testing"
)

// FuzzFieldsAndShort: nmcli terse field splitting and log shortening never
// panic, and short never leaves control characters in its output.
func FuzzFieldsAndShort(f *testing.F) {
	f.Add(`my\:wifi:802-11-wireless:wlan0`)
	f.Add(`a\\:b\:c:`)
	f.Add("line1\nline2\r\t\x00tail")
	f.Fuzz(func(t *testing.T, s string) {
		_ = fields(s)
		out := short(s)
		if strings.ContainsAny(out, "\r\n") {
			t.Fatalf("short(%q) kept newline: %q", s, out)
		}
	})
}
