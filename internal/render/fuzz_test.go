package render

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// FuzzEnvLines: arbitrary env files must never panic, and emitted keys must
// never contain newlines or equals signs.
func FuzzEnvLines(f *testing.F) {
	f.Add("PI_IP=10.77.0.1\n# comment\nAGENT_DNS='fakeip'\n")
	f.Add("HOUSE_IF=\"eth1\"\nEMPTY=\n")
	f.Add("bad line\nKEY=val#comment\n")
	f.Fuzz(func(t *testing.T, text string) {
		if len(text) > 32<<10 {
			return
		}
		p := filepath.Join(t.TempDir(), "test.env")
		if err := os.WriteFile(p, []byte(text), 0600); err != nil {
			t.Fatal(err)
		}
		_ = EnvLines(p, func(n int, key, val string) error {
			if n < 1 {
				t.Fatalf("invalid line number %d", n)
			}
			if strings.ContainsAny(key, "=\r\n") {
				t.Fatalf("invalid key %q on line %d", key, n)
			}
			return nil
		})
	})
}

// FuzzParsePorts: arbitrary port specs never panic, and any accepted nft
// port list contains only digits, commas, hyphens, and spaces (never nft
// syntax or newlines).
func FuzzParsePorts(f *testing.F) {
	f.Add("tcp:443 udp:53 tcp:8000-8080")
	f.Add("tcp:0")
	f.Add("tcp:65536")
	f.Add("tcp:100-50")
	f.Add("")
	f.Fuzz(func(t *testing.T, spec string) {
		tcp, udp, err := ParsePorts(spec)
		if err != nil {
			return
		}
		for _, out := range []string{tcp, udp} {
			for i := 0; i < len(out); i++ {
				c := out[i]
				if !((c >= '0' && c <= '9') || c == ',' || c == '-' || c == ' ') {
					t.Fatalf("ParsePorts(%q) emitted unexpected byte %q in %q", spec, c, out)
				}
			}
		}
	})
}
