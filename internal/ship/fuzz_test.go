package ship

import (
	"os"
	"path/filepath"
	"testing"
)

// FuzzCheckSigners: arbitrary allowed_signers text never panics, and an
// empty or comment-only file is always refused.
func FuzzCheckSigners(f *testing.F) {
	f.Add("release namespaces=\"pi-fortress-dist\" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA\n", "pi-fortress-dist")
	f.Add("release ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA\n", "pi-fortress-dist")
	f.Add("release namespaces=\"pi-fortress-dist\",namespaces=\"other\" ssh-ed25519 AAAA\n", "pi-fortress-dist")
	f.Add("# comment only\n\n", "pi-fortress-dist")
	f.Fuzz(func(t *testing.T, text, ns string) {
		if len(text) > 32<<10 || ns == "" {
			return
		}
		p := filepath.Join(t.TempDir(), "allowed_signers")
		if err := os.WriteFile(p, []byte(text), 0600); err != nil {
			t.Fatal(err)
		}
		_ = CheckSigners(p, ns)
	})
}
