package backup

import (
	"bytes"
	"testing"
)

// FuzzRead: arbitrary bytes passed to backup.Read must never panic, and any
// archive accepted must contain only safeName paths whose manifest schema
// matches the supported version.
func FuzzRead(f *testing.F) {
	f.Add([]byte{})
	f.Add([]byte{0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00})
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 256<<10 {
			return
		}
		a, err := Read(bytes.NewReader(data))
		if err != nil {
			return
		}
		for name := range a.Body {
			if !safeName(name) {
				t.Fatalf("Read accepted unsafe path %q", name)
			}
		}
		if a.Manifest.Schema > Schema {
			t.Fatalf("Read accepted future schema %d > %d", a.Manifest.Schema, Schema)
		}
	})
}
