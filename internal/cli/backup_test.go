package cli

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"pi-fortress/internal/backup"
)

// An operator often takes a backup immediately before a risky step. The
// file that the backup writes over is the last known good one. If the
// code opens the destination O_TRUNC before it reads one source, any
// failure leaves the operator with neither archive. Examples: a file
// that stat fails on, a full disk, an interrupted read.
func TestBackupOutKeepsThePreviousArchiveWhenTheNewOneFails(t *testing.T) {
	dir := t.TempDir()
	etc := filepath.Join(dir, "etc")
	pol := filepath.Join(dir, "policy")
	for _, d := range []string{etc, pol} {
		if err := os.MkdirAll(d, 0755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(etc, "net.env"), []byte("INT_IF=eth0\n"), 0644); err != nil {
		t.Fatal(err)
	}
	// A self-referential symlink is in the location of a policy list: stat
	// fails with ELOOP. Thus the enumeration of the sources fails after the
	// code has opened the destination.
	loop := filepath.Join(pol, "blacklist.domains")
	if err := os.Symlink(loop, loop); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "pf-backup.tar.gz")
	const good = "the last good backup"
	if err := os.WriteFile(out, []byte(good), 0600); err != nil {
		t.Fatal(err)
	}
	if code := runBackup([]string{"-etc", etc, "-policy", pol, "-out", out}, io.Discard, io.Discard); code == 0 {
		t.Fatal("pf backup reported success while it could not read its sources")
	}
	got, err := os.ReadFile(out)
	if err != nil {
		t.Fatalf("the previous archive is gone: %v", err)
	}
	if string(got) != good {
		t.Fatalf("a failed backup replaced the previous archive:\n got %q\nwant %q", got, good)
	}
}

// The success path must also end with the archive at the name that the
// operator gave. Only the operator can read it.
func TestBackupOutWritesTheArchiveItPromised(t *testing.T) {
	dir := t.TempDir()
	etc := filepath.Join(dir, "etc")
	pol := filepath.Join(dir, "policy")
	for _, d := range []string{etc, pol} {
		if err := os.MkdirAll(d, 0755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(etc, "net.env"), []byte("INT_IF=eth0\n"), 0644); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "pf-backup.tar.gz")
	if code := runBackup([]string{"-etc", etc, "-policy", pol, "-out", out}, io.Discard, io.Discard); code != 0 {
		t.Fatalf("pf backup failed with %d", code)
	}
	st, err := os.Stat(out)
	if err != nil {
		t.Fatal(err)
	}
	if st.Size() == 0 {
		t.Fatal("pf backup left an empty archive")
	}
	if st.Mode().Perm() != 0600 {
		t.Fatalf("archive mode %v, want 0600", st.Mode().Perm())
	}
	if ents, err := os.ReadDir(dir); err != nil {
		t.Fatal(err)
	} else if len(ents) != 3 {
		t.Fatalf("staging files left behind: %v", ents)
	}
}

func TestRestoreSanitizesTerminalOutput(t *testing.T) {
	dir := t.TempDir()
	body := []byte("INT_IF=eth0\n")
	sum := sha256.Sum256(body)
	man := backup.Manifest{
		Schema:   backup.Schema,
		Taken:    "2026-09-09T12:00:00Z\x1b[31mRED\r\nFAKE",
		Host:     "pi\x1b]0;title\x07\x9b31m",
		Revision: "abc\x1b[2Jdef123456",
		Files: []backup.File{{
			Name:   "etc/net.env",
			Size:   int64(len(body)),
			Mode:   0600,
			SHA256: hex.EncodeToString(sum[:]),
		}},
		Excluded: []backup.Exclusion{{
			What: "secrets\x1b[31m\x7f",
			Redo: "mint\x9b0m\nfake-line",
		}},
	}
	mj, err := json.Marshal(man)
	if err != nil {
		t.Fatal(err)
	}
	archivePath := filepath.Join(dir, "crafted.tar.gz")
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, entry := range []struct {
		name string
		data []byte
	}{
		{backup.ManifestName, mj},
		{"etc/net.env", body},
	} {
		if err := tw.WriteHeader(&tar.Header{Typeflag: tar.TypeReg, Name: entry.name, Mode: 0600, Size: int64(len(entry.data))}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(entry.data); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(archivePath, buf.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}

	var out, errb bytes.Buffer
	code := runRestore([]string{
		"-in", archivePath,
		"-etc", filepath.Join(dir, "etc"),
		"-policy", filepath.Join(dir, "policy"),
	}, &out, &errb)
	if code != 0 {
		t.Fatalf("runRestore code=%d stderr=%q", code, errb.String())
	}
	got := out.String()
	for _, r := range got {
		if r == '\n' {
			continue
		}
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) {
			t.Fatalf("control rune %U leaked to stdout: %q", r, got)
		}
	}
	if !strings.Contains(got, "1 files would change; nothing written.") {
		t.Fatalf("unexpected stdout: %q", got)
	}
}
