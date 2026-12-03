package fakeip

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestInitJournalDescriptorChecks(t *testing.T) {
	t.Run("missing journal is no-op", func(t *testing.T) {
		dir := t.TempDir()
		p := filepath.Join(dir, "fakeip.journal")
		if err := InitJournal(p); err != nil {
			t.Fatalf("unexpected error on missing journal: %v", err)
		}
		if _, err := os.Lstat(p); !os.IsNotExist(err) {
			t.Fatalf("InitJournal created a missing journal: %v", err)
		}
	})
	t.Run("symlink rejected", func(t *testing.T) {
		dir := t.TempDir()
		target := filepath.Join(dir, "target")
		if err := os.WriteFile(target, []byte("keep"), 0600); err != nil {
			t.Fatal(err)
		}
		p := filepath.Join(dir, "fakeip.journal")
		if err := os.Symlink(target, p); err != nil {
			t.Fatal(err)
		}
		if err := InitJournal(p); err == nil {
			t.Fatal("InitJournal accepted a symlink")
		}
		fi, err := os.Lstat(target)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != 0600 {
			t.Fatalf("target mode changed to %o", fi.Mode().Perm())
		}
	})
	t.Run("hardlink rejected", func(t *testing.T) {
		dir := t.TempDir()
		target := filepath.Join(dir, "target")
		if err := os.WriteFile(target, []byte("keep"), 0600); err != nil {
			t.Fatal(err)
		}
		p := filepath.Join(dir, "fakeip.journal")
		if err := os.Link(target, p); err != nil {
			t.Fatal(err)
		}
		if err := InitJournal(p); err == nil {
			t.Fatal("InitJournal accepted a hardlink")
		}
	})
	t.Run("fifo rejected without blocking", func(t *testing.T) {
		dir := t.TempDir()
		p := filepath.Join(dir, "fakeip.journal")
		if err := syscall.Mkfifo(p, 0600); err != nil {
			t.Fatal(err)
		}
		if err := InitJournal(p); err == nil {
			t.Fatal("InitJournal accepted a FIFO")
		}
	})
	t.Run("directory rejected", func(t *testing.T) {
		dir := t.TempDir()
		p := filepath.Join(dir, "fakeip.journal")
		if err := os.Mkdir(p, 0755); err != nil {
			t.Fatal(err)
		}
		if err := InitJournal(p); err == nil {
			t.Fatal("InitJournal accepted a directory")
		}
	})
	t.Run("regular file repaired to 0640", func(t *testing.T) {
		dir := t.TempDir()
		p := filepath.Join(dir, "fakeip.journal")
		if err := os.WriteFile(p, []byte("1\t198.18.0.1\texample.com\n"), 0600); err != nil {
			t.Fatal(err)
		}
		if err := InitJournal(p); err != nil {
			t.Fatalf("InitJournal failed on plain file: %v", err)
		}
		fi, err := os.Lstat(p)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != journalMode {
			t.Fatalf("mode %o, want %o", fi.Mode().Perm(), journalMode)
		}
	})
}
