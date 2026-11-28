package secrets

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestAcquireSpansHarvestHeld(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "secrets.env")
	slot := "b0b1b2b3b4b5b6b7"
	if err := os.WriteFile(path, []byte(EnvKey(slot, "CLAUDE_ORT")+"=sk-ant-ort01-old\n"), 0600); err != nil {
		t.Fatal(err)
	}
	st := Open(path)
	if !st.Acquire(slot) {
		t.Fatal("first acquire refused")
	}
	if st.Acquire("B0B1B2B3B4B5B6B7") {
		t.Fatal("second acquire of a held slot succeeded")
	}
	snap, err := st.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	if !snap[EnvKey(slot, "CLAUDE_ORT")].Busy {
		t.Fatal("held slot not busy in snapshot")
	}
	if err := st.Harvest(slot, func(cur []Slot) ([]Slot, error) { return cur, nil }); err != ErrBusy {
		t.Fatalf("Harvest on a held slot: %v", err)
	}
	err = st.HarvestHeld(slot, func(cur []Slot) ([]Slot, error) {
		return []Slot{{ID: slot, Kind: "CLAUDE_ORT", Live: "sk-ant-ort01-new"}}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	st.Release(slot)
	snap, err = st.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	if sl := snap[EnvKey(slot, "CLAUDE_ORT")]; sl.Busy || sl.Live != "sk-ant-ort01-new" {
		t.Fatalf("%+v", sl)
	}
	if !st.Acquire(slot) {
		t.Fatal("acquire after release refused")
	}
	st.Release(slot)
}

func TestReadSidecarRejectsSymlinkAndFIFO(t *testing.T) {
	slot := "b0b1b2b3b4b5b6b7"
	for _, sidecar := range []string{"secrets.disabled", "secrets.expires"} {
		t.Run(sidecar+"/symlink", func(t *testing.T) {
			dir := t.TempDir()
			outside := filepath.Join(t.TempDir(), "outside")
			if err := os.WriteFile(outside, []byte(slot+" 1900000000\n"), 0600); err != nil {
				t.Fatal(err)
			}
			storePath := filepath.Join(dir, "secrets.env")
			if err := os.WriteFile(storePath, []byte(EnvKey(slot, "CLAUDE_OAT")+"=sk-ant-oat01-live\n"), 0600); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(outside, filepath.Join(dir, sidecar)); err != nil {
				t.Fatal(err)
			}
			st := Open(storePath)
			if sidecar == "secrets.disabled" {
				if _, err := st.Disabled(); err == nil {
					t.Fatal("Disabled followed symlink sidecar")
				}
				if err := st.Disable(slot); err == nil {
					t.Fatal("Disable followed symlink sidecar")
				}
			} else {
				if _, err := st.Expires(); err == nil {
					t.Fatal("Expires followed symlink sidecar")
				}
				if err := st.SetExpiry(slot, time.Now().Add(time.Hour)); err == nil {
					t.Fatal("SetExpiry followed symlink sidecar")
				}
			}
			if _, err := st.Snapshot(); err == nil {
				t.Fatal("Snapshot followed symlink sidecar")
			}
		})
		t.Run(sidecar+"/fifo", func(t *testing.T) {
			dir := t.TempDir()
			storePath := filepath.Join(dir, "secrets.env")
			if err := os.WriteFile(storePath, []byte(EnvKey(slot, "CLAUDE_OAT")+"=sk-ant-oat01-live\n"), 0600); err != nil {
				t.Fatal(err)
			}
			if err := syscall.Mkfifo(filepath.Join(dir, sidecar), 0600); err != nil {
				t.Fatal(err)
			}
			st := Open(storePath)
			var err error
			if sidecar == "secrets.disabled" {
				_, err = st.Disabled()
			} else {
				_, err = st.Expires()
			}
			if err == nil || !strings.Contains(err.Error(), "not a regular file") {
				t.Fatalf("read FIFO sidecar: err = %v, want non-regular refusal", err)
			}
			if _, err := st.Snapshot(); err == nil || !strings.Contains(err.Error(), "not a regular file") {
				t.Fatalf("Snapshot on FIFO sidecar: err = %v, want non-regular refusal", err)
			}
		})
	}
}
