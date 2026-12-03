package observe

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// withStateLock must refuse a symlink or FIFO at observe.json.lock rather
// than following it or running fn unlocked.
func TestWithStateLockRefusesSymlinkAndFIFO(t *testing.T) {
	t.Run("symlink", func(t *testing.T) {
		dir := t.TempDir()
		victim := filepath.Join(dir, "victim")
		if err := os.WriteFile(victim, []byte("keep"), 0600); err != nil {
			t.Fatal(err)
		}
		statePath := filepath.Join(dir, "observe.json")
		if err := os.Symlink(victim, statePath+".lock"); err != nil {
			t.Fatal(err)
		}
		o := &Observer{StatePath: statePath}
		ran := false
		err := o.withStateLock(func() error {
			ran = true
			return nil
		})
		if err == nil || ran {
			t.Fatalf("symlink lock accepted: err=%v ran=%v", err, ran)
		}
	})
	t.Run("fifo", func(t *testing.T) {
		dir := t.TempDir()
		statePath := filepath.Join(dir, "observe.json")
		if err := syscall.Mkfifo(statePath+".lock", 0640); err != nil {
			t.Fatal(err)
		}
		o := &Observer{StatePath: statePath}
		ran := false
		err := o.withStateLock(func() error {
			ran = true
			return nil
		})
		if err == nil || ran {
			t.Fatalf("fifo lock accepted: err=%v ran=%v", err, ran)
		}
	})
	t.Run("regular file saves cleanly", func(t *testing.T) {
		dir := t.TempDir()
		statePath := filepath.Join(dir, "observe.json")
		o := &Observer{StatePath: statePath}
		if err := o.Save(&State{}); err != nil {
			t.Fatalf("Save failed: %v", err)
		}
		fi, err := os.Lstat(statePath)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != 0640 {
			t.Fatalf("mode %o, want 0640", fi.Mode().Perm())
		}
	})
}
