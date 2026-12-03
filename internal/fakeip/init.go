package fakeip

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// InitJournal repairs ownership and permissions of an existing fake-IP
// journal through an open file descriptor, using the owner and group of its
// parent directory and journalMode (0640). A missing journal is not an error:
// pf dns creates it on demand inside the setgid directory.
//
// apply runs this as root on each pass. Opening without following symlinks
// and verifying a plain single-link regular file avoids acting on whatever
// pf-dns could place at that path.
func InitJournal(path string) error {
	dir, base := filepath.Dir(path), filepath.Base(path)
	if base == "" || base == "." || base == "/" || base == ".." {
		return fmt.Errorf("fakeip: invalid journal path %q", path)
	}
	di, err := os.Lstat(dir)
	if err != nil {
		return fmt.Errorf("fakeip: stat %s: %w", dir, err)
	}
	if !di.IsDir() {
		return fmt.Errorf("fakeip: %s is not a directory", dir)
	}
	dirSt, ok := di.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("fakeip: no owner for %s", dir)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return fmt.Errorf("fakeip: open %s: %w", dir, err)
	}
	defer root.Close()
	f, err := root.OpenFile(base, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("fakeip: open %s: %w", path, err)
	}
	fi, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return fmt.Errorf("fakeip: stat %s: %w", path, err)
	}
	if !fi.Mode().IsRegular() {
		_ = f.Close()
		return fmt.Errorf("fakeip: %s is not a regular file", path)
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok && st.Nlink > 1 {
		_ = f.Close()
		return fmt.Errorf("fakeip: %s has %d links", path, st.Nlink)
	}
	err = f.Chown(int(dirSt.Uid), int(dirSt.Gid))
	if err == nil {
		err = f.Chmod(journalMode)
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}
