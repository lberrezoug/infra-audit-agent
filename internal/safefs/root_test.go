package safefs

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// realRoot builds a directory with a regular file, a named pipe, a link and
// a subdirectory, served by Root.
func realRoot(t *testing.T) Root {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "file"), []byte("data"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(filepath.Join(dir, "pipe"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("file", filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	return NewRoot(dir)
}

// within fails the test when f does not return quickly (a blocked open).
func within(t *testing.T, f func() error) error {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- f() }()
	select {
	case err := <-done:
		return err
	case <-time.After(5 * time.Second):
		t.Fatal("call blocked")
		return nil
	}
}

func TestRootOpensOnlyRegularFilesWithoutBlocking(t *testing.T) {
	r := realRoot(t)
	tests := []struct {
		name    string
		dir     bool
		wantErr error
	}{
		{"file", false, nil},
		{"pipe", false, ErrUnsafe},
		{"link", false, ErrUnsafe},
		{"sub", false, ErrUnsafe},
		{"sub", true, nil},
		{"file", true, ErrUnsafe},
		{"pipe", true, ErrUnsafe},
		{"link", true, ErrUnsafe},
	}
	for _, tt := range tests {
		err := within(t, func() error {
			f, err := r.openNoFollow(tt.name, tt.dir)
			if err == nil {
				_ = f.Close()
			}
			return err
		})
		if (tt.wantErr == nil && err != nil) || (tt.wantErr != nil && !errors.Is(err, tt.wantErr)) {
			t.Errorf("openNoFollow(%q, dir %v) = %v, want %v", tt.name, tt.dir, err, tt.wantErr)
		}
	}
}

func TestReadFileOnRealRootRefusesPipeWithoutBlocking(t *testing.T) {
	r := realRoot(t)
	if b, err := ReadFile(r, "file", 1024); err != nil || string(b) != "data" {
		t.Fatalf("file: %q %v", b, err)
	}
	if err := within(t, func() error { _, err := ReadFile(r, "pipe", 1024); return err }); !errors.Is(err, ErrUnsafe) {
		t.Fatalf("pipe: %v", err)
	}
	if err := within(t, func() error { _, err := OpenDir(r, "pipe"); return err }); err == nil {
		t.Fatal("pipe opened as a directory")
	}
}

func TestRootKeepsLinkAwareStat(t *testing.T) {
	r := realRoot(t)
	info, err := fs.Lstat(r, "link")
	if err != nil || info.Mode()&fs.ModeSymlink == 0 {
		t.Fatalf("Lstat(link) = %v, %v", info, err)
	}
	if _, err := fs.ReadDir(r, "sub"); err != nil {
		t.Fatal(err)
	}
}

func TestAParentSwappedForALinkIsRefused(t *testing.T) {
	r := realRoot(t)
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "x"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(dir, filepath.Join(r.dir, "swapped")); err != nil {
		t.Fatal(err)
	}
	// Straight to the open, as when the link appears after the check of the parents.
	if f, err := r.openNoFollow("swapped/x", false); err == nil {
		_ = f.Close()
		t.Fatal("a linked parent was followed")
	}
	if err := os.WriteFile(filepath.Join(r.dir, "sub", "y"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := r.openNoFollow("sub/y", false)
	if err != nil {
		t.Fatal(err)
	}
	_ = f.Close()
}
