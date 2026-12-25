package safefs

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
	"testing/fstest"
)

func walkNames(t *testing.T, fsys fs.FS, root string, max int, skip string) ([]string, Walked, error) {
	t.Helper()
	var names []string
	w, err := Walk(context.Background(), fsys, root, max, func(name string, d fs.DirEntry) error {
		names = append(names, name)
		if name == skip {
			return fs.SkipDir
		}
		return nil
	})
	sort.Strings(names)
	return names, w, err
}

func TestWalkVisitsTheTreeWithoutLinks(t *testing.T) {
	m := fstest.MapFS{
		"r/a.php":     {},
		"r/d/b.php":   {},
		"r/d/e/c.php": {},
		"r/skip/x":    {},
		"r/link":      {Data: []byte("/"), Mode: fs.ModeSymlink},
		"other/y":     {},
	}
	names, w, err := walkNames(t, m, "r", 100, "r/skip")
	want := []string{"r/a.php", "r/d", "r/d/b.php", "r/d/e", "r/d/e/c.php", "r/link", "r/skip"}
	if err != nil || len(names) != len(want) || w.Unreadable != 0 {
		t.Fatalf("names %v, walked %+v, err %v", names, w, err)
	}
	for i := range want {
		if names[i] != want[i] {
			t.Fatalf("names %v, want %v", names, want)
		}
	}
}

func TestWalkStopsAtTheBound(t *testing.T) {
	m := fstest.MapFS{}
	for i := range 1000 {
		m["r/big/f"+strconv.Itoa(i)] = &fstest.MapFile{}
	}
	_, w, err := walkNames(t, m, "r", 10, "")
	if !errors.Is(err, ErrLimit) || w.Entries > 11 {
		t.Fatalf("walked %+v, err %v", w, err)
	}
}

func TestWalkStopsWhenCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := Walk(ctx, fstest.MapFS{"r/a": {}}, "r", 10, func(string, fs.DirEntry) error { return nil })
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err %v", err)
	}
}

func TestWalkCountsUnreadableDirectories(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads every directory")
	}
	dir := t.TempDir()
	locked := filepath.Join(dir, "r", "locked")
	if err := os.MkdirAll(locked, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "r", "a"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(locked, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(locked, 0o700) })
	_, w, err := walkNames(t, NewRoot(dir), "r", 100, "")
	if err != nil || w.Unreadable != 1 {
		t.Fatalf("walked %+v, err %v", w, err)
	}
}

func TestReadDirBounded(t *testing.T) {
	m := fstest.MapFS{"r/a": {}, "r/b": {}, "r/c": {}}
	if es, err := ReadDir(m, "r", 3); err != nil || len(es) != 3 {
		t.Fatalf("entries %v, err %v", es, err)
	}
	if _, err := ReadDir(m, "r", 2); !errors.Is(err, ErrLimit) {
		t.Fatalf("err %v, want ErrLimit", err)
	}
	if _, err := ReadDir(m, "missing", 2); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("err %v, want not exist", err)
	}
}

func TestWalkFromTheCurrentDirectory(t *testing.T) {
	names, w, err := walkNames(t, fstest.MapFS{"a": {}, "d/b": {}}, ".", 10, "")
	if err != nil || w.Unreadable != 0 {
		t.Fatalf("err=%v unreadable=%d", err, w.Unreadable)
	}
	if want := []string{"a", "d", "d/b"}; strings.Join(names, ",") != strings.Join(want, ",") {
		t.Fatalf("names = %v, want %v", names, want)
	}
}

func TestWalkBoundsTheFoldersKeptInMemory(t *testing.T) {
	defer func(n int) { maxPending = n }(maxPending)
	m := fstest.MapFS{}
	for i := range 100 {
		m["r/"+strings.Repeat("d", 200)+strconv.Itoa(i)+"/x"] = &fstest.MapFile{}
	}
	maxPending = 30_000
	if _, w, err := walkNames(t, m, "r", 1000, ""); err != nil || w.Entries != 200 {
		t.Fatalf("%+v %v", w, err)
	}
	maxPending = 10_000
	if _, _, err := walkNames(t, m, "r", 1000, ""); !errors.Is(err, ErrLimit) {
		t.Fatalf("err %v", err)
	}
}
