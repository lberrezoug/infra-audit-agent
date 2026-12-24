// Package safefs reads files that customers control (website content) while
// running as root: no symbolic link is followed, only regular files are read,
// and their size is bounded.
//
// On the real server (Root) the last component of a path is opened with
// O_NOFOLLOW|O_NONBLOCK and checked on the open descriptor, so a file swapped
// for a link or a named pipe after the checks is refused and never blocks the
// agent. The parent directories are checked one by one before the open: a
// parent swapped for a link in between remains possible. It can only make
// the agent read another regular file it is allowed to read, which affects
// counts, never what leaves the server.
package safefs

import (
	"errors"
	"io"
	"io/fs"
	"path"
	"strings"
	"syscall"
)

var (
	ErrUnsafe   = errors.New("path is a link or not a regular file")
	ErrTooLarge = errors.New("file too large")
)

// ReadFile reads name when no component of its path is a symbolic link,
// it is a regular file and it is at most limit bytes.
func ReadFile(fsys fs.FS, name string, limit int64) ([]byte, error) {
	f, err := Open(fsys, name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if info.Size() > limit {
		return nil, ErrTooLarge
	}
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, ErrTooLarge
	}
	return b, nil
}

// IsRealDir is true when name is a directory reached without any link.
func IsRealDir(fsys fs.FS, name string) bool {
	if noLinks(fsys, name) != nil {
		return false
	}
	info, err := fs.Lstat(fsys, name)
	return err == nil && info.IsDir()
}

// Resolve follows the links of a path set by the administrator of the server
// (the folder of a website, often a link to its latest release) and returns
// the real path, below the root of fsys. What is inside is then read without
// following any link. A link made by another account than root may only lead
// inside the folder that holds it: the owner of a website cannot point the
// audit, which runs as root, to someone else's files.
func Resolve(fsys fs.FS, name string) (string, error) {
	todo := strings.Split(path.Clean(name), "/")
	done := ""
	var within []string
	for hops := 0; len(todo) > 0; {
		part := todo[0]
		todo = todo[1:]
		switch part {
		case "", ".":
			continue
		case "..":
			done = strings.TrimPrefix(path.Dir("/"+done), "/")
			continue
		}
		next := path.Join(done, part)
		info, err := fs.Lstat(fsys, next)
		if err != nil {
			return "", err
		}
		if info.Mode()&fs.ModeSymlink == 0 {
			done = next
			continue
		}
		if hops++; hops > 16 {
			return "", ErrUnsafe
		}
		target, err := fs.ReadLink(fsys, next)
		if err != nil {
			return "", err
		}
		if st, ok := info.Sys().(*syscall.Stat_t); !ok || st.Uid != 0 {
			within = append(within, done)
		}
		if strings.HasPrefix(target, "/") {
			done = ""
		}
		todo = append(strings.Split(target, "/"), todo...)
	}
	for _, dir := range within {
		if dir != "" && done != dir && !strings.HasPrefix(done, dir+"/") {
			return "", ErrUnsafe
		}
	}
	return done, nil
}

func noLinks(fsys fs.FS, name string) error {
	parts := strings.Split(name, "/")
	for i := range parts {
		info, err := fs.Lstat(fsys, strings.Join(parts[:i+1], "/"))
		if err != nil {
			return err
		}
		if info.Mode()&fs.ModeSymlink != 0 {
			return ErrUnsafe
		}
	}
	return nil
}

// Open opens name for streaming when no component of its path is a symbolic
// link and it is a regular file. The caller bounds how much it reads.
func Open(fsys fs.FS, name string) (fs.File, error) {
	if err := noLinks(fsys, name); err != nil {
		return nil, err
	}
	if r, ok := fsys.(noFollowFS); ok {
		return r.openNoFollow(name, false)
	}
	info, err := fs.Lstat(fsys, name)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, ErrUnsafe
	}
	f, err := fsys.Open(name)
	if err != nil {
		return nil, err
	}
	if info, err := f.Stat(); err != nil || !info.Mode().IsRegular() {
		_ = f.Close() // refused: nothing was read
		return nil, ErrUnsafe
	}
	return f, nil
}

// OpenDir opens name for listing when no component of its path is a
// symbolic link and it is a directory.
func OpenDir(fsys fs.FS, name string) (fs.ReadDirFile, error) {
	if err := noLinks(fsys, name); err != nil {
		return nil, err
	}
	if r, ok := fsys.(noFollowFS); ok {
		return r.openNoFollow(name, true)
	}
	info, err := fs.Lstat(fsys, name)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return nil, ErrUnsafe
	}
	f, err := fsys.Open(name)
	if err != nil {
		return nil, err
	}
	d, ok := f.(fs.ReadDirFile)
	if info, err := f.Stat(); !ok || err != nil || !info.IsDir() {
		_ = f.Close() // refused: nothing was read
		return nil, ErrUnsafe
	}
	return d, nil
}
