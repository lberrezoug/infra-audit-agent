package safefs

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// noFollowFS is implemented by file systems that can open the last component
// of a path without following a link and without blocking (Root).
type noFollowFS interface {
	openNoFollow(name string, dir bool) (*os.File, error)
}

// Root is the real file system under dir (the server root "/" for the
// agent). It behaves like os.DirFS, link-aware Lstat included, and lets
// ReadFile, Open and OpenDir open files without following a final link and
// without blocking on a named pipe or a device.
type Root struct {
	dir  string
	fsys fs.FS
}

var (
	_ fs.ReadLinkFS = Root{}
	_ fs.StatFS     = Root{}
	_ fs.ReadDirFS  = Root{}
	_ fs.ReadFileFS = Root{}
)

// NewRoot returns the file system rooted at dir.
func NewRoot(dir string) Root { return Root{dir: dir, fsys: os.DirFS(dir)} }

func (r Root) Open(name string) (fs.File, error)          { return r.fsys.Open(name) }
func (r Root) Stat(name string) (fs.FileInfo, error)      { return fs.Stat(r.fsys, name) }
func (r Root) Lstat(name string) (fs.FileInfo, error)     { return fs.Lstat(r.fsys, name) }
func (r Root) ReadLink(name string) (string, error)       { return fs.ReadLink(r.fsys, name) }
func (r Root) ReadDir(name string) ([]fs.DirEntry, error) { return fs.ReadDir(r.fsys, name) }
func (r Root) ReadFile(name string) ([]byte, error)       { return fs.ReadFile(r.fsys, name) }

func pathErr(name string, err error) error { return &fs.PathError{Op: "open", Path: name, Err: err} }

// oPath (O_PATH) opens a directory only to go through it.
const oPath = 0x200000

// openUnder opens name one component at a time, each from the descriptor of the
// one before: a parent swapped for a link after it was checked is refused.
func (r Root) openUnder(name string, flags int) (int, error) {
	const dir = oPath | syscall.O_DIRECTORY | syscall.O_CLOEXEC
	at, err := syscall.Open(r.dir, dir, 0)
	if err != nil {
		return -1, err
	}
	parts := strings.Split(name, "/")
	for _, p := range parts[:len(parts)-1] {
		next, err := syscall.Openat(at, p, dir|syscall.O_NOFOLLOW, 0)
		_ = syscall.Close(at) // opened with O_PATH: nothing to lose
		if errors.Is(err, syscall.ENOTDIR) || errors.Is(err, syscall.ELOOP) {
			return -1, ErrUnsafe // it was a folder when the parents were checked
		}
		if err != nil {
			return -1, err
		}
		at = next
	}
	fd, err := syscall.Openat(at, parts[len(parts)-1], flags, 0)
	_ = syscall.Close(at)
	return fd, err
}

// openNoFollow opens name (a regular file, or a directory when dir is true)
// with O_NOFOLLOW and O_NONBLOCK, then checks the type on the descriptor
// itself: what was opened is what is read, whatever happened to the path.
func (r Root) openNoFollow(name string, dir bool) (*os.File, error) {
	if !fs.ValidPath(name) {
		return nil, pathErr(name, fs.ErrInvalid)
	}
	flags, want := syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, uint32(syscall.S_IFREG)
	if dir {
		flags, want = flags|syscall.O_DIRECTORY, syscall.S_IFDIR
	}
	full := filepath.Join(r.dir, filepath.FromSlash(name))
	fd, err := r.openUnder(name, flags)
	if err != nil {
		// A link, a socket, or (for a directory) not a directory. For a file,
		// ENOTDIR means a parent is not a directory: the file does not exist.
		if errors.Is(err, syscall.ELOOP) || errors.Is(err, syscall.ENXIO) || (dir && errors.Is(err, syscall.ENOTDIR)) {
			return nil, pathErr(name, ErrUnsafe)
		}
		if errors.Is(err, syscall.ENOTDIR) {
			return nil, pathErr(name, fs.ErrNotExist)
		}
		return nil, pathErr(name, err)
	}
	var st syscall.Stat_t
	err = syscall.Fstat(fd, &st)
	switch {
	case err != nil:
	case st.Mode&syscall.S_IFMT != want:
		err = ErrUnsafe
	default:
		// Regular files and directories never block: back to normal reads.
		err = syscall.SetNonblock(fd, false)
	}
	if err != nil {
		_ = syscall.Close(fd) // refused before any read
		return nil, pathErr(name, err)
	}
	return os.NewFile(uintptr(fd), full), nil // #nosec G115 -- a descriptor returned by open is never negative
}
