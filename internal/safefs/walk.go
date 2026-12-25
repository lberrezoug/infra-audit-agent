package safefs

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"path"
	"sort"
)

// ErrLimit is returned when a listing goes beyond its bound.
var ErrLimit = errors.New("too many entries")

// batch is the number of entries read from a directory at a time: a
// directory with millions of entries is never loaded in memory at once.
const batch = 256

// ReadDir lists the directory name, sorted by name, without following any
// link. It reads in batches and fails with ErrLimit beyond max entries.
func ReadDir(fsys fs.FS, name string, max int) ([]fs.DirEntry, error) {
	d, err := OpenDir(fsys, name)
	if err != nil {
		return nil, err
	}
	defer d.Close()
	var out []fs.DirEntry
	for {
		es, err := d.ReadDir(batch)
		if out = append(out, es...); len(out) > max {
			return nil, ErrLimit
		}
		if errors.Is(err, io.EOF) || (err == nil && len(es) == 0) {
			break
		}
		if err != nil {
			return nil, err
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name() < out[j].Name() })
	return out, nil
}

// maxPending bounds the names of the folders waiting to be entered: whoever
// creates them chooses their number and length, and they are held in memory.
var maxPending = 64 << 20

// Walked tells what a Walk visited.
type Walked struct {
	Entries    int // entries read, directories included
	Unreadable int // directories that could not be opened or listed to the end
}

// Walk calls fn for every entry under root (root itself excepted), never
// following a link: a linked directory is passed to fn but not entered. fn
// may return fs.SkipDir to leave a directory out, or fs.SkipAll to stop.
// Directories are read in batches and one at a time; the walk stops with
// ErrLimit once more than max entries were read or the folders still to enter
// take too much memory, or with the context error.
// A directory that cannot be read is counted in Walked.Unreadable.
func Walk(ctx context.Context, fsys fs.FS, root string, max int, fn func(name string, d fs.DirEntry) error) (Walked, error) {
	var w Walked
	stack, pending := []string{root}, len(root)
	for len(stack) > 0 {
		dir := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		pending -= len(dir)
		if err := ctx.Err(); err != nil {
			return w, err
		}
		sub, err := walkDir(ctx, fsys, dir, max, &w, &pending, fn)
		if errors.Is(err, fs.SkipAll) {
			return w, nil
		}
		if err != nil {
			return w, err
		}
		stack = append(stack, sub...)
	}
	return w, nil
}

// walkDir lists one directory and returns the subdirectories to enter.
func walkDir(ctx context.Context, fsys fs.FS, dir string, max int, w *Walked, pending *int, fn func(string, fs.DirEntry) error) ([]string, error) {
	d, err := OpenDir(fsys, dir)
	if err != nil {
		w.Unreadable++
		return nil, nil
	}
	defer d.Close()
	var sub []string
	for {
		es, rerr := d.ReadDir(batch)
		for _, e := range es {
			if w.Entries++; w.Entries > max {
				return nil, ErrLimit
			}
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			name := path.Join(dir, e.Name()) // a root of "." gives "x", a valid fs path
			err := fn(name, e)
			switch {
			case errors.Is(err, fs.SkipDir):
			case err != nil:
				return nil, err
			case e.IsDir(): // a link is not a directory entry
				if *pending += len(name); *pending > maxPending {
					return nil, ErrLimit
				}
				sub = append(sub, name)
			}
		}
		if errors.Is(rerr, io.EOF) || (rerr == nil && len(es) == 0) {
			return sub, nil
		}
		if rerr != nil {
			w.Unreadable++
			return sub, nil
		}
	}
}
