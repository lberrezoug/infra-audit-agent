package permanent

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"time"
)

// Outbox limits (COL-6): 48 hours of audits at most, and a bounded size.
const (
	OutboxMaxAge   = 48 * time.Hour
	OutboxMaxFiles = 20
	OutboxMaxBytes = 100 << 20
)

// Outbox keeps audits until the platform acknowledges them.
type Outbox struct {
	Dir string
}

// Item is one audit waiting to be sent.
type Item struct {
	Path    string
	Created time.Time
	Size    int64
	Deep    bool
}

var itemName = regexp.MustCompile(`^(\d{10,20})-([0-9a-f]{16})(-deep)?\.json$`)

// Put writes the audit atomically (temporary file then rename), mode 0600.
func (o Outbox) Put(doc []byte, now time.Time, deep bool) (string, error) {
	// Mkdir, not MkdirAll: an agent removed during the audit is not recreated.
	if err := os.Mkdir(o.Dir, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
		return "", err
	}
	id := make([]byte, 8)
	if _, err := rand.Read(id); err != nil {
		return "", err
	}
	name := strconv.FormatInt(now.UnixNano(), 10) + "-" + hex.EncodeToString(id)
	if deep {
		name += "-deep"
	}
	path := filepath.Join(o.Dir, name+".json")
	if err := writeAtomic(path, doc, 0o600); err != nil {
		return "", err
	}
	return path, nil
}

// List returns the audits waiting, oldest first. Unknown files are ignored.
func (o Outbox) List() ([]Item, error) {
	entries, err := os.ReadDir(o.Dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var items []Item
	for _, e := range entries {
		m := itemName.FindStringSubmatch(e.Name())
		if m == nil || !e.Type().IsRegular() {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		ns, _ := strconv.ParseInt(m[1], 10, 64)
		items = append(items, Item{Path: filepath.Join(o.Dir, e.Name()), Created: time.Unix(0, ns), Size: info.Size(), Deep: m[3] != ""})
	}
	sort.Slice(items, func(i, j int) bool { return items[i].Created.Before(items[j].Created) })
	return items, nil
}

// Prune removes audits older than 48 hours, then the oldest ones while the
// outbox holds too many files or bytes. It returns how many were removed.
func (o Outbox) Prune(now time.Time) (int, error) {
	items, err := o.List()
	if err != nil {
		return 0, err
	}
	var total int64
	for _, it := range items {
		total += it.Size
	}
	removed := 0
	for i, it := range items {
		left := len(items) - i
		if now.Sub(it.Created) <= OutboxMaxAge && left <= OutboxMaxFiles && total <= OutboxMaxBytes {
			break
		}
		if err := os.Remove(it.Path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return removed, fmt.Errorf("cannot remove %s: %w", it.Path, err)
		}
		total -= it.Size
		removed++
	}
	return removed, nil
}

// writeAtomic writes a file next to its final place, then renames it.
func writeAtomic(path string, data []byte, mode os.FileMode) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp) // no-op after the rename
	if err := f.Chmod(mode); err != nil {
		_ = f.Close()
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
