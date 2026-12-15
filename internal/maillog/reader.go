// Package maillog reads the mail log where it is and reduces it to counters.
// No line, login, address or recipient ever leaves this package.
package maillog

import (
	"bufio"
	"compress/gzip"
	"context"
	"errors"
	"io"
	"io/fs"
	"sort"
	"strings"
	"time"

	"agent/internal/safefs"
)

// MaxBytes bounds the decompressed bytes read in one audit.
const MaxBytes = 500 << 20

// MaxLine is the longest part of a line kept; the rest is skipped.
const MaxLine = 4096

const dir = "var/log"

var (
	ErrTooLarge = errors.New("mail logs exceed the read limit")
	ErrNoLogs   = errors.New("no mail log found")
)

// Line is one log line with its time (zero when it cannot be parsed).
type Line struct {
	Time time.Time
	Text string
}

// Info describes what was read.
type Info struct {
	Since     time.Time // time of the oldest dated line of the files read in full
	Files     int       // files read in full
	BytesRead int64
	Truncated bool // older files left out: they did not fit in the bound
}

// Sink receives the lines of one file at a time. Commit is called only when
// the whole file was read, so a file cut by the bound adds nothing.
type Sink interface {
	Begin() func(Line)
	Commit()
}

// Scan reads var/log/maillog* (rotations included, .gz decompressed on the
// fly), newest file first, so the most recent days fit in maxBytes. Links and
// non-regular files are refused. When the bound is reached inside a file,
// that file is dropped and Info.Truncated is set; when not even the newest
// file fits, Scan returns ErrTooLarge.
func Scan(ctx context.Context, fsys fs.FS, maxBytes int64, now time.Time, sink Sink) (Info, error) {
	var info Info
	names, err := logFiles(fsys)
	if err != nil {
		return info, err
	}
	for _, n := range names {
		read, err := readFile(ctx, fsys, n, maxBytes-info.BytesRead, now, sink.Begin())
		info.BytesRead += read.bytes
		if errors.Is(err, ErrTooLarge) && info.Files > 0 {
			info.Truncated = true
			return info, nil
		}
		if err != nil {
			return info, err
		}
		sink.Commit()
		info.Files++
		if !read.since.IsZero() && (info.Since.IsZero() || read.since.Before(info.Since)) {
			info.Since = read.since
		}
	}
	return info, nil
}

// logFiles lists the mail logs, newest first.
func logFiles(fsys fs.FS) ([]string, error) {
	entries, err := fs.ReadDir(fsys, dir)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, ErrNoLogs
		}
		return nil, err
	}
	type file struct {
		name string
		mod  time.Time
	}
	var files []file
	for _, e := range entries {
		if !strings.HasPrefix(e.Name(), "maillog") {
			continue
		}
		info, err := fs.Lstat(fsys, dir+"/"+e.Name())
		if err != nil {
			return nil, err
		}
		if !info.Mode().IsRegular() {
			return nil, safefs.ErrUnsafe
		}
		files = append(files, file{dir + "/" + e.Name(), info.ModTime()})
	}
	if len(files) == 0 {
		return nil, ErrNoLogs
	}
	sort.SliceStable(files, func(i, j int) bool {
		if !files[i].mod.Equal(files[j].mod) {
			return files[i].mod.After(files[j].mod)
		}
		return files[i].name < files[j].name // maillog before maillog.processed, maillog.1.gz before maillog.2.gz
	})
	out := make([]string, len(files))
	for i, f := range files {
		out[i] = f.name
	}
	return out, nil
}

type fileRead struct {
	since time.Time
	bytes int64
}

func readFile(ctx context.Context, fsys fs.FS, name string, budget int64, now time.Time, fn func(Line)) (fileRead, error) {
	f, err := safefs.Open(fsys, name)
	if err != nil {
		return fileRead{}, err
	}
	defer f.Close()
	var r io.Reader = f
	if strings.HasSuffix(name, ".gz") {
		z, err := gzip.NewReader(f)
		if err != nil {
			return fileRead{}, err
		}
		defer z.Close()
		r = z
	}
	return scanFile(ctx, r, budget, now, fn)
}

// scanFile reads lines until EOF. It stops with ErrTooLarge as soon as more
// than budget bytes were consumed, even inside a line, and checks ctx often.
func scanFile(ctx context.Context, r io.Reader, budget int64, now time.Time, fn func(Line)) (fileRead, error) {
	var read fileRead
	br := bufio.NewReaderSize(r, MaxLine)
	var kept []byte
	for chunks := 0; ; chunks++ {
		if chunks%256 == 0 {
			if err := ctx.Err(); err != nil {
				return read, err
			}
		}
		chunk, err := br.ReadSlice('\n')
		read.bytes += int64(len(chunk))
		if read.bytes > budget {
			return read, ErrTooLarge
		}
		if room := MaxLine - len(kept); room > 0 {
			kept = append(kept, chunk[:min(room, len(chunk))]...)
		}
		if err == bufio.ErrBufferFull {
			continue
		}
		if line := strings.TrimRight(string(kept), "\r\n"); line != "" {
			l := Line{Time: parseTime(line, now), Text: line}
			if read.since.IsZero() && !l.Time.IsZero() {
				read.since = l.Time
			}
			fn(l)
		}
		kept = kept[:0]
		if err == io.EOF {
			return read, nil
		}
		if err != nil {
			return read, err
		}
	}
}

// parseTime reads an RFC 3339 time or a traditional syslog time
// ("Dec  9 06:53:46", no year: the year is the one that puts it before now; no
// zone either: it is the server's, carried by now).
func parseTime(line string, now time.Time) time.Time {
	if i := strings.IndexByte(line, ' '); i > 0 {
		if t, err := time.Parse(time.RFC3339Nano, line[:i]); err == nil {
			return t.UTC()
		}
	}
	if len(line) < 15 {
		return time.Time{}
	}
	t, err := time.Parse(time.Stamp, line[:15])
	if err != nil {
		return time.Time{}
	}
	t = time.Date(now.Year(), t.Month(), t.Day(), t.Hour(), t.Minute(), t.Second(), 0, now.Location())
	if t.After(now.Add(24 * time.Hour)) {
		t = t.AddDate(-1, 0, 0)
	}
	return t
}
