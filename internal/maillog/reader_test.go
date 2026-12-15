package maillog

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"io/fs"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"agent/internal/safefs"
)

var now = time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)

func gz(t *testing.T, s string) []byte {
	t.Helper()
	var b bytes.Buffer
	w := gzip.NewWriter(&b)
	_, _ = w.Write([]byte(s))
	_ = w.Close()
	return b.Bytes()
}

// recorder keeps the lines of committed files only, in reading order.
type recorder struct{ pending, got []Line }

func (r *recorder) Begin() func(Line) {
	r.pending = nil
	return func(l Line) { r.pending = append(r.pending, l) }
}
func (r *recorder) Commit() { r.got = append(r.got, r.pending...) }

func collect(t *testing.T, m fstest.MapFS, max int64) ([]Line, Info, error) {
	t.Helper()
	r := &recorder{}
	info, err := Scan(context.Background(), m, max, now, r)
	return r.got, info, err
}

func TestScanReadsFilesNewestFirst(t *testing.T) {
	m := fstest.MapFS{
		"var/log/maillog":                {Data: []byte("Dec  9 06:53:46 h postfix/qmgr[1]: three\n"), ModTime: now},
		"var/log/maillog.processed":      {Data: []byte("Dec  8 15:07:56 h postfix/pickup[2]: two\n"), ModTime: now.Add(-time.Hour)},
		"var/log/maillog.processed.1.gz": {Data: gz(t, "2026-12-07T21:10:11.063014+00:00 h postfix/master[3]: one\n"), ModTime: now.Add(-48 * time.Hour)},
		"var/log/messages":               {Data: []byte("not mail\n"), ModTime: now},
	}
	got, info, err := collect(t, m, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	var texts []string
	for _, l := range got {
		texts = append(texts, l.Text[strings.LastIndex(l.Text, " ")+1:])
	}
	if strings.Join(texts, ",") != "three,two,one" {
		t.Fatalf("order = %v", texts)
	}
	if want := time.Date(2026, 12, 7, 21, 10, 11, 63014000, time.UTC); !info.Since.Equal(want) {
		t.Errorf("since = %v, want %v", info.Since, want)
	}
	if !got[1].Time.Equal(time.Date(2026, 12, 8, 15, 7, 56, 0, time.UTC)) {
		t.Errorf("traditional time = %v", got[1].Time)
	}
	if info.Files != 3 || info.BytesRead == 0 {
		t.Errorf("info = %+v", info)
	}
}

func TestTraditionalDateInDecemberSeenInJanuaryIsLastYear(t *testing.T) {
	jan := time.Date(2027, 1, 2, 0, 0, 0, 0, time.UTC)
	if got := parseTime("Dec 31 23:00:00 h x", jan); got.Year() != 2026 {
		t.Fatalf("year = %d", got.Year())
	}
}

func TestScanRefusesSymlink(t *testing.T) {
	m := fstest.MapFS{
		"etc/shadow":      {Data: []byte("root:x\n")},
		"var/log/maillog": {Data: []byte("../../etc/shadow"), Mode: fs.ModeSymlink},
	}
	if _, _, err := collect(t, m, 1<<20); !errors.Is(err, safefs.ErrUnsafe) {
		t.Fatalf("want ErrUnsafe, got %v", err)
	}
}

func TestScanCorruptGzip(t *testing.T) {
	bad := gz(t, strings.Repeat("Dec  9 06:53:46 h postfix: x\n", 100))
	bad = bad[:len(bad)/2]
	m := fstest.MapFS{"var/log/maillog.1.gz": {Data: bad}}
	if _, _, err := collect(t, m, 1<<20); err == nil {
		t.Fatal("want an error for a corrupt gzip file")
	}
}

func TestScanKeepsNewestFilesWhenOlderOnesDoNotFit(t *testing.T) {
	m := fstest.MapFS{
		"var/log/maillog":           {Data: []byte("Dec  9 06:53:46 h new\n"), ModTime: now},
		"var/log/maillog.processed": {Data: []byte(strings.Repeat("Dec  1 06:53:46 h old\n", 1000)), ModTime: now.Add(-time.Hour)},
	}
	got, info, err := collect(t, m, 1000)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || !info.Truncated || info.Files != 1 || info.Since.Day() != 9 {
		t.Fatalf("lines %d info %+v", len(got), info)
	}
}

func TestScanGiantLineStopsAtLimitBeforeItsEnd(t *testing.T) {
	r := &endless{}
	_, err := scanFile(context.Background(), r, 1<<20, now, func(Line) {})
	if !errors.Is(err, ErrTooLarge) || r.n > 2<<20 {
		t.Fatalf("err %v after %d bytes", err, r.n)
	}
}

func TestScanGiantLineHonoursContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	r := &endless{after: 1 << 20, cancel: cancel}
	_, err := scanFile(ctx, r, 1<<40, now, func(Line) {})
	if !errors.Is(err, context.Canceled) || r.n > 4<<20 {
		t.Fatalf("err %v after %d bytes", err, r.n)
	}
}

// endless yields "a" forever, with no newline; it cancels once after some bytes.
type endless struct {
	n, after int
	cancel   func()
}

func (e *endless) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = 'a'
	}
	e.n += len(p)
	if e.cancel != nil && e.n > e.after {
		e.cancel()
		e.cancel = nil
	}
	return len(p), nil
}

func TestScanStopsAtLimit(t *testing.T) {
	m := fstest.MapFS{"var/log/maillog": {Data: []byte(strings.Repeat("Dec  9 06:53:46 h postfix: x\n", 1000))}}
	if _, _, err := collect(t, m, 1000); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("want ErrTooLarge, got %v", err)
	}
}

func TestScanLimitCountsDecompressedBytes(t *testing.T) {
	m := fstest.MapFS{"var/log/maillog.1.gz": {Data: gz(t, strings.Repeat("Dec  9 06:53:46 h postfix: x\n", 1000))}}
	if _, _, err := collect(t, m, 5000); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("want ErrTooLarge, got %v", err)
	}
}

func TestScanCutsGiantLine(t *testing.T) {
	m := fstest.MapFS{"var/log/maillog": {Data: []byte("Dec  9 06:53:46 h " + strings.Repeat("a", 1<<20) + "\nDec  9 06:53:47 h next\n")}}
	got, _, err := collect(t, m, 4<<20)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || len(got[0].Text) != MaxLine || !strings.HasSuffix(got[1].Text, "next") {
		t.Fatalf("lines = %d, first len %d", len(got), len(got[0].Text))
	}
}

func TestScanNoLogs(t *testing.T) {
	if _, _, err := collect(t, fstest.MapFS{"var/log/syslog": {}}, 1<<20); !errors.Is(err, ErrNoLogs) {
		t.Fatalf("want ErrNoLogs, got %v", err)
	}
}

func TestScanStopsWhenContextEnds(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	m := fstest.MapFS{"var/log/maillog": {Data: []byte("Dec  9 06:53:46 h x\n")}}
	if _, err := Scan(ctx, m, 1<<20, now, &recorder{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("want context.Canceled, got %v", err)
	}
}

func TestTraditionalTimeIsInTheServerTimeZone(t *testing.T) {
	now := time.Date(2026, 12, 11, 2, 0, 0, 0, time.FixedZone("CET", 3600))
	if got, want := parseTime("Dec 11 01:30:00 h x", now), time.Date(2026, 12, 11, 0, 30, 0, 0, time.UTC); !got.Equal(want) {
		t.Errorf("got %v, want %v", got, want)
	}
}
