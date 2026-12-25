package collectors

import (
	"bufio"
	"context"
	"errors"
	"io"
	"io/fs"
	"regexp"
	"sort"
	"strings"
	"time"

	"agent/internal/collect"
	"agent/internal/runner"
	"agent/internal/safefs"
)

// Logs counts the errors written in the last days by the web server, PHP and
// the database, by kind and by site. A line is only compared to the list
// below: no message, address, file or page leaves the server.
type Logs struct{ Now func() time.Time }

func (Logs) Name() string             { return "logs" }
func (Logs) Applies(collect.Env) bool { return true }

const (
	logDays    = 7
	maxLogTail = 32 << 20 // read of one file, from its end
	maxLogRows = 500
	maxLogLine = 64 << 10
	vhostLogs  = "var/www/vhosts/system"
)

// maxLogTotal bounds what is read of all the logs.
var maxLogTotal int64 = 1 << 30

type logKind struct {
	kind string
	re   *regexp.Regexp
}

// The most serious kind of a line comes first. The texts are those of the
// programs themselves: PHP, Apache (AHxxxxx), nginx, PHP-FPM and MariaDB.
//
// What a visitor types (an address, a header) is in some of these lines. The
// kinds that quote it come first, and a PHP error only counts where PHP or the
// web server writes it: nobody can make up an error by asking for a page.
var (
	webKinds = []logKind{
		{"", regexp.MustCompile(`ModSecurity: |AH00(?:035|036|037|127): |: \*\d+ (?:directory index of )?"`)}, // they quote the address asked for
		{"missing_file", regexp.MustCompile(`AH00128: |AH01071: Got error 'Primary script unknown|\*\d+ open\(\) failed \(2: `)},
		{"php_memory", regexp.MustCompile(`(?:PHP message: |\] )PHP (?:Fatal|Parse) error: +(?:Uncaught .*)?Allowed memory size of`)},
		{"php_time", regexp.MustCompile(`(?:PHP message: |\] )PHP Fatal error: +Maximum execution time of`)},
		{"php_fatal", regexp.MustCompile(`(?:PHP message: |\] )PHP (?:Fatal|Parse|Recoverable fatal) error:`)},
		{"php_unreachable", regexp.MustCompile(`AH0(?:1079|2454|0957)|connect\(\) (?:to \S+ )?failed|no live upstreams`)},
		{"php_slow", regexp.MustCompile(`AH01075|AH01110|upstream timed out|The timeout specified has expired`)},
		{"disk_full", regexp.MustCompile(`No space left on device|Disk quota exceeded`)},
		{"php_warning", regexp.MustCompile(`(?:PHP message: |\] )PHP Warning:`)},
		{"too_large", regexp.MustCompile(`AH01382|client intended to send too large body`)},
		{"php_deprecated", regexp.MustCompile(`(?:PHP message: |\] )PHP Deprecated:`)},
	}
	// An error of nginx on a file quotes the address asked for, where a visitor can
	// type the end of such a line, then again in the request.
	fileError = regexp.MustCompile(`: \*\d+ (?:open|stat|lstat|opendir|realpath|access)[^" ]* "`)
	failedNo  = regexp.MustCompile(` failed \((\d+): `)
	// The code Apache writes after its fields is its own; the text after it often quotes
	// the address asked for. Only AH01071 is followed by what PHP wrote.
	apacheCode = regexp.MustCompile(`^(?:\[[^\]]*\] )+(?:[\w./-]+\(\d+\): )?(?:\((?:EAI )?\d+\)[^:]*: )?(?:\[[^\]]*\] )?AH\d{5}: `)
	fpmKinds   = []logKind{{"php_pool_full", regexp.MustCompile(`server reached (?:pm\.)?max_children setting`)}}
	dbKinds    = []logKind{
		{"db_corrupt", regexp.MustCompile(`(?i)is marked as crashed|database page corruption|index for table .* is corrupt`)},
		{"disk_full", regexp.MustCompile(`(?i)no space left on device|errno: 28\b|Disk full`)},
		{"db_connections", regexp.MustCompile(`(?i)too many connections`)},
		{"db_stopped", regexp.MustCompile(`(?i)got signal \d+|was not shut down normally|starting crash recovery`)},
		{"db_error", regexp.MustCompile(`\[ERROR\]`)},
	}
	apacheTime = regexp.MustCompile(`^\[(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun) ([A-Z][a-z]{2} +\d{1,2} \d{2}:\d{2}:\d{2})(?:\.\d+)? (\d{4})\] `)
	nginxTime  = regexp.MustCompile(`^(\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2}) \[`)
	fpmTime    = regexp.MustCompile(`^\[(\d{2}-[A-Z][a-z]{2}-\d{4} \d{2}:\d{2}:\d{2})(?:\.\d+)?\] `)
	dbTime     = regexp.MustCompile(`^(\d{4}-\d{2}-\d{2} +\d{1,2}:\d{2}:\d{2}) `)
	mysqlTime  = regexp.MustCompile(`^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.\d+)?(Z|[+-]\d{2}:\d{2}) `)
	oldDBTime  = regexp.MustCompile(`^(\d{6} +\d{1,2}:\d{2}:\d{2}) `) // MariaDB up to 10.1
	fpmFolder  = regexp.MustCompile(`^plesk-php\d{2}-fpm$|^php\d(?:\.\d)?-fpm$|^php-fpm$`)
)

// errnoText are the errors of Linux that count, whatever the file.
var errnoText = map[string]string{"28": "No space left on device", "122": "Disk quota exceeded"}

type logKey struct{ kind, site string }

type logCount struct {
	n           int
	first, last time.Time
}

type logScan struct {
	since, now time.Time
	rows       map[logKey]*logCount
	read       int64 // bytes read, and how many may be
	budget     int64
	share      int64 // most that may be read of one file
	files      int
	partial    bool
}

func (l Logs) Collect(ctx context.Context, d collect.Deps) (map[string]any, error) {
	now := time.Now
	if l.Now != nil {
		now = l.Now
	}
	s := &logScan{now: now(), rows: map[logKey]*logCount{}, budget: maxLogTotal, share: maxLogTail}
	s.since = s.now.AddDate(0, 0, -logDays)
	if dirs, err := fs.ReadDir(d.FS, "var/log"); err == nil {
		for _, e := range dirs {
			if e.IsDir() && fpmFolder.MatchString(e.Name()) {
				s.file(ctx, d.FS, "var/log/"+e.Name()+"/error.log", "", fpmKinds)
			}
		}
	}
	for _, p := range []string{"var/log/apache2/error.log", "var/log/httpd/error_log", "var/log/nginx/error.log"} {
		s.file(ctx, d.FS, p, "", webKinds)
	}
	for _, p := range []string{"var/log/mysql/error.log", "var/log/mariadb/mariadb.log", "var/log/mysqld.log", "var/log/mysql/mysqld.log"} {
		s.file(ctx, d.FS, p, "", dbKinds)
	}
	// The sites come after the server, each with its share of what may still be
	// read: whoever fills the logs of one site hides nothing of the others.
	var sites []string
	if es, err := fs.ReadDir(d.FS, vhostLogs); err == nil {
		for _, e := range es {
			if e.IsDir() && runner.DomainPattern.MatchString(e.Name()) {
				sites = append(sites, e.Name())
			}
		}
	}
	for i, site := range sites {
		s.share = (s.budget - s.read) / int64(2*(len(sites)-i))
		for _, name := range []string{"error_log", "proxy_error_log"} {
			s.file(ctx, d.FS, vhostLogs+"/"+site+"/logs/"+name, siteText("site", site), webKinds)
		}
	}
	if s.files == 0 {
		return map[string]any{}, collect.Partial("no error log could be read")
	}
	return map[string]any{"days": logDays, "files": s.files, "partial": s.partial, "errors": s.result()}, nil
}

// budgetReader counts every byte read, skipped lines included.
type budgetReader struct {
	r io.Reader
	n *int64
}

func (b budgetReader) Read(p []byte) (int, error) {
	n, err := b.r.Read(p)
	*b.n += int64(n)
	return n, err
}

// file reads the end of a log. The folder of a site belongs to the customer:
// links are refused. A missing file is not an error: the program may not be there.
func (s *logScan) file(ctx context.Context, fsys fs.FS, name, site string, kinds []logKind) {
	limit := min(maxLogTail, s.share, s.budget-s.read)
	if limit <= 0 || ctx.Err() != nil {
		s.partial = true
		return
	}
	f, err := safefs.Open(fsys, name)
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			s.partial = true
		}
		return
	}
	defer f.Close()
	cut := false
	if info, err := f.Stat(); err == nil && info.Size() > limit {
		sk, ok := f.(io.Seeker)
		if !ok {
			s.partial = true
			return
		}
		if _, err := sk.Seek(-limit, io.SeekEnd); err != nil {
			s.partial = true
			return
		}
		cut = true
	}
	s.files++
	r := bufio.NewReaderSize(budgetReader{io.LimitReader(f, limit), &s.read}, maxLogLine)
	covered := !cut // whether the part that was read starts before the period
	for n := 0; ; n++ {
		if n%1000 == 999 && ctx.Err() != nil {
			s.partial = true
			return
		}
		line, long, err := r.ReadLine()
		if err != nil {
			if !errors.Is(err, io.EOF) {
				s.partial = true
			}
			break
		}
		text := string(line)
		for long && err == nil { // the rest of a very long line says nothing more
			_, long, err = r.ReadLine()
		}
		if n == 0 && cut {
			continue // starts in the middle of a line
		}
		at, ok := logTime(text)
		if !ok {
			continue
		}
		if at.Before(s.since) {
			covered = true
			continue
		}
		if at.After(s.now.Add(time.Hour)) {
			continue
		}
		s.add(text, site, at, kinds)
	}
	if !covered {
		s.partial = true // the days before the part that was read are missing
	}
}

// cutLine is where nginx cuts an error (2048 bytes in all): the number of the
// error comes last, so it may be missing from such a line.
const cutLine = 1900

func (s *logScan) add(line, site string, at time.Time, kinds []logKind) {
	if at := fileError.FindStringIndex(line); at != nil {
		if len(line) >= cutLine {
			return
		}
		// Only the number of the error is kept, when every one in the line is the same.
		all := failedNo.FindAllStringSubmatch(line[at[1]:], -1)
		for _, m := range all {
			if m[1] != all[0][1] {
				return
			}
		}
		if all == nil {
			return
		}
		line = line[:at[1]-1] + "failed (" + all[0][1] + ": " + errnoText[all[0][1]]
	}
	// What follows is typed by the visitor (address, page, referer): never compared.
	for _, end := range []string{", referer: ", ", client: "} {
		if i := strings.Index(line, end); i >= 0 {
			line = line[:i]
		}
	}
	own := line
	if code := apacheCode.FindStringIndex(line); code != nil && !strings.HasSuffix(line[:code[1]], "AH01071: ") {
		own = line[:code[1]]
	}
	for _, k := range kinds {
		if k.kind != "" {
			line = own
		}
		if !k.re.MatchString(line) {
			continue
		}
		if k.kind == "" {
			return // known, and not an error of the site
		}
		key := logKey{k.kind, site}
		c := s.rows[key]
		if c == nil {
			c = &logCount{first: at, last: at}
			s.rows[key] = c
		}
		c.n++
		if at.Before(c.first) {
			c.first = at
		}
		if at.After(c.last) {
			c.last = at
		}
		return
	}
}

func (s *logScan) result() []any {
	keys := make([]logKey, 0, len(s.rows))
	for k := range s.rows {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		a, b := s.rows[keys[i]], s.rows[keys[j]]
		if a.n != b.n {
			return a.n > b.n
		}
		return keys[i].kind+" "+keys[i].site < keys[j].kind+" "+keys[j].site
	})
	if len(keys) > maxLogRows {
		keys, s.partial = keys[:maxLogRows], true
	}
	out := []any{}
	for _, k := range keys {
		c := s.rows[k]
		out = append(out, map[string]any{"kind": k.kind, "site": k.site, "count": c.n,
			"first": c.first.UTC().Format(time.RFC3339), "last": c.last.UTC().Format(time.RFC3339)})
	}
	return out
}

// logTime reads the date of a line, in the time zone of the server.
func logTime(l string) (time.Time, bool) {
	parse := func(layout, v string) (time.Time, bool) {
		t, err := time.ParseInLocation(layout, v, time.Local)
		return t, err == nil
	}
	if m := apacheTime.FindStringSubmatch(l); m != nil {
		return parse("Jan 2 15:04:05 2006", strings.Join(strings.Fields(m[1]), " ")+" "+m[2])
	}
	if m := nginxTime.FindStringSubmatch(l); m != nil {
		return parse("2006/01/02 15:04:05", m[1])
	}
	if m := fpmTime.FindStringSubmatch(l); m != nil {
		return parse("02-Jan-2006 15:04:05", m[1])
	}
	if m := dbTime.FindStringSubmatch(l); m != nil {
		return parse("2006-01-02 15:04:05", strings.Join(strings.Fields(m[1]), " "))
	}
	if m := mysqlTime.FindStringSubmatch(l); m != nil {
		return parse(time.RFC3339, m[1]+m[2])
	}
	if m := oldDBTime.FindStringSubmatch(l); m != nil {
		return parse("060102 15:04:05", strings.Join(strings.Fields(m[1]), " "))
	}
	return time.Time{}, false
}
