// Package scan looks for signs of a hacked website in the Plesk vhosts:
// PHP web shells and PHP code hidden in images. Files are read in place and
// only counters per site leave the package: never a path or file content.
package scan

import (
	"bytes"
	"context"
	"errors"
	"io"
	"io/fs"
	"path"
	"regexp"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"agent/internal/runner"
	"agent/internal/safefs"
)

const vhosts = "var/www/vhosts"

// Status of a scan.
type Status string

const (
	StatusOK       Status = "ok"
	StatusMissing  Status = "missing"
	StatusTooLarge Status = "too_large"
	StatusTimeout  Status = "timeout"
	// StatusNoSite: the web server of a machine without a control panel serves no folder.
	StatusNoSite Status = "no_site"
)

// Limits bound the scan of each site: the files of one never take the place of
// the others.
type Limits struct {
	MaxFiles     int   // entries visited
	MaxBytes     int64 // bytes read
	MaxFileBytes int64 // of a larger file, only the first and last halves of this are read
	// MaxImageBytes is the same for images: most are read whole; of a larger one,
	// the start (metadata) and the end (appended code) are.
	MaxImageBytes int64
	RecentDays    int
	// OnSite is told after each site directory (nil: silent).
	OnSite func(done, total, files int, bytes int64)
}

// Readers is the number of files read at once during the scan.
const Readers = 3

// DefaultLimits only stop a runaway scan (a loop of mounts, a disk that never
// ends): a real server, however large, is read to the end.
var DefaultLimits = Limits{MaxFiles: 50000000, MaxBytes: 2 << 40, MaxFileBytes: 2 << 20, MaxImageBytes: 8 << 20, RecentDays: 30}

// Site holds the counters of one vhost directory.
type Site struct {
	Domain           string `json:"domain"`
	PHPFiles         int    `json:"php_files"`
	Suspicious       int    `json:"suspicious"`
	SuspiciousRecent int    `json:"suspicious_recent_30d"`
	ImagesWithPHP    int    `json:"images_with_php"`
	PHPInStaticDirs  int    `json:"php_in_static_dirs"` // PHP under uploads, images or css
	SkippedLarge     int    `json:"skipped_large"`      // read in part (head and tail)
	ImagesInPart     int    `json:"images_in_part"`     // large images, read at both ends
	Unreadable       int    `json:"unreadable"`         // files or directories that could not be read
}

// Result of a scan. Sites is nil unless Status is "ok".
type Result struct {
	Status       Status `json:"status"`
	FilesScanned int    `json:"files_scanned"`
	BytesRead    int64  `json:"bytes_read"`
	Sites        []Site `json:"sites,omitempty"`
	// NotScanned counts the sites not read to the end (limit or time): what was
	// found in them is in Sites, nothing found there proves nothing.
	NotScanned int `json:"not_scanned,omitempty"`
	// NotScannedSites names them (directories whose name is a domain).
	NotScannedSites []string `json:"not_scanned_sites,omitempty"`
}

// Directories Plesk keeps under the vhosts root that are not customer sites.
var notSites = map[string]bool{"system": true, "chroot": true, "default": true, "fs": true, ".skel": true, "fs-passwd": true}

var (
	phpExt = regexp.MustCompile(`(?i)\.(php[3-8]?|pht|phtml|phar)$`)
	imgExt = regexp.MustCompile(`(?i)\.(jpe?g|png|gif|ico|webp|bmp|svg)$`)

	// Signatures checked on the lab: none of them matches healthy WordPress
	// or Laravel code, while each word alone (eval, base64_decode, gzinflate)
	// is common in healthy code.
	decodeEval = regexp.MustCompile(`(?i)\b(eval|assert)\s*\(\s*@?\s*(base64_decode|gzinflate|gzuncompress|gzdecode|str_rot13|strrev|hex2bin|convert_uudecode)\s*\(`)
	inputExec  = regexp.MustCompile(`(?i)\b(eval|assert|system|exec|passthru|shell_exec|popen|proc_open|create_function)\s*\(\s*@?\s*(stripslashes\s*\(\s*)?\$_(GET|POST|REQUEST|COOKIE|SERVER)\b`)
	decodeCall = regexp.MustCompile(`(?i)\b(eval|base64_decode|gzinflate|gzuncompress|str_rot13)\s*\(`)
	includeRe  = regexp.MustCompile(`(?i)^\s*(?:include|require)(?:_once)?\b`)
	phpOpen    = regexp.MustCompile(`(?i)<\?php\s`)

	// A data file guarded by an exit, as security plugins keep their logs.
	exitGuard = regexp.MustCompile(`^\s*<\?php\s*(exit|die)\s*(\(\s*[0-9]*\s*\))?\s*;?\s*\?>`)
)

// harmless reports whether PHP in a static folder is one of the known
// healthy forms: comments only, or data behind an exit with no other code.
func harmless(b []byte) bool {
	if commentsOnly(b) {
		return true
	}
	loc := exitGuard.FindIndex(b)
	return loc != nil && !bytes.Contains(b[loc[1]:], []byte("<?"))
}

const phpSpace = " \t\r\n\v\f"

// commentsOnly recognises a file that only holds comments ("Silence is
// golden"), put by many plugins in every folder to stop directory listings. It
// reads like PHP does: a block comment ends at the first "*/", a line comment at
// the end of the line (a carriage return is one) or at "?>".
func commentsOnly(b []byte) bool {
	b, ok := bytes.CutPrefix(bytes.TrimLeft(b, phpSpace), []byte("<?php"))
	if !ok {
		return false
	}
	for {
		b = bytes.TrimLeft(b, phpSpace)
		switch {
		case len(b) == 0:
			return true
		case bytes.HasPrefix(b, []byte("?>")):
			return len(bytes.TrimLeft(b[2:], phpSpace)) == 0
		case bytes.HasPrefix(b, []byte("/*")):
			end := bytes.Index(b[2:], []byte("*/"))
			if end < 0 {
				return false
			}
			b = b[2+end+2:]
		case bytes.HasPrefix(b, []byte("//")) || b[0] == '#' && !bytes.HasPrefix(b, []byte("#[")): // "#[" is an attribute
			end := bytes.IndexAny(b, "\r\n")
			if tag := bytes.Index(b, []byte("?>")); tag >= 0 && (end < 0 || tag < end) {
				end = tag
			}
			if end < 0 {
				return true
			}
			b = b[end:]
		default:
			return false
		}
	}
}

// blobText is the length of an encoded literal that healthy code does not put
// next to a decoding call.
const blobText = 1000

// decodedBlob finds a long encoded literal and a decoding call on the same
// line; a call written over several lines ("eval", then its parenthesis) counts
// as one. One pass over the file, whatever it holds.
func decodedBlob(b []byte) bool {
	from := 0
	next := func() (start, end int) { // the next call, after the last one
		loc := decodeCall.FindIndex(b[from:])
		if loc == nil {
			return len(b), len(b)
		}
		start, end = from+loc[0], from+loc[1]
		from = end
		return start, end
	}
	lineEnd := func(pos int) int {
		if i := bytes.IndexByte(b[pos:], '\n'); i >= 0 {
			return pos + i
		}
		return len(b)
	}
	start, stop := next()
	for pos := 0; start < len(b); {
		end, call := lineEnd(pos), false
		for start < end {
			if call = true; stop > end {
				end = lineEnd(stop)
			}
			start, stop = next()
		}
		if call && longRun(b[pos:end]) {
			return true
		}
		pos = end + 1
	}
	return false
}

func longRun(line []byte) bool {
	n := 0
	for _, c := range line {
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '+' || c == '/' {
			if n++; n >= blobText {
				return true
			}
		} else {
			n = 0
		}
	}
	return false
}

// staticDirs are folders that hold files for visitors, never code: PHP in
// them is how the shells of a hacked upload form are left. "fonts", "cache"
// and "assets" are left out: healthy code keeps PHP there (font metrics,
// cache plugins, plugin assets).
var staticDirs = map[string]bool{"uploads": true, "upload": true, "images": true, "img": true, "css": true}

// skipDirs hold third-party packages, outside the site's own folders.
var skipDirs = map[string]bool{"vendor": true, "node_modules": true}

// InStaticDir reports whether a path below a site has a static folder among
// its parents, unless a folder of third-party packages comes before it.
func InStaticDir(p string) bool {
	dirs := strings.Split(path.Dir(p), "/")
	found := false
	for _, d := range dirs {
		l := strings.ToLower(d)
		if skipDirs[l] && !found { // "uploads/vendor" is not a package folder
			return false
		}
		found = found || staticDirs[l]
	}
	return found
}

// IsPHP reports whether a file name has an extension that PHP may run
// (.php, .php3 to .php8, .pht, .phtml, .phar).
func IsPHP(name string) bool { return phpExt.MatchString(name) }

// Suspicious reports whether PHP source looks like a web shell.
func Suspicious(b []byte) bool {
	return decodeEval.Match(b) || inputExec.Match(b) || decodedBlob(b)
}

// PHPInImage reports whether an image holds PHP code. The short tag "<?=" alone
// proves nothing: these three bytes come up by chance in one large image out of
// 64. It counts only when text that can be code follows it.
func PHPInImage(b []byte) bool {
	if phpOpen.Match(b) {
		return true
	}
	for {
		i := bytes.Index(b, []byte("<?="))
		if i < 0 {
			return false
		}
		b = b[i+3:]
		n := 0
		for n < len(b) && n < 200 && (b[n] >= 0x20 && b[n] < 0x7f || b[n] == '\n' || b[n] == '\r' || b[n] == '\t') {
			n++
		}
		if n >= shortTagText && (bytes.ContainsAny(b[:n], "$`(") || includeRe.Match(b[:n])) {
			return true
		}
	}
}

// shortTagText is the readable text needed after "<?=": the shortest useful
// shell, a request parameter run between backquotes, is that long.
const shortTagText = 12

// Folder is the directory of one site.
type Folder struct {
	Domain string // "other" when it has no valid name
	Dir    string
}

// Sites scans every vhost directory under /var/www/vhosts.
func Sites(ctx context.Context, fsys fs.FS, now time.Time, l Limits) Result {
	if !safefs.IsRealDir(fsys, vhosts) {
		return Result{Status: StatusMissing}
	}
	entries, err := safefs.ReadDir(fsys, vhosts, l.MaxFiles)
	if errors.Is(err, safefs.ErrLimit) {
		return Result{Status: StatusTooLarge}
	}
	if err != nil {
		return Result{Status: StatusMissing}
	}
	folders := []Folder{}
	for _, e := range entries {
		if !e.IsDir() || notSites[e.Name()] { // a link is not a directory entry
			continue
		}
		name := e.Name()
		if !runner.DomainPattern.MatchString(name) {
			name = "other"
		}
		folders = append(folders, Folder{name, path.Join(vhosts, e.Name())})
	}
	return Folders(ctx, fsys, now, l, folders)
}

// minShare is the least time given to a site at its turn.
var minShare = 2 * time.Minute

// Folders scans these directories, in order. Each one gets its share of the
// time left; those that needed more are read again once the others are done.
func Folders(ctx context.Context, fsys fs.FS, now time.Time, l Limits, folders []Folder) Result {
	res := Result{Status: StatusOK}
	sites := map[string]*Site{}
	total, done := len(folders), 0
	cut := map[int]bool{}
	first := map[int]*Site{} // what the first pass found in the sites it did not finish
	turn := make([]int, total)
	for i := range turn {
		turn[i] = i
	}
	for pass := 1; pass <= 2; pass++ {
		var again []int
		for n, i := range turn {
			sctx, cancel := share(ctx, len(turn)-n+len(again))
			r := one(sctx, fsys, now, l, folders[i])
			cancel()
			if r.status == StatusTimeout && pass == 1 && ctx.Err() == nil {
				again, first[i] = append(again, i), r.site
				continue
			}
			res.FilesScanned += r.files
			res.BytesRead += r.bytes
			if r.status == "" {
				merge(sites, r.site)
				if done++; l.OnSite != nil {
					l.OnSite(done, total, res.FilesScanned, res.BytesRead)
				}
				continue
			}
			// What the stopped one already found is certain; without finding it is only counted.
			// The second pass may have had less time than the first.
			if first[i] != nil {
				r.site.atLeast(first[i])
			}
			if r.site.Suspicious+r.site.ImagesWithPHP+r.site.PHPInStaticDirs > 0 {
				merge(sites, r.site)
			}
			cut[i] = true
			if res.Status != StatusTooLarge {
				res.Status = r.status
			}
		}
		turn = again
	}
	for _, s := range sites {
		res.Sites = append(res.Sites, *s)
	}
	sort.Slice(res.Sites, func(i, j int) bool { return res.Sites[i].Domain < res.Sites[j].Domain })
	if len(cut) == 0 {
		if res.Sites == nil {
			res.Sites = []Site{}
		}
		return res
	}
	res.NotScanned, res.NotScannedSites = len(cut), []string{}
	for i, f := range folders { // by domain name only
		if cut[i] && f.Domain != "other" {
			res.NotScannedSites = append(res.NotScannedSites, f.Domain)
		}
	}
	return res
}

// share gives one of n sites its part of the time left before the deadline.
func share(ctx context.Context, n int) (context.Context, context.CancelFunc) {
	if dl, ok := ctx.Deadline(); ok {
		return context.WithTimeout(ctx, max(minShare, time.Until(dl)/time.Duration(n)))
	}
	return context.WithCancel(ctx)
}

// scanned is what one directory gave; status is empty when it was read to the end.
type scanned struct {
	site   *Site
	status Status
	files  int
	bytes  int64
}

// one scans a directory. The walk hands files to a few readers: reading and
// matching is most of the time on a large server (all at low priority, like
// the agent).
func one(ctx context.Context, fsys fs.FS, now time.Time, l Limits, folder Folder) scanned {
	recent := now.AddDate(0, 0, -l.RecentDays)
	s := &Site{Domain: folder.Domain}
	res := scanned{site: s}
	type job struct {
		p            string
		isPHP, isImg bool
	}
	jobs := make(chan job, 64)
	var mu sync.Mutex
	var stop atomic.Bool
	var wg sync.WaitGroup
	for i := 0; i < Readers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range jobs {
				if stop.Load() || ctx.Err() != nil {
					continue // drain the queue
				}
				limit := l.MaxFileBytes
				if j.isImg && l.MaxImageBytes > 0 {
					limit = l.MaxImageBytes
				}
				b, info, partial, err := read(fsys, j.p, limit)
				var suspicious, image, static bool
				if err == nil {
					suspicious = j.isPHP && Suspicious(b)
					image = j.isImg && PHPInImage(b)
					static = j.isPHP && InStaticDir(strings.TrimPrefix(j.p, folder.Dir+"/")) && (partial || !harmless(b))
				}
				mu.Lock()
				switch {
				case err != nil:
					s.Unreadable++ // a file that cannot be read, or that vanished
				case stop.Load():
				default:
					if partial && j.isImg { // images are read at both ends on purpose
						s.ImagesInPart++
					} else if partial {
						s.SkippedLarge++
					}
					res.files++
					if res.bytes += int64(len(b)); res.bytes > l.MaxBytes {
						res.status = StatusTooLarge
						stop.Store(true)
					}
					if suspicious {
						s.Suspicious++
						if info.ModTime().After(recent) {
							s.SuspiciousRecent++
						}
					}
					if image {
						s.ImagesWithPHP++
					}
					if static {
						s.PHPInStaticDirs++
					}
				}
				mu.Unlock()
			}
		}()
	}
	w, err := safefs.Walk(ctx, fsys, folder.Dir, l.MaxFiles, func(p string, d fs.DirEntry) error {
		if stop.Load() {
			return fs.SkipAll
		}
		if d.Type()&fs.ModeSymlink != 0 {
			// Never followed. What some of them show is not read: said.
			if hidesFiles(fsys, folder.Dir, p) {
				mu.Lock()
				s.Unreadable++
				mu.Unlock()
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		isPHP, isImg := phpExt.MatchString(p), imgExt.MatchString(p)
		if !isPHP && !isImg {
			return nil
		}
		if isPHP {
			mu.Lock()
			s.PHPFiles++
			mu.Unlock()
		}
		select {
		case jobs <- job{p, isPHP, isImg}:
		case <-ctx.Done():
			return ctx.Err()
		}
		return nil
	})
	close(jobs)
	wg.Wait()
	if err == nil && ctx.Err() != nil {
		err = ctx.Err() // stopped while the readers finished
	}
	s.Unreadable += w.Unreadable // directories that cannot be listed
	switch {
	case errors.Is(err, safefs.ErrLimit):
		res.status = StatusTooLarge
	case err != nil:
		res.status = StatusTimeout
	}
	return res
}

// hidesFiles tells whether a link made by the site itself shows what the scan does
// not read: a folder or a PHP file out of the site, or PHP under another extension. Links made by root are those of the
// panel or of the administrator.
func hidesFiles(fsys fs.FS, dir, p string) bool {
	info, err := fs.Lstat(fsys, p)
	if err != nil {
		return false
	}
	if st, ok := info.Sys().(*syscall.Stat_t); ok && st.Uid == 0 {
		return false
	}
	target, err := fs.ReadLink(fsys, p)
	if err != nil {
		return false
	}
	if !strings.HasPrefix(target, "/") {
		target = path.Join("/", path.Dir(p), target)
	}
	target = strings.TrimPrefix(path.Clean(target), "/")
	if target == dir || strings.HasPrefix(target, dir+"/") {
		return phpExt.MatchString(p) && !phpExt.MatchString(target) // read at its own place, unless its name there is not PHP
	}
	if rest, ok := strings.CutPrefix(target, "var/www/vhosts/"); ok && strings.Contains(rest, "/") && !phpExt.MatchString(p) {
		return false // a folder of another site, read there
	}
	at, err := fs.Stat(fsys, p)
	if err != nil || (!at.IsDir() && !phpExt.MatchString(p)) {
		return false
	}
	// Installed programs, such as the versions of Node.js that Plesk links in the
	// site: only root writes there.
	st, ok := at.Sys().(*syscall.Stat_t)
	installed := ok && st.Uid == 0 && at.Mode().Perm()&0o022 == 0 && (strings.HasPrefix(target, "opt/") || strings.HasPrefix(target, "usr/"))
	return !installed
}

// merge adds the counters of one directory to its site ("other" gathers
// the directories whose name is not a domain).
// atLeast raises what a reading stopped early found to what another reading of
// the same site had found: both started from the same place.
func (s *Site) atLeast(o *Site) {
	s.PHPFiles = max(s.PHPFiles, o.PHPFiles)
	s.Suspicious = max(s.Suspicious, o.Suspicious)
	s.SuspiciousRecent = max(s.SuspiciousRecent, o.SuspiciousRecent)
	s.ImagesWithPHP = max(s.ImagesWithPHP, o.ImagesWithPHP)
	s.PHPInStaticDirs = max(s.PHPInStaticDirs, o.PHPInStaticDirs)
	s.SkippedLarge = max(s.SkippedLarge, o.SkippedLarge)
	s.ImagesInPart = max(s.ImagesInPart, o.ImagesInPart)
	s.Unreadable = max(s.Unreadable, o.Unreadable)
}

func merge(sites map[string]*Site, s *Site) {
	t := sites[s.Domain]
	if t == nil {
		sites[s.Domain] = s
		return
	}
	t.PHPFiles += s.PHPFiles
	t.Suspicious += s.Suspicious
	t.SuspiciousRecent += s.SuspiciousRecent
	t.ImagesWithPHP += s.ImagesWithPHP
	t.PHPInStaticDirs += s.PHPInStaticDirs
	t.SkippedLarge += s.SkippedLarge
	t.ImagesInPart += s.ImagesInPart
	t.Unreadable += s.Unreadable
}

// read opens a file without following any link. A file larger than limit
// is read in part: its first and last limit/2 bytes, where web shells are
// usually added; partial is then true.
func read(fsys fs.FS, name string, limit int64) (b []byte, info fs.FileInfo, partial bool, err error) {
	f, err := safefs.Open(fsys, name)
	if err != nil {
		return nil, nil, false, err
	}
	defer f.Close()
	info, err = f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return nil, nil, false, safefs.ErrUnsafe
	}
	if info.Size() <= limit {
		b, err = io.ReadAll(io.LimitReader(f, limit))
		return b, info, false, err
	}
	half := limit / 2
	head := make([]byte, half)
	if _, err = io.ReadFull(f, head); err != nil {
		return nil, nil, false, err
	}
	s, ok := f.(io.Seeker)
	if !ok {
		return nil, nil, false, safefs.ErrUnsafe
	}
	if _, err = s.Seek(-half, io.SeekEnd); err != nil {
		return nil, nil, false, err
	}
	tail, err := io.ReadAll(io.LimitReader(f, half))
	if err != nil {
		return nil, nil, false, err
	}
	return append(append(head, '\n'), tail...), info, true, nil
}
