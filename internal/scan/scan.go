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

// Limits bound one scan.
type Limits struct {
	MaxFiles     int   // entries visited
	MaxBytes     int64 // bytes read in total
	MaxFileBytes int64 // of a larger file, only the first and last halves of this are read
	// MaxImageBytes is the same for images: code hidden in an image sits at
	// its start (metadata) or at its end (appended), never in the middle.
	MaxImageBytes int64
	RecentDays    int
	// OnSite is told after each site directory (nil: silent).
	OnSite func(done, total, files int, bytes int64)
}

// Readers is the number of files read at once during the scan.
const Readers = 3

// DefaultLimits only stop a runaway scan (a loop of mounts, a disk that never
// ends): a real server, however large, is read to the end.
var DefaultLimits = Limits{MaxFiles: 50000000, MaxBytes: 2 << 40, MaxFileBytes: 2 << 20, MaxImageBytes: 256 << 10, RecentDays: 30}

// Site holds the counters of one vhost directory.
type Site struct {
	Domain           string `json:"domain"`
	PHPFiles         int    `json:"php_files"`
	Suspicious       int    `json:"suspicious"`
	SuspiciousRecent int    `json:"suspicious_recent_30d"`
	ImagesWithPHP    int    `json:"images_with_php"`
	PHPInStaticDirs  int    `json:"php_in_static_dirs"` // PHP under uploads, images or css
	SkippedLarge     int    `json:"skipped_large"`      // read in part (head and tail)
	Unreadable       int    `json:"unreadable"`         // files or directories that could not be read
}

// Result of a scan. Sites is nil unless Status is "ok".
type Result struct {
	Status       Status `json:"status"`
	FilesScanned int    `json:"files_scanned"`
	BytesRead    int64  `json:"bytes_read"`
	Sites        []Site `json:"sites,omitempty"`
	// NotScanned counts the sites left when the scan stopped (limit or time):
	// Sites then holds only the sites scanned to the end.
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
	// A long encoded literal and a decoding call on the same line.
	blobLine  = regexp.MustCompile(`(?im)^.*\b(eval|base64_decode|gzinflate|gzuncompress|str_rot13)\s*\(.*[A-Za-z0-9+/]{1000}.*$|^.*[A-Za-z0-9+/]{1000}.*\b(eval|base64_decode|gzinflate|gzuncompress|str_rot13)\s*\(.*$`)
	longBlob  = regexp.MustCompile(`[A-Za-z0-9+/]{1000}`)
	includeRe = regexp.MustCompile(`(?i)^\s*(?:include|require)(?:_once)?\b`)
	phpOpen   = regexp.MustCompile(`(?i)<\?php\s`)

	// A file that only holds comments ("Silence is golden"), put by many
	// plugins in every folder to stop directory listings.
	commentOnly = regexp.MustCompile(`^\s*<\?php\s*(//[^\n]*\s*|#[^\n]*\s*|/\*[\s\S]*?\*/\s*)*(\?>\s*)?$`)
	// A data file guarded by an exit, as security plugins keep their logs.
	exitGuard = regexp.MustCompile(`^\s*<\?php\s*(exit|die)\s*(\(\s*[0-9]*\s*\))?\s*;?\s*\?>`)
)

// harmless reports whether PHP in a static folder is one of the known
// healthy forms: comments only, or data behind an exit with no other code.
func harmless(b []byte) bool {
	// A "//" or "#" comment ends at "?>": a second "<?" would be code.
	if bytes.Count(b, []byte("<?")) == 1 && commentOnly.Match(b) {
		return true
	}
	loc := exitGuard.FindIndex(b)
	return loc != nil && !bytes.Contains(b[loc[1]:], []byte("<?"))
}

// staticDirs are folders that hold files for visitors, never code: PHP in
// them is how the shells of a hacked upload form are left. "fonts", "cache"
// and "assets" are left out: healthy code keeps PHP there (font metrics,
// cache plugins, plugin assets).
var staticDirs = map[string]bool{"uploads": true, "upload": true, "images": true, "img": true, "css": true}

// skipDirs hold third-party packages, outside the site's own folders.
var skipDirs = map[string]bool{"vendor": true, "node_modules": true}

// InStaticDir reports whether a path below a site has a static folder among
// its parents, outside third-party packages.
func InStaticDir(p string) bool {
	dirs := strings.Split(path.Dir(p), "/")
	found := false
	for _, d := range dirs {
		l := strings.ToLower(d)
		if skipDirs[l] {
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
	return decodeEval.Match(b) || inputExec.Match(b) || (longBlob.Match(b) && blobLine.Match(b))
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

// Folders scans these directories, in order.
func Folders(ctx context.Context, fsys fs.FS, now time.Time, l Limits, folders []Folder) Result {
	recent := now.AddDate(0, 0, -l.RecentDays)
	res := Result{Status: StatusOK}
	sites := map[string]*Site{}
	visited := 0
	total := len(folders)
	left := total
	for at, folder := range folders {
		// Scanned into its own record, merged once the directory is done (or,
		// when the scan stops inside it, merged only if it found something).
		s := &Site{Domain: folder.Domain}
		status := Status("")
		// The walk hands files to a few readers: reading and matching is most
		// of the time on a large server (all at low priority, like the agent).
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
						static = j.isPHP && InStaticDir(strings.TrimPrefix(j.p, folder.Dir+"/")) && !harmless(b)
					}
					mu.Lock()
					switch {
					case err != nil:
						s.Unreadable++ // a file that cannot be read, or that vanished
					case stop.Load():
					default:
						if partial && !j.isImg { // images are read at both ends on purpose
							s.SkippedLarge++
						}
						res.FilesScanned++
						if res.BytesRead += int64(len(b)); res.BytesRead > l.MaxBytes {
							status = StatusTooLarge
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
		w, err := safefs.Walk(ctx, fsys, folder.Dir, l.MaxFiles-visited, func(p string, d fs.DirEntry) error {
			if stop.Load() {
				return fs.SkipAll
			}
			if !d.Type().IsRegular() {
				return nil // a linked directory is never entered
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
		visited += w.Entries
		s.Unreadable += w.Unreadable // directories that cannot be listed
		switch {
		case errors.Is(err, safefs.ErrLimit):
			status = StatusTooLarge
		case err != nil:
			status = StatusTimeout
		}
		if status != "" {
			// Keep the sites scanned to the end, and what the stopped one already
			// found (certain); a stopped site without finding is only counted.
			if s.Suspicious+s.ImagesWithPHP+s.PHPInStaticDirs > 0 {
				merge(sites, s)
			}
			out := Result{Status: status, FilesScanned: res.FilesScanned, BytesRead: res.BytesRead, NotScanned: left, NotScannedSites: notReached(folders[at:])}
			for _, s := range sites {
				out.Sites = append(out.Sites, *s)
			}
			sort.Slice(out.Sites, func(i, j int) bool { return out.Sites[i].Domain < out.Sites[j].Domain })
			return out
		}
		merge(sites, s)
		left--
		if l.OnSite != nil {
			l.OnSite(total-left, total, res.FilesScanned, res.BytesRead)
		}
	}
	for _, s := range sites {
		res.Sites = append(res.Sites, *s)
	}
	sort.Slice(res.Sites, func(i, j int) bool { return res.Sites[i].Domain < res.Sites[j].Domain })
	if res.Sites == nil {
		res.Sites = []Site{}
	}
	return res
}

// notReached lists the sites from the one stopped to the end, by domain name only.
func notReached(folders []Folder) []string {
	out := []string{}
	for _, f := range folders {
		if f.Domain != "other" {
			out = append(out, f.Domain)
		}
	}
	return out
}

// merge adds the counters of one directory to its site ("other" gathers
// the directories whose name is not a domain).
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
