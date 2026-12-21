package collectors

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"regexp"
	"strings"
	"time"

	"agent/internal/collect"
	"agent/internal/safefs"
	"agent/internal/scan"
)

// Integrity looks for signs of a hidden compromise: web shells, PHP in
// images, suspicious scheduled tasks, recently changed SSH keys and altered
// system packages. Only counters leave the server.
type Integrity struct {
	Now func() time.Time
}

func (Integrity) Name() string             { return "integrity" }
func (Integrity) Applies(collect.Env) bool { return true }

// maxSmallFile bounds crontabs and authorized_keys files.
const maxSmallFile = 1 << 20

func (c Integrity) Collect(ctx context.Context, d collect.Deps) (map[string]any, error) {
	now := time.Now
	if c.Now != nil {
		now = c.Now
	}
	users, ok := passwdUsers(d.FS)
	f := map[string]any{
		"cron":      cronFacts(d.FS, users, ok),
		"ssh_keys":  sshKeyFacts(d.FS, users, ok, now()),
		"packages":  map[string]any{"status": "skipped"},
		"webshells": map[string]any{"status": "skipped"},
	}
	if !d.Deep {
		return f, nil
	}
	// This collector runs last (Late) and shares the time left: a third at
	// most for the package check, the rest for the website files, so a large
	// server gets partial results instead of none.
	pctx, cancel := shareOf(ctx, 3)
	f["packages"] = packageFacts(pctx, d)
	cancel()
	sctx, cancel := withMargin(ctx, 20*time.Second)
	lim := scan.DefaultLimits
	if d.Detail != nil {
		start := time.Now()
		lim.OnSite = func(done, total, files int, bytes int64) {
			d.Detail(fmt.Sprintf("website files: %d/%d sites read, %d files, %.1f GB, %s", done, total, files, float64(bytes)/(1<<30), time.Since(start).Round(time.Second)))
		}
	}
	r := scan.Sites(sctx, d.FS, now(), lim)
	cancel()
	ws := map[string]any{"status": string(r.Status), "files_scanned": r.FilesScanned, "bytes_read": r.BytesRead}
	if r.NotScanned > 0 {
		ws["not_scanned"] = r.NotScanned
		ws["not_scanned_sites"] = toAny(r.NotScannedSites)
	}
	if r.Status == scan.StatusOK || len(r.Sites) > 0 {
		sites := []any{}
		for _, s := range r.Sites {
			sites = append(sites, map[string]any{
				"domain": s.Domain, "php_files": s.PHPFiles, "suspicious": s.Suspicious,
				"suspicious_recent_30d": s.SuspiciousRecent, "images_with_php": s.ImagesWithPHP, "php_in_static_dirs": s.PHPInStaticDirs, "skipped_large": s.SkippedLarge, "unreadable": s.Unreadable,
			})
		}
		ws["sites"] = sites
	}
	f["webshells"] = ws
	return f, nil
}

// Late makes the collector run after all the others (collect.Run).
func (Integrity) Late() bool { return true }

// shareOf gives 1/n of the time left before the deadline of ctx.
func shareOf(ctx context.Context, n int) (context.Context, context.CancelFunc) {
	if dl, ok := ctx.Deadline(); ok {
		return context.WithTimeout(ctx, time.Until(dl)/time.Duration(n))
	}
	return context.WithCancel(ctx)
}

// withMargin ends margin before the deadline of ctx, so the section is still written.
func withMargin(ctx context.Context, margin time.Duration) (context.Context, context.CancelFunc) {
	if dl, ok := ctx.Deadline(); ok {
		return context.WithDeadline(ctx, dl.Add(-margin))
	}
	return context.WithCancel(ctx)
}

// passwdUsers maps each account of /etc/passwd to its home directory; ok is
// false when the file cannot be read.
func passwdUsers(fsys fs.FS) (users map[string]string, ok bool) {
	users = map[string]string{}
	b, err := fs.ReadFile(fsys, "etc/passwd")
	if err != nil {
		return users, false
	}
	for _, l := range strings.Split(string(b), "\n") {
		if p := strings.Split(l, ":"); len(p) >= 7 {
			users[p[0]] = p[5]
		}
	}
	return users, true
}

var (
	cronEnv = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*\s*=`)
	// A command position: start of line or after ; & | or a launcher.
	cmdStart = `(?:^|[;&|(]\s*|\b(?:sh|bash|nohup|exec|setsid)\s+)`
	cronBad  = []*regexp.Regexp{
		regexp.MustCompile(`\b(curl|wget|fetch)\b[^;]*\|\s*(sudo\s+)?(ba|da|z|k)?sh\b`),
		regexp.MustCompile(`\b(curl|wget|fetch)\b[^;]*\|\s*(python[0-9.]*|perl|php|ruby)\b`),
		regexp.MustCompile(`\bbase64\s+(-d|--decode|-D)\b`),
		regexp.MustCompile(cmdStart + `(/tmp|/var/tmp|/dev/shm)/`),
		regexp.MustCompile(cmdStart + `/\S*/\.[A-Za-z0-9_-]`),
		regexp.MustCompile(`\b(python[0-9.]*|perl|ruby)\s+-(c|e)\b`),
		regexp.MustCompile(`\b(nc|ncat|socat)\s+-`),
		regexp.MustCompile(`/dev/(tcp|udp)/`),
	}
)

var acmeJob = regexp.MustCompile(`"?/\S*/\.acme\.sh"?/acme\.sh\s+--cron\b`)

// suspiciousCron reports whether a crontab line runs something an attacker
// typically leaves behind. A plain wget or curl of a website is normal.
func suspiciousCron(line string) bool {
	// Drop the schedule (and the user field of system crontabs) so that a
	// command position can match at the start.
	fields := strings.Fields(line)
	var cmds []string
	switch {
	case strings.HasPrefix(line, "@") && len(fields) > 1:
		cmds = append(cmds, strings.Join(fields[1:], " "))
		if len(fields) > 2 {
			cmds = append(cmds, strings.Join(fields[2:], " "))
		}
	case len(fields) > 5:
		cmds = append(cmds, strings.Join(fields[5:], " "))
		if len(fields) > 6 {
			cmds = append(cmds, strings.Join(fields[6:], " "))
		}
	}
	for _, cmd := range cmds {
		// acme.sh installs its renewal job in a hidden directory by design.
		cmd = acmeJob.ReplaceAllString(cmd, "acme.sh --cron")
		for _, re := range cronBad {
			if re.MatchString(cmd) {
				return true
			}
		}
	}
	return false
}

// cronFacts reads the system and user crontabs, without following links.
func cronFacts(fsys fs.FS, users map[string]string, usersOK bool) map[string]any {
	tabs, entries, suspicious, orphans, unreadable := 0, 0, 0, 0, 0
	if !usersOK {
		unreadable++ // orphan crontabs cannot be told apart
	}
	readTab := func(name string) bool {
		b, err := safefs.ReadFile(fsys, name, maxSmallFile)
		if err != nil {
			unreadable++
			return false
		}
		for _, l := range strings.Split(string(b), "\n") {
			l = strings.TrimSpace(l)
			if l == "" || strings.HasPrefix(l, "#") || cronEnv.MatchString(l) {
				continue
			}
			entries++
			if suspiciousCron(l) {
				suspicious++
			}
		}
		return true
	}
	if _, err := fs.Stat(fsys, "etc/crontab"); err == nil {
		readTab("etc/crontab")
	}
	if es, err := fs.ReadDir(fsys, "etc/cron.d"); err == nil {
		for _, e := range es {
			if !strings.HasPrefix(e.Name(), ".") {
				readTab("etc/cron.d/" + e.Name())
			}
		}
	}
	// Debian keeps user crontabs in crontabs/, Red Hat directly in cron/.
	for _, dir := range []string{"var/spool/cron/crontabs", "var/spool/cron"} {
		es, err := fs.ReadDir(fsys, dir)
		if err != nil {
			continue
		}
		for _, e := range es {
			if e.IsDir() || strings.HasPrefix(e.Name(), ".") {
				continue
			}
			if readTab(dir + "/" + e.Name()) {
				tabs++
				if _, ok := users[e.Name()]; !ok && usersOK {
					orphans++
				}
			}
		}
	}
	return map[string]any{"status": "ok", "tabs": tabs, "entries": entries, "suspicious": suspicious, "orphan_tabs": orphans, "unreadable": unreadable}
}

// sshKeyFacts counts authorized keys of every account and the files changed
// in the last 7 days. A file date can be forged: it is a signal, not a proof.
func sshKeyFacts(fsys fs.FS, users map[string]string, usersOK bool, now time.Time) map[string]any {
	files, keys, recent, unreadable := 0, 0, 0, 0
	if !usersOK {
		unreadable++
	}
	seen := map[string]bool{}
	for _, home := range users {
		home = strings.Trim(path.Clean("/"+home), "/")
		if home == "" || seen[home] {
			continue
		}
		seen[home] = true
		for _, n := range []string{"authorized_keys", "authorized_keys2"} {
			name := home + "/.ssh/" + n
			if _, err := fs.Lstat(fsys, name); err != nil {
				if !errors.Is(err, fs.ErrNotExist) {
					unreadable++
				}
				continue
			}
			b, err := safefs.ReadFile(fsys, name, maxSmallFile)
			info, serr := fs.Lstat(fsys, name)
			if err != nil || serr != nil {
				unreadable++
				continue
			}
			files++
			keys += countKeys(b)
			if now.Sub(info.ModTime()) < 7*24*time.Hour {
				recent++
			}
		}
	}
	return map[string]any{"files": files, "keys": keys, "modified_7d": recent, "unreadable": unreadable}
}

// Directories where an altered file means a compromised system.
var systemDirs = regexp.MustCompile(`^/(usr/)?(bin|sbin|lib|lib32|lib64|libx32|libexec)/`)

func packageFacts(ctx context.Context, d collect.Deps) map[string]any {
	id := "dpkg-verify"
	if _, err := fs.Stat(d.FS, "usr/bin/dpkg"); err != nil {
		if _, err := fs.Stat(d.FS, "usr/bin/rpm"); err != nil {
			return map[string]any{"status": "not_applicable"}
		}
		id = "rpm-verify" // same line format, seen on AlmaLinux 8 and 9
	}
	res, err := d.Run.Run(ctx, id)
	// dpkg -V returned 0 on the lab even with changed files; rpm -Va returns 1 when a file differs.
	if err != nil || res.Truncated || (res.ExitCode != 0 && res.ExitCode != 1) {
		return map[string]any{"status": "error"}
	}
	return parseDpkgVerify(res.Stdout)
}

// parseDpkgVerify reads "dpkg -V" or "rpm -Va" lines: nine check characters
// (the third is "5" when the digest differs) or "missing", an optional file
// attribute ("c" for configuration files; rpm also has d, g, l, r), then the path.
func parseDpkgVerify(b []byte) map[string]any {
	system, other, conf, missing := 0, 0, 0, 0
	for _, l := range strings.Split(string(b), "\n") {
		fl := strings.Fields(l)
		if len(fl) < 2 {
			continue
		}
		p := fl[len(fl)-1]
		isConf := len(fl) == 3 && fl[1] == "c"
		switch {
		case fl[0] == "missing":
			missing++
		case len(fl[0]) != 9 || fl[0][2] != '5':
		case isConf:
			conf++
		case systemDirs.MatchString(p):
			system++
		default:
			other++
		}
	}
	return map[string]any{"status": "ok", "altered_system": system, "altered_other": other, "conffiles_changed": conf, "missing": missing}
}
