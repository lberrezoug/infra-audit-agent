package collectors

import (
	"context"
	"errors"
	"io/fs"
	"path"
	"regexp"
	"strings"
	"time"

	"agent/internal/collect"
	"agent/internal/safefs"
)

// Backups of a server without a control panel: nobody keeps their result, so
// the audit looks for the usual tools, for something that starts them and for
// recent archives in the usual folders. A copy made from outside (a snapshot
// of the provider) cannot be seen from the server.

var backupTools = []struct{ name, bin string }{
	{"restic", "restic"}, {"borg", "borg"}, {"borgmatic", "borgmatic"}, {"kopia", "kopia"}, {"duplicity", "duplicity"},
	{"rsnapshot", "rsnapshot"}, {"rdiff-backup", "rdiff-backup"}, {"bacula", "bacula-fd"}, {"bareos", "bareos-fd"},
	{"proxmox-backup", "proxmox-backup-client"}, {"urbackup", "urbackupclientctl"}, {"veeam", "veeamconfig"},
	{"automysqlbackup", "automysqlbackup"}, {"autopostgresqlbackup", "autopostgresqlbackup"}, {"backupninja", "backupninja"},
}

var (
	binDirs      = []string{"usr/bin", "usr/sbin", "usr/local/bin", "usr/local/sbin"}
	backupDirs   = []string{"backup", "backups", "var/backup", "var/backups", "srv/backup", "srv/backups", "opt/backup", "opt/backups", "home/backup", "home/backups", "root/backup", "root/backups", "mnt/backup", "mnt/backups", "data/backup", "data/backups"}
	cronDirs     = []string{"etc/cron.d", "etc/cron.hourly", "etc/cron.daily", "etc/cron.weekly", "etc/cron.monthly"}
	userCronDirs = []string{"var/spool/cron", "var/spool/cron/crontabs"}
	// Accounts whose crontab can save the server; anyone can write in their own.
	backupAccounts = map[string]bool{"root": true, "backup": true, "postgres": true, "mysql": true}
	backupFile     = regexp.MustCompile(`(?i)\.(tar|tgz|tbz2?|txz|tar\.[a-z0-9]+|sql|sql\.[a-z0-9]+|dump|zip|7z|gz|xz|zst|bz2|bak|vma|qcow2)$`)
	backupWords    = regexp.MustCompile(`(?i)\b(restic|borg|borgmatic|kopia|duplicity|rsnapshot|rdiff-backup|proxmox-backup-client|automysqlbackup|autopostgresqlbackup|mysqldump|mariadb-dump|mariabackup|xtrabackup|pg_dump(all)?|pg_basebackup)\b|backup`)
	systemOwn      = regexp.MustCompile(`^(dpkg|apt|alternatives|passwd|shadow|group|gshadow|aptitude|infodir)\b`)
	systemOwnJob   = regexp.MustCompile(`^(dpkg|dpkg-db-backup|apt-compat|etckeeper|lvm2.*)(\.timer)?$`)
)

const (
	maxBackupFiles = 20000 // files looked at in all folders
	maxCronFile    = 256 << 10
	maxJobs        = 1000
)

func plainBackups(ctx context.Context, d collect.Deps, now time.Time) (map[string]any, error) {
	tools := []any{}
	for _, t := range backupTools {
		for _, dir := range binDirs {
			if _, err := fs.Stat(d.FS, dir+"/"+t.bin); err == nil {
				tools = append(tools, t.name)
				break
			}
		}
	}
	f := map[string]any{"panel": "none", "tools": tools}
	scheduled, sure := backupScheduled(d.FS)
	if scheduled || sure {
		f["scheduled"] = scheduled
	}
	latest, complete := latestArchive(ctx, d.FS, now)
	if !latest.IsZero() {
		f["latest_file_age_h"] = max(0, int(now.Sub(latest).Hours()))
	}
	if !complete {
		f["files_partial"] = true
		return f, collect.Partial("some backup folders could not be read entirely")
	}
	if !scheduled && !sure {
		return f, collect.Partial("some scheduled tasks could not be read, or one user has a backup job of their own: whether it saves the server is not known")
	}
	return f, nil
}

// backupScheduled looks for a cron job or a systemd timer that starts a
// backup. The daily copy dpkg makes of its own list is not one. sure is false
// when a task could not be read: "none" is then not certain.
func backupScheduled(fsys fs.FS) (found, sure bool) {
	return jobSearch{words: backupWords, not: systemOwnJob, accounts: backupAccounts}.in(fsys)
}

// jobSearch looks for a scheduled task by the words of its command.
type jobSearch struct {
	words    *regexp.Regexp
	not      *regexp.Regexp  // names of tasks that never count (nil: none)
	accounts map[string]bool // whose crontab counts; that of anyone else leaves a doubt
}

// noSystemd is how Debian writes a task that does nothing when systemd runs the
// server, its timer doing the work.
var noSystemd = regexp.MustCompile(`!\s+-d\s+/run/systemd/system`)

func (j jobSearch) in(fsys fs.FS) (found, sure bool) {
	sure = true
	unread := func(err error) {
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			sure = false
		}
	}
	_, serr := fs.Stat(fsys, "run/systemd/system")
	has := func(name string) bool {
		name, err := safefs.Resolve(fsys, name) // a script is often a link
		if err != nil {
			unread(err)
			return false
		}
		b, err := safefs.ReadFile(fsys, name, maxCronFile)
		if err != nil {
			unread(err)
			return false
		}
		for _, l := range strings.Split(string(b), "\n") {
			if l = strings.TrimSpace(l); l != "" && l[0] != '#' && j.words.MatchString(l) && (serr != nil || !noSystemd.MatchString(strings.ReplaceAll(l, `\!`, "!"))) {
				return true
			}
		}
		return false
	}
	counts := func(name string) bool { return j.not == nil || !j.not.MatchString(name) }
	if has("etc/crontab") || has("etc/anacrontab") {
		return true, true
	}
	for _, dir := range cronDirs {
		entries, err := safefs.ReadDir(fsys, dir, maxJobs)
		if err != nil {
			unread(err)
			continue
		}
		for _, e := range entries {
			if !e.IsDir() && counts(e.Name()) && has(dir+"/"+e.Name()) {
				return true, true
			}
		}
	}
	for _, dir := range userCronDirs {
		entries, err := safefs.ReadDir(fsys, dir, maxJobs)
		if err != nil {
			unread(err)
			continue
		}
		for _, e := range entries {
			if e.IsDir() || !has(dir+"/"+e.Name()) {
				continue
			}
			if j.accounts[e.Name()] {
				return true, true
			}
			sure = false // the job of one person: it may do it for the server, or not
		}
	}
	entries, err := safefs.ReadDir(fsys, "etc/systemd/system/timers.target.wants", maxJobs)
	unread(err)
	for _, e := range entries {
		if counts(e.Name()) && j.words.MatchString(e.Name()) {
			return true, true
		}
	}
	return false, sure
}

// latestArchive finds the date of the newest archive, two folders deep.
func latestArchive(ctx context.Context, fsys fs.FS, now time.Time) (latest time.Time, complete bool) {
	complete = true
	seen := 0
	for _, dir := range backupDirs {
		root, err := safefs.Resolve(fsys, dir) // often a link to another disk
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			complete = false
			continue
		}
		if !safefs.IsRealDir(fsys, root) {
			continue
		}
		w, err := safefs.Walk(ctx, fsys, root, maxBackupFiles-seen, func(name string, e fs.DirEntry) error {
			seen++
			rel := strings.TrimPrefix(name, root+"/")
			if e.IsDir() {
				if strings.Count(rel, "/") >= 2 {
					return fs.SkipDir
				}
				return nil
			}
			if !e.Type().IsRegular() || !backupFile.MatchString(e.Name()) || (path.Dir(name) == "var/backups" && systemOwn.MatchString(e.Name())) {
				return nil
			}
			// An empty archive is a backup that failed.
			if info, err := e.Info(); err == nil && info.Size() > 0 && info.ModTime().After(latest) && !info.ModTime().After(now.Add(time.Hour)) {
				latest = info.ModTime()
			}
			return nil
		})
		if err != nil || w.Unreadable > 0 || seen >= maxBackupFiles {
			complete = false
		}
		if seen >= maxBackupFiles {
			break
		}
	}
	return latest, complete
}
