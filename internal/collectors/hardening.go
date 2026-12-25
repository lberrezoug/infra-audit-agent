package collectors

import (
	"context"
	"errors"
	"io/fs"
	"regexp"
	"strconv"
	"strings"

	"agent/internal/collect"
	"agent/internal/safefs"
)

// Hardening reads how the system itself is protected (EXP-17): accounts,
// kernel settings, access control, temporary folders, signs of a hidden
// program and logs. It only reads small system files and /proc; every fact
// is a count, a flag or a fixed name: never a user name, a path or a content.
type Hardening struct{}

func (Hardening) Name() string             { return "hardening" }
func (Hardening) Applies(collect.Env) bool { return true }

// sysctls are the kernel settings read from /proc/sys (ANSSI GNU/Linux and
// CIS benchmarks recommend these values; exact references A VERIFIER).
var sysctls = []string{
	"net/ipv4/conf/all/accept_redirects", "net/ipv4/conf/all/send_redirects", "net/ipv4/conf/all/accept_source_route",
	"net/ipv4/conf/all/rp_filter", "net/ipv4/tcp_syncookies", "net/ipv4/icmp_echo_ignore_broadcasts", "net/ipv4/ip_forward",
	"net/ipv6/conf/all/accept_redirects", "net/ipv6/conf/all/accept_source_route",
	"kernel/randomize_va_space", "kernel/dmesg_restrict", "kernel/kptr_restrict",
	"fs/protected_symlinks", "fs/protected_hardlinks", "fs/suid_dumpable",
}

func (Hardening) Collect(ctx context.Context, d collect.Deps) (map[string]any, error) {
	f := map[string]any{}
	var notes []string
	if n, ok := emptyPasswords(d.FS); ok {
		f["accounts_empty_password"] = n
	} else {
		notes = append(notes, "account passwords could not be read")
	}
	if n, ok := sudoNopasswdAll(d.FS); ok {
		f["sudo_nopasswd_all"] = n
	} else {
		notes = append(notes, "sudo rules could not be read")
	}
	sc := map[string]any{}
	for _, k := range sysctls {
		if b, err := safefs.ReadFile(d.FS, "proc/sys/"+k, 4096); err == nil {
			if v, err := strconv.Atoi(strings.TrimSpace(string(b))); err == nil {
				sc[strings.ReplaceAll(k, "/", ".")] = v
			}
		}
	}
	f["sysctl"] = sc
	if b, err := safefs.ReadFile(d.FS, "proc/1/mounts", 1<<20); err == nil {
		f["mounts"] = tmpMounts(b)
	}
	f["mac"] = macState(d.FS)
	if n, ok := preloadEntries(d.FS); ok {
		f["ld_preload_entries"] = n
	} else {
		notes = append(notes, "the libraries loaded into every program could not be read (/etc/ld.so.preload)")
	}
	if n, ok := processesFromTmp(d.FS); ok {
		f["processes_from_tmp"] = n
	}
	n, whole := suidInTmp(ctx, d.FS)
	if whole || n > 0 { // what was found is certain, "none" only after a whole search
		f["suid_in_tmp"] = n
	}
	if !whole {
		notes = append(notes, "temporary folders could not be searched to the end for set-user-ID programs")
	}
	f["journal_persistent"] = journalPersistent(d.FS)
	_, err := fs.Stat(d.FS, "usr/sbin/rsyslogd")
	f["rsyslog"] = err == nil
	if res, err := d.Run.Run(ctx, "unit-active", "auditd"); err == nil && !res.Truncated {
		f["auditd_active"] = strings.TrimSpace(string(res.Stdout)) == "active"
	}
	return f, collect.Partial(notes...)
}

// emptyPasswords counts accounts of /etc/shadow whose password field is
// empty: anyone may log in as them. Locked fields ("!", "*") are not empty.
func emptyPasswords(fsys fs.FS) (int, bool) {
	b, err := safefs.ReadFile(fsys, "etc/shadow", 4<<20)
	if err != nil {
		return 0, false
	}
	n := 0
	for _, l := range strings.Split(string(b), "\n") {
		if p := strings.Split(l, ":"); len(p) >= 2 && p[0] != "" && p[1] == "" {
			n++
		}
	}
	return n, true
}

// nopasswdAll: a rule ending with NOPASSWD and then ALL, other tags allowed
// in between ("NOPASSWD: SETENV: ALL"); sudoers is case-sensitive.
var nopasswdAll = regexp.MustCompile(`\bNOPASSWD:(\s*[A-Z_]+:)*\s*ALL\s*$`)

// sudoComment is a "#" comment, but not "#<digits>", which names a user id.
var sudoComment = regexp.MustCompile(`#[^0-9].*$|#$`)

// sudoNopasswdAll counts the sudo rules that give every command without a
// password, in /etc/sudoers and /etc/sudoers.d. ok is false when a file could
// not be read and no such rule was found elsewhere.
func sudoNopasswdAll(fsys fs.FS) (count int, ok bool) {
	files, whole := []string{"etc/sudoers"}, true
	if es, err := safefs.ReadDir(fsys, "etc/sudoers.d", 1000); err == nil {
		for _, e := range es {
			// sudo skips names with a dot or ending with "~" (man sudoers, #includedir).
			if !e.IsDir() && !strings.Contains(e.Name(), ".") && !strings.HasSuffix(e.Name(), "~") {
				files = append(files, "etc/sudoers.d/"+e.Name())
			}
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		whole = false
	}
	n, read := 0, false
	for _, name := range files {
		name, err := safefs.Resolve(fsys, name) // sudo follows a link
		if err != nil {
			whole = false
			continue
		}
		b, err := safefs.ReadFile(fsys, name, 1<<20)
		if err != nil {
			whole = false
			continue
		}
		read = true
		// Lines ending with "\" go on with the next one.
		for _, l := range strings.Split(strings.ReplaceAll(string(b), "\\\n", " "), "\n") {
			l = strings.TrimSpace(l)
			if strings.HasPrefix(l, "#") && !regexp.MustCompile(`^#[0-9]`).MatchString(l) {
				continue // a comment ("#include" lines are not rules)
			}
			if l = strings.TrimSpace(sudoComment.ReplaceAllString(l, "")); l != "" && nopasswdAll.MatchString(l) {
				n++
			}
		}
	}
	return n, read && (whole || n > 0)
}

// tmpMounts reads /proc/1/mounts (/proc/mounts is a link, which the agent never follows) and tells, for /tmp and /dev/shm, whether they are separate mounts
// and whether programs can be run from them.
func tmpMounts(b []byte) map[string]any {
	out := map[string]any{}
	for _, l := range strings.Split(string(b), "\n") {
		fl := strings.Fields(l)
		if len(fl) < 4 || (fl[1] != "/tmp" && fl[1] != "/dev/shm") {
			continue
		}
		opts := "," + fl[3] + ","
		out[strings.TrimPrefix(fl[1], "/")] = map[string]any{"noexec": strings.Contains(opts, ",noexec,"), "nosuid": strings.Contains(opts, ",nosuid,")}
	}
	return out
}

func macState(fsys fs.FS) map[string]any {
	m := map[string]any{"selinux": "absent", "apparmor": false}
	if b, err := safefs.ReadFile(fsys, "sys/fs/selinux/enforce", 4096); err == nil {
		m["selinux"] = "permissive"
		if strings.TrimSpace(string(b)) == "1" {
			m["selinux"] = "enforcing"
		}
	}
	if b, err := safefs.ReadFile(fsys, "sys/module/apparmor/parameters/enabled", 4096); err == nil {
		m["apparmor"] = strings.TrimSpace(string(b)) == "Y"
	}
	return m
}

// preloadEntries counts the libraries listed in /etc/ld.so.preload, loaded
// into every program: a classic hiding place of user-space rootkits. ok is false
// when the file is there and cannot be read: the loader follows a link, the agent
// does not, and zero would hide it.
func preloadEntries(fsys fs.FS) (count int, ok bool) {
	b, err := safefs.ReadFile(fsys, "etc/ld.so.preload", 1<<20)
	if errors.Is(err, fs.ErrNotExist) {
		return 0, true
	}
	if err != nil {
		return 0, false
	}
	n := 0
	for _, l := range strings.Split(string(b), "\n") {
		if l = strings.TrimSpace(l); l != "" && !strings.HasPrefix(l, "#") {
			n++
		}
	}
	return n, true
}

var tmpDirs = regexp.MustCompile(`^/(tmp|var/tmp|dev/shm)/`)

// processesFromTmp counts running programs whose file is in a temporary
// folder, where an intruder drops a tool. It needs to read /proc/<pid>/exe
// links; false when /proc cannot be listed.
func processesFromTmp(fsys fs.FS) (int, bool) {
	es, err := fs.ReadDir(fsys, "proc")
	if err != nil {
		return 0, false
	}
	n := 0
	for _, e := range es {
		if _, err := strconv.Atoi(e.Name()); err != nil {
			continue
		}
		target, err := fs.ReadLink(fsys, "proc/"+e.Name()+"/exe")
		switch {
		case errors.Is(err, fs.ErrPermission):
			return 0, false // not run as root: a count would hide programs
		case err != nil:
			continue // a kernel thread has no program file, or the process ended
		case tmpDirs.MatchString(strings.TrimSuffix(target, " (deleted)")):
			n++
		}
	}
	return n, true
}

// suidInTmp counts set-user-ID or set-group-ID files in temporary folders,
// where no installed program belongs. The walk is bounded: whole is false when
// a folder was not searched to the end.
func suidInTmp(ctx context.Context, fsys fs.FS) (n int, whole bool) {
	whole = true
	for _, dir := range []string{"tmp", "var/tmp", "dev/shm"} {
		if _, err := fs.Stat(fsys, dir); err != nil {
			continue
		}
		w, err := safefs.Walk(ctx, fsys, dir, 20000, func(p string, d fs.DirEntry) error {
			if !d.Type().IsRegular() {
				return nil
			}
			if info, err := d.Info(); err == nil && info.Mode()&(fs.ModeSetuid|fs.ModeSetgid) != 0 {
				n++
			}
			return nil
		})
		if err != nil || w.Unreadable > 0 {
			whole = false
		}
	}
	return n, whole
}

// journalPersistent tells whether journald keeps the logs on disk: the
// /var/log/journal folder exists (Storage=auto) or Storage=persistent is set.
func journalPersistent(fsys fs.FS) bool {
	if safefs.IsRealDir(fsys, "var/log/journal") {
		return true
	}
	b, err := safefs.ReadFile(fsys, "etc/systemd/journald.conf", 1<<20)
	return err == nil && regexp.MustCompile(`(?m)^\s*Storage\s*=\s*persistent\s*$`).Match(b)
}
