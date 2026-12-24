package collectors

import (
	"agent/internal/privacy"
	"agent/internal/runner"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"agent/internal/collect"
)

// System reports the distribution, kernel, resources and pending updates.
type System struct{}

func (System) Name() string             { return "system" }
func (System) Applies(collect.Env) bool { return true }

func (System) Collect(ctx context.Context, d collect.Deps) (map[string]any, error) {
	f := map[string]any{}
	osr, err := fs.ReadFile(d.FS, "etc/os-release")
	if err != nil {
		return f, errors.New("os-release not readable")
	}
	rel, err := parseOSRelease(osr)
	if err != nil {
		return f, err
	}
	f["os_id"], f["os_version"] = rel["ID"], rel["VERSION_ID"]
	if h := hostname(d.FS); h != "" {
		f["hostname"] = h
	}
	if out, err := run(ctx, d, "uname-r"); err == nil {
		f["kernel_running"] = strings.TrimSpace(string(out))
	}
	if entries, err := fs.ReadDir(d.FS, "boot"); err == nil {
		var names []string
		for _, e := range entries {
			names = append(names, e.Name())
		}
		if k := latestKernel(names); k != "" {
			f["kernel_latest_installed"] = k
		}
	}
	_, statErr := fs.Stat(d.FS, "var/run/reboot-required")
	f["reboot_required"] = statErr == nil || (f["kernel_latest_installed"] != nil && f["kernel_latest_installed"] != f["kernel_running"])
	if out, err := run(ctx, d, "failed-units"); err == nil {
		f["failed_units"] = toAny(parseFailedUnits(out))
	}
	if b, err := fs.ReadFile(d.FS, "proc/uptime"); err == nil {
		if fl := strings.Fields(string(b)); len(fl) > 0 {
			if v, err := strconv.ParseFloat(fl[0], 64); err == nil {
				f["uptime_s"] = int(v)
			}
		}
	}
	if b, err := fs.ReadFile(d.FS, "proc/cpuinfo"); err == nil {
		f["cpus"] = strings.Count(string(b), "\nprocessor") + boolInt(strings.HasPrefix(string(b), "processor"))
	}
	if b, err := fs.ReadFile(d.FS, "proc/meminfo"); err == nil {
		m := parseMeminfo(b)
		f["mem_total_mb"], f["mem_avail_mb"] = m["MemTotal"]/1024, m["MemAvailable"]/1024
		if m["MemTotal"] >= m["MemAvailable"] {
			f["mem_used_mb"] = (m["MemTotal"] - m["MemAvailable"]) / 1024
		}
		f["swap_total_mb"], f["swap_used_mb"] = m["SwapTotal"]/1024, (m["SwapTotal"]-m["SwapFree"])/1024
	}
	if out, err := run(ctx, d, "df-blocks"); err == nil {
		inodes, _ := run(ctx, d, "df-inodes")
		f["disks"] = parseDisks(out, inodes)
	}
	if out, err := run(ctx, d, "ntp-synced"); err == nil {
		f["ntp_synced"] = strings.TrimSpace(string(out)) == "NTPSynchronized=yes"
	}
	if out, err := run(ctx, d, "unit-enabled", "unattended-upgrades"); err == nil {
		f["auto_updates_enabled"] = strings.TrimSpace(string(out)) == "enabled"
	}
	if _, err := fs.Stat(d.FS, "usr/bin/dnf"); err == nil {
		rhelUpdates(ctx, d, f)
	}
	if out, err := run(ctx, d, "apt-simulate"); err == nil {
		total, byOrigin, security := parseAptSimulation(out)
		f["updates_total"], f["updates_security"] = total, security
		o := map[string]any{}
		for k, v := range byOrigin {
			o[k] = v
		}
		f["updates_by_origin"] = o
	}
	return f, nil
}

func parseOSRelease(b []byte) (map[string]string, error) {
	m := map[string]string{}
	for _, l := range strings.Split(string(b), "\n") {
		k, v, ok := strings.Cut(l, "=")
		if ok {
			m[k] = strings.Trim(v, `"`)
		}
	}
	if m["ID"] == "" {
		return nil, errors.New("os-release has no ID")
	}
	return m, nil
}

var kernelRe = regexp.MustCompile(`^vmlinuz-(\d+(\.\d+)*-\d+[-\w]*)$`)

// latestKernel returns the highest kernel version among /boot entries.
func latestKernel(names []string) string {
	var ks []string
	for _, n := range names {
		if m := kernelRe.FindStringSubmatch(n); m != nil {
			ks = append(ks, m[1])
		}
	}
	sort.Slice(ks, func(i, j int) bool { return versionLess(ks[i], ks[j]) })
	if len(ks) == 0 {
		return ""
	}
	return ks[len(ks)-1]
}

// versionLess compares dotted or dashed version strings number by number.
func versionLess(a, b string) bool {
	split := func(s string) []string { return regexp.MustCompile(`[.-]`).Split(s, -1) }
	pa, pb := split(a), split(b)
	for i := 0; i < len(pa) && i < len(pb); i++ {
		na, ea := strconv.Atoi(pa[i])
		nb, eb := strconv.Atoi(pb[i])
		if ea == nil && eb == nil {
			if na != nb {
				return na < nb
			}
			continue
		}
		if pa[i] != pb[i] {
			return pa[i] < pb[i]
		}
	}
	return len(pa) < len(pb)
}

func parseFailedUnits(b []byte) []string {
	var out []string
	for _, l := range strings.Split(string(b), "\n") {
		if fl := strings.Fields(l); len(fl) > 0 && strings.Contains(fl[0], ".") {
			// "user@1000.service" is one use of the template "user@.service"; with its
			// name it reads like an e-mail address.
			name := fl[0]
			if at, dot := strings.IndexByte(name, '@'), strings.LastIndexByte(name, '.'); at >= 0 && dot > at {
				name = name[:at+1] + name[dot:]
			}
			out = append(out, siteText("unit", name))
		}
	}
	return out
}

func parseMeminfo(b []byte) map[string]int {
	m := map[string]int{}
	for _, l := range strings.Split(string(b), "\n") {
		fl := strings.Fields(l)
		if len(fl) >= 2 {
			v, _ := strconv.Atoi(fl[1])
			m[strings.TrimSuffix(fl[0], ":")] = v
		}
	}
	return m
}

// parseDisks keeps block devices only (no tmpfs), with block and inode use.
func parseDisks(blocks, inodes []byte) []any {
	ipct := map[string]int{}
	for _, l := range strings.Split(string(inodes), "\n")[1:] {
		if fl := strings.Fields(l); len(fl) >= 6 {
			ipct[fl[5]] = pct(fl[4])
		}
	}
	var out []any
	for _, l := range strings.Split(string(blocks), "\n")[1:] {
		fl := strings.Fields(l)
		if len(fl) < 6 || !strings.HasPrefix(fl[0], "/dev/") {
			continue
		}
		size, _ := strconv.Atoi(fl[1])
		out = append(out, map[string]any{"mount": fl[5], "size_mb": size / 1024, "used_pct": pct(fl[4]), "inodes_used_pct": ipct[fl[5]]})
	}
	return out
}

func pct(s string) int { v, _ := strconv.Atoi(strings.TrimSuffix(s, "%")); return v }

var aptInstRe = regexp.MustCompile(`^Inst \S+ (\[[^]]*\] )?\((\S+) ([^)]*)\)`)

// parseAptSimulation counts the packages "apt-get -s" would upgrade, by origin.
func parseAptSimulation(b []byte) (total int, byOrigin map[string]int, security int) {
	byOrigin = map[string]int{}
	for _, l := range strings.Split(string(b), "\n") {
		m := aptInstRe.FindStringSubmatch(l)
		if m == nil {
			continue
		}
		total++
		origins := m[3]
		if strings.Contains(origins, "-security") {
			security++
		}
		first := strings.TrimSpace(strings.Split(origins, ",")[0])
		name, _, _ := strings.Cut(first, ":")
		byOrigin[name]++
	}
	return total, byOrigin, security
}

// rhelUpdates reads, on the Red Hat family, the updates known to the local
// dnf cache (never refreshed by the agent), automatic updates and whether a
// reboot is needed. A missing cache leaves the counts out (unknown).
func rhelUpdates(ctx context.Context, d collect.Deps, f map[string]any) {
	// dnf -C answers from a cache that may be old: past a week, the counts would
	// hide newer updates, so they are left out (unknown).
	age, ok := dnfCacheAge(d.FS)
	if ok {
		f["updates_cache_age_h"] = int(age.Hours())
	}
	fresh := ok && age <= 7*24*time.Hour
	check, security, extra := "dnf-check-update", "dnf-security", []string{}
	if !fresh {
		// An old cache: fresh lists in a private folder of the agent, removed after.
		dir, err := os.MkdirTemp("/tmp", "infra-audit-dnf-")
		if err != nil || d.FS == nil {
			rhelAutoAndReboot(ctx, d, f)
			return
		}
		defer os.RemoveAll(dir)
		check, security, extra = "dnf-check-update-fresh", "dnf-security-fresh", []string{dir, dir, dir, dir}
		f["updates_lists"] = "downloaded"
	}
	if res, err := d.Run.Run(ctx, check, extra...); err == nil && !res.Truncated {
		// man dnf: check-update exits with 100 when updates are available, 0 when none.
		switch res.ExitCode {
		case 0:
			f["updates_total"] = 0
		case 100:
			f["updates_total"] = countDnfUpdates(res.Stdout)
		default:
			f["updates_error"] = fmt.Sprintf("dnf check-update exit %d", res.ExitCode)
		}
	} else if err != nil {
		f["updates_error"] = "dnf check-update: " + err.Error()
	}
	if out, err := run(ctx, d, security, extra...); err == nil {
		f["updates_security"] = countDnfSecurity(out)
	}
	rhelAutoAndReboot(ctx, d, f)
}

// dnfCacheAge is the age of the oldest repository metadata in the dnf cache
// (var/cache/dnf/<repo>/repodata/repomd.xml, seen on AlmaLinux 8 and 9).
func dnfCacheAge(fsys fs.FS) (time.Duration, bool) {
	files, _ := fs.Glob(fsys, "var/cache/dnf/*/repodata/repomd.xml")
	var oldest time.Time
	for _, name := range files {
		info, err := fs.Stat(fsys, name)
		if err != nil {
			continue
		}
		if oldest.IsZero() || info.ModTime().Before(oldest) {
			oldest = info.ModTime()
		}
	}
	if oldest.IsZero() {
		return 0, false
	}
	return time.Since(oldest), true
}

// rhelAutoAndReboot reads dnf-automatic and needs-restarting.
func rhelAutoAndReboot(ctx context.Context, d collect.Deps, f map[string]any) {
	if b, err := fs.ReadFile(d.FS, "etc/dnf/automatic.conf"); err == nil {
		apply := regexp.MustCompile(`(?m)^\s*apply_updates\s*=\s*(yes|true|1)\s*$`).Match(b)
		install := unitEnabled(ctx, d, "dnf-automatic-install.timer")
		f["auto_updates_enabled"] = install || (apply && unitEnabled(ctx, d, "dnf-automatic.timer"))
	}
	if res, err := d.Run.Run(ctx, "needs-restarting"); err == nil && !res.Truncated {
		// man needs-restarting: with -r, exit code 1 when a reboot is needed, 0 otherwise.
		switch res.ExitCode {
		case 0:
			f["reboot_required"] = f["reboot_required"] == true
		case 1:
			f["reboot_required"] = true
		}
	}
}

func unitEnabled(ctx context.Context, d collect.Deps, unit string) bool {
	out, err := run(ctx, d, "unit-enabled", unit)
	return err == nil && strings.TrimSpace(string(out)) == "enabled"
}

// dnfUpdateRe is one line of "dnf check-update": name.arch, version, repository.
var dnfUpdateRe = regexp.MustCompile(`^(\S+)\.(\w+)\s+\S+\s+\S+\s*$`)

// countDnfUpdates counts the packages listed by "dnf check-update", up to the
// "Obsoleting Packages" part, which repeats some of them.
func countDnfUpdates(b []byte) int {
	n := 0
	lines := strings.Split(string(b), "\n")
	for i, l := range lines {
		if strings.HasPrefix(l, "Obsoleting") {
			break
		}
		switch {
		case dnfUpdateRe.MatchString(l):
			n++
		case len(strings.Fields(l)) == 1 && strings.Contains(l, ".") && i+1 < len(lines) && len(strings.Fields(lines[i+1])) == 2:
			n++ // a long name printed alone, version and repository on the next line
		}
	}
	return n
}

// countDnfSecurity counts the packages with a security advisory in
// "dnf updateinfo list --security" lines: advisory, "Severity/Sec.",
// name-[epoch:]version-release.arch. A package named by several advisories
// counts once.
func countDnfSecurity(b []byte) int {
	names := map[string]bool{}
	for _, l := range strings.Split(string(b), "\n") {
		fl := strings.Fields(l)
		if len(fl) != 3 || !strings.HasSuffix(fl[1], "/Sec.") {
			continue
		}
		parts := strings.Split(fl[2], "-")
		if len(parts) < 3 {
			continue
		}
		names[strings.Join(parts[:len(parts)-2], "-")] = true
	}
	return len(names)
}

// hostname is the name the server gives itself (kernel, else /etc/hostname),
// kept only when it is a plain host name.
func hostname(fsys fs.FS) string {
	for _, p := range []string{"proc/sys/kernel/hostname", "etc/hostname"} {
		b, err := fs.ReadFile(fsys, p)
		if err != nil || len(b) > 300 {
			continue
		}
		h := strings.ToLower(strings.TrimSpace(string(b)))
		// A name that carries an address (41-223-236-18.example) is left out:
		// the privacy check would refuse the whole audit.
		if (runner.DomainPattern.MatchString(h) || hostLabel.MatchString(h)) && !privacy.Leaks("hostname", h) {
			return h
		}
	}
	return ""
}

var hostLabel = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
