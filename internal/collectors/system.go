package collectors

import (
	"context"
	"errors"
	"io/fs"
	"regexp"
	"sort"
	"strconv"
	"strings"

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
			out = append(out, fl[0])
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
