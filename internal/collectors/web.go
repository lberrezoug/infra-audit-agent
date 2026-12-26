package collectors

import (
	"context"
	"io/fs"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"agent/internal/collect"
	"agent/internal/procmem"
	"agent/internal/safefs"
)

// Web reports PHP, sites, certificates, nginx and Performance Booster.
type Web struct {
	Now func() time.Time
}

func (Web) Name() string               { return "web" }
func (Web) Applies(e collect.Env) bool { return e.HasPlesk || (e.HasWeb && !e.OtherPanel) }

func (w Web) Collect(ctx context.Context, d collect.Deps) (map[string]any, error) {
	now := time.Now
	if w.Now != nil {
		now = w.Now
	}
	if !hasPlesk(d) {
		return plainWeb(ctx, d, now())
	}
	f := map[string]any{}
	// A list that cannot be read is left out (unknown) and noted; the
	// section keeps every fact that could be read.
	var notes []string
	handlers := map[string]map[string]any{}
	if out, err := run(ctx, d, "php-handlers"); err == nil {
		list := []any{}
		for _, h := range parsePHPHandlers(out) {
			handlers[h["id"].(string)] = h
			list = append(list, h)
		}
		f["php_handlers"] = list
	} else {
		notes = append(notes, "PHP handlers could not be listed")
	}
	usage := map[string]string{} // domain -> handler id
	usageOK := len(handlers) > 0
	for id, h := range handlers {
		if h["enabled"] != true {
			continue
		}
		if out, err := run(ctx, d, "php-usage", id); err == nil {
			for _, dom := range parsePHPUsage(out) {
				usage[dom] = id
			}
		} else {
			usageOK = false
		}
	}
	if len(handlers) > 0 && !usageOK {
		notes = append(notes, "PHP handler of some sites could not be read")
	}
	if out, err := run(ctx, d, "domains"); err == nil {
		sites := []any{}
		for _, dom := range strings.Fields(string(out)) {
			sites = append(sites, site(ctx, d, dom, usage, usageOK, handlers, now()))
		}
		f["sites"] = sites
	} else {
		notes = append(notes, "hosted domains could not be listed")
	}
	if b, err := fs.ReadFile(d.FS, "etc/nginx/nginx.conf"); err == nil {
		if m := regexp.MustCompile(`(?m)^\s*worker_processes\s+([^;]+);`).FindSubmatch(b); m != nil {
			f["nginx_worker_processes"] = strings.TrimSpace(string(m[1]))
		}
	}
	if out, err := run(ctx, d, "http3"); err == nil {
		f["http3_enabled"] = !strings.Contains(string(out), "disabled")
	}
	if out, err := run(ctx, d, "perf-info"); err == nil {
		f["perf_booster"] = parsePerfInfo(out)
	}
	pools, users := fpmPools(d.FS)
	f["fpm_measure"] = measurePools(d, pools, users)
	f["fpm_pools"] = toAny(pools)
	f["php_ini"] = phpIni(d.FS)
	if a := apacheMPM(d.FS); a != nil {
		f["apache"] = a
	}
	if b, err := fs.ReadFile(d.FS, "etc/nginx/nginx.conf"); err == nil {
		f["nginx_gzip"] = regexp.MustCompile(`(?m)^\s*gzip\s+on\s*;`).Match(b)
	}
	return f, collect.Partial(notes...)
}

// site reads one domain. "hosting" tells a website from a domain registered
// without hosting; "php" is false only when every PHP handler could be read
// and none serves the domain.
func site(ctx context.Context, d collect.Deps, dom string, usage map[string]string, usageOK bool, handlers map[string]map[string]any, now time.Time) map[string]any {
	s := map[string]any{"domain": dom}
	ip := ""
	if id, ok := usage[dom]; ok {
		s["php"] = true
		s["php_handler"] = id
		s["php_version"] = handlers[id]["short_version"]
	} else if usageOK {
		s["php"] = false
	}
	if out, err := run(ctx, d, "site-info", dom); err == nil {
		s["hosting"] = hostingKind(out)
		kv := colonPairs(out)
		s["ssl"] = kv["SSL/TLS support"] == "On"
		s["https_redirect"] = kv["Permanent SEO-safe 301 redirect from HTTP to HTTPS"] == "On"
		ip = firstIP(kv["IP Address"])
		if m := regexp.MustCompile(`--WWW-Root--: /var/www/vhosts/(\S+)`).FindSubmatch(out); m != nil {
			s["www_root"] = siteText("www_root", string(m[1]))
		}
	}
	if b, err := fs.ReadFile(d.FS, "var/www/vhosts/system/"+dom+"/conf/nginx.conf"); err == nil {
		s["nginx_cache"] = regexp.MustCompile(`(?m)^\s*proxy_cache\s+\S`).Match(b)
	}
	if s["ssl"] == true && d.Probe != nil && ip != "" {
		s["certificate"] = certificate(ctx, d, ip, dom, now)
	}
	return s
}

// certificate reads what the site presents at an address of this server.
func certificate(ctx context.Context, d collect.Deps, ip, dom string, now time.Time) map[string]any {
	c, err := d.Probe.Cert(ctx, ip, dom)
	if err != nil {
		return map[string]any{"error": "unreachable"}
	}
	return map[string]any{
		"issuer":      siteText("issuer", c.Issuer),
		"self_signed": c.SelfSigned,
		"expires":     c.NotAfter.Format("2006-01-02"),
		"days_left":   int(c.NotAfter.Sub(now).Hours() / 24),
	}
}

// parsePHPHandlers reads the table printed by "php_handler --list".
func parsePHPHandlers(b []byte) []map[string]any {
	var out []map[string]any
	for _, l := range strings.Split(string(b), "\n")[1:] {
		fl := strings.Fields(l)
		if len(fl) < 10 {
			continue
		}
		out = append(out, map[string]any{
			"id": fl[0], "version": fl[2], "short_version": fl[3], "type": fl[4], "enabled": fl[len(fl)-1] == "enabled",
		})
	}
	return out
}

func parsePHPUsage(b []byte) []string {
	var out []string
	for _, l := range strings.Split(string(b), "\n") {
		fl := strings.Fields(l)
		if len(fl) == 2 {
			if _, err := strconv.Atoi(fl[0]); err == nil {
				out = append(out, fl[1])
			}
		}
	}
	return out
}

// parsePerfInfo lists the status of each Performance Booster stage per domain.
func parsePerfInfo(b []byte) []any {
	var out []any
	dom, stage := "", ""
	for _, l := range strings.Split(string(b), "\n") {
		t := strings.TrimSpace(l)
		switch {
		case strings.HasPrefix(t, "Domain name: "):
			dom = strings.TrimPrefix(t, "Domain name: ")
		case strings.HasPrefix(t, "Stage: ") && dom != "":
			stage = strings.TrimPrefix(t, "Stage: ")
		case strings.HasPrefix(t, "Status: ") && dom != "" && stage != "":
			out = append(out, map[string]any{"domain": dom, "stage": stage, "status": strings.TrimPrefix(t, "Status: ")})
			stage = ""
		}
	}
	return out
}

var poolHeaderRe = regexp.MustCompile(`^\[([^\]]+)\]$`)

// fpmPools reads the PHP-FPM pools of hosted sites (Plesk service pools
// excluded). The system user of each pool is returned apart, in the same
// order: it serves the measure only and never enters the output.
func fpmPools(fsys fs.FS) (pools []map[string]any, users []string) {
	files, _ := fs.Glob(fsys, "opt/plesk/php/*/etc/php-fpm.d/*.conf")
	sort.Strings(files)
	for _, p := range files {
		if strings.Contains(path.Base(p), "plesk-service") {
			continue
		}
		b, err := fs.ReadFile(fsys, p)
		if err != nil {
			continue
		}
		version := strings.Split(p, "/")[3]
		read := poolsIn(b)
		if len(read) == 0 {
			read = []fpmPool{{}}
		}
		last := read[len(read)-1] // Plesk writes one pool per file
		pool := map[string]any{"php": version}
		if last.name != "" {
			pool["domain"] = last.name
		}
		if last.limit == "" {
			last.limit = siteMemoryLimit(fsys, pool["domain"], version)
		}
		last.into(pool)
		pools, users = append(pools, pool), append(users, last.user)
	}
	return pools, users
}

// fpmPool is one pool of a PHP-FPM file.
type fpmPool struct {
	name, user, pm, listen string
	children               int
	limit                  string // memory_limit
	displayErrors          string
}

func (p fpmPool) into(pool map[string]any) {
	if p.pm != "" {
		pool["pm"] = p.pm
	}
	if p.children > 0 {
		pool["max_children"] = p.children
	}
	if mb, ok := parseMemoryLimit(p.limit); ok {
		pool["memory_limit_mb"] = mb
	}
}

// poolsIn reads the pools of one file; "[global]" is not one.
func poolsIn(b []byte) []fpmPool {
	var out []fpmPool
	cur := fpmPool{}
	flush := func() {
		if cur != (fpmPool{}) && cur.name != "global" {
			out = append(out, cur)
		}
	}
	for _, l := range strings.Split(string(b), "\n") {
		l = strings.TrimSpace(l)
		if m := poolHeaderRe.FindStringSubmatch(l); m != nil {
			flush()
			cur = fpmPool{name: m[1]}
		}
		k, v, ok := strings.Cut(l, "=")
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		switch strings.TrimSpace(k) {
		case "user":
			cur.user = strings.ReplaceAll(v, "$pool", cur.name)
		case "listen":
			cur.listen = strings.ReplaceAll(v, "$pool", cur.name)
		case "pm":
			cur.pm = v
		case "pm.max_children":
			cur.children, _ = strconv.Atoi(v)
		case "php_value[memory_limit]", "php_admin_value[memory_limit]":
			cur.limit = strings.Trim(v, `"`)
		case "php_flag[display_errors]", "php_admin_flag[display_errors]", "php_value[display_errors]", "php_admin_value[display_errors]":
			cur.displayErrors = v
		}
	}
	flush()
	return out
}

// siteMemoryLimit reads memory_limit from the site's php.ini written by
// Plesk, then from the PHP version's php.ini.
func siteMemoryLimit(fsys fs.FS, domain any, version string) string {
	var files []string
	if d, ok := domain.(string); ok && safeName(d) {
		files = append(files, "var/www/vhosts/system/"+d+"/etc/php.ini")
	}
	files = append(files, "opt/plesk/php/"+version+"/etc/php.ini")
	for _, f := range files {
		b, err := safefs.ReadFile(fsys, f, 1<<20)
		if err != nil {
			continue
		}
		if all := memoryLimitRe.FindAllSubmatch(b, -1); all != nil { // PHP keeps the last one
			return strings.Trim(strings.TrimSpace(string(all[len(all)-1][1])), `"`)
		}
	}
	return ""
}

var memoryLimitRe = regexp.MustCompile(`(?m)^\s*memory_limit\s*=\s*([^;\r\n]+)`)

// safeName rejects names that could walk out of the vhosts directory.
func safeName(d string) bool {
	return d != "" && !strings.Contains(d, "/") && !strings.Contains(d, "..")
}

// parseMemoryLimit converts a PHP shorthand size (128M, 1G, 524288K, bytes)
// to megabytes; -1 (no limit) is reported as -1.
func parseMemoryLimit(v string) (int, bool) {
	v = strings.TrimSpace(v)
	if v == "-1" {
		return -1, true
	}
	if v == "" {
		return 0, false
	}
	mult := int64(1)
	switch strings.ToUpper(v[len(v)-1:]) {
	case "K":
		mult, v = 1<<10, v[:len(v)-1]
	case "M":
		mult, v = 1<<20, v[:len(v)-1]
	case "G":
		mult, v = 1<<30, v[:len(v)-1]
	}
	n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
	if err != nil || n <= 0 || n > (1<<44)/mult { // above 16 TB: not a real limit
		return 0, false
	}
	return int(n * mult >> 20), true
}

// measurePools adds the measured worker memory to each pool (procmem) and
// returns the status and the shared memory of the PHP-FPM masters.
func measurePools(d collect.Deps, pools []map[string]any, users []string) map[string]any {
	uids := passwdUIDs(d.FS)
	names := map[string]int{}
	for i, p := range pools {
		dom, ok := p["domain"].(string)
		if !ok {
			continue
		}
		uid := procmem.NoUID
		if i < len(users) {
			if u, ok := uids[users[i]]; ok {
				uid = u
			}
		}
		names[dom] = uid
	}
	var snap procmem.Snapshot
	if d.Procs != nil {
		snap = d.Procs.Stop().Result(names, procmem.NoUID)
	} else {
		snap = procmem.Scan(d.FS, names, procmem.NoUID)
	}
	m := map[string]any{"status": snap.Status, "samples": snap.Samples, "failed_samples": snap.FailedSamples, "seconds": snap.Seconds}
	if snap.Status != "ok" {
		return m
	}
	m["masters_mb"] = snap.FPMMastersMB
	m["unknown_pool_workers"] = snap.UnknownPoolWorkers
	if snap.MemUsedMB >= 0 {
		m["mem_used_mb"] = snap.MemUsedMB // same moment as "workers"
	}
	for _, p := range pools {
		dom, _ := p["domain"].(string)
		w := snap.Pools[dom]
		p["workers"], p["workers_seen"] = w.Workers, w.WorkersSeen
		if w.WorkersSeen > 0 {
			p["worker_mb_avg"], p["worker_mb_max"] = w.PrivateMBAvg, w.PrivateMBMax
		}
	}
	return m
}

// passwdUIDs maps account names of /etc/passwd to their uid.
func passwdUIDs(fsys fs.FS) map[string]int {
	out := map[string]int{}
	b, err := fs.ReadFile(fsys, "etc/passwd")
	if err != nil {
		return out
	}
	for _, l := range strings.Split(string(b), "\n") {
		f := strings.Split(l, ":")
		if len(f) >= 3 {
			if n, err := strconv.Atoi(f[2]); err == nil {
				out[f[0]] = n
			}
		}
	}
	return out
}

var mpmLoadRe = regexp.MustCompile(`^mpm_(event|worker|prefork)\.load$`)

// apacheMPM reads the enabled Apache MPM module and its MaxRequestWorkers.
func apacheMPM(fsys fs.FS) map[string]any {
	entries, err := fs.ReadDir(fsys, "etc/apache2/mods-enabled")
	if err != nil {
		// Red Hat family: the MPM is the LoadModule line left uncommented.
		if b, err := fs.ReadFile(fsys, "etc/httpd/conf.modules.d/00-mpm.conf"); err == nil {
			if m := regexp.MustCompile(`(?m)^\s*LoadModule\s+mpm_(event|worker|prefork)_module\s`).FindSubmatch(b); m != nil {
				return map[string]any{"mpm": string(m[1])}
			}
		}
		return nil
	}
	for _, e := range entries {
		m := mpmLoadRe.FindStringSubmatch(e.Name())
		if m == nil {
			continue
		}
		out := map[string]any{"mpm": m[1]}
		if b, err := fs.ReadFile(fsys, "etc/apache2/mods-enabled/mpm_"+m[1]+".conf"); err == nil {
			if v := regexp.MustCompile(`(?mi)^\s*MaxRequestWorkers\s+(\d+)`).FindSubmatch(b); v != nil {
				out["max_request_workers"], _ = strconv.Atoi(string(v[1]))
			}
		}
		return out
	}
	return nil
}

// phpIni reports the hardening switches of each installed PHP version.
func phpIni(fsys fs.FS) []any {
	files, _ := fs.Glob(fsys, "opt/plesk/php/*/etc/php.ini")
	sort.Strings(files)
	var out []any
	for _, p := range files {
		b, err := fs.ReadFile(fsys, p)
		if err != nil {
			continue
		}
		kv := map[string]string{}
		addIni(kv, b)
		// PHP then reads php.d/*.ini in alphabetical order; the last value wins.
		extra, _ := fs.Glob(fsys, strings.TrimSuffix(p, "php.ini")+"php.d/*.ini")
		sort.Strings(extra)
		for _, e := range extra {
			if b, err := fs.ReadFile(fsys, e); err == nil {
				addIni(kv, b)
			}
		}
		out = append(out, map[string]any{
			"php":                     strings.Split(p, "/")[3],
			"expose_php":              iniOn(kv, "expose_php", true),
			"disable_functions_empty": iniValue(kv["disable_functions"]) == "",
		})
	}
	return out
}

// addIni adds the settings of one php.ini file to kv. Those of a [PATH=...] or
// [HOST=...] section hold for one folder or one site only, and are left out.
func addIni(kv map[string]string, b []byte) {
	some := false
	for _, l := range strings.Split(string(b), "\n") {
		if t := strings.TrimSpace(l); strings.HasPrefix(t, "[") {
			t = strings.ToUpper(strings.TrimSpace(t[1:]))
			some = strings.HasPrefix(t, "PATH=") || strings.HasPrefix(t, "HOST=")
			continue
		}
		if some {
			continue
		}
		if k, v, ok := strings.Cut(l, "="); ok && !strings.HasPrefix(strings.TrimSpace(l), ";") {
			kv[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}
}

// iniValue removes the end-of-line comment and the quotes of a php.ini value.
func iniValue(v string) string {
	v, _, _ = strings.Cut(v, ";")
	return strings.Trim(v, " \t\r\"'")
}

// iniOn reads a boolean of php.ini; def is the documented PHP default, used
// when the line is absent (expose_php is on by default:
// https://www.php.net/manual/en/ini.core.php#ini.expose-php).
func iniOn(kv map[string]string, key string, def bool) bool {
	v, ok := kv[key]
	if !ok {
		return def
	}
	switch strings.ToLower(iniValue(v)) {
	case "1", "on", "yes", "true":
		return true
	}
	return false
}

// firstIP returns the first address of a Plesk "IP Address" field.
func firstIP(v string) string {
	f := strings.FieldsFunc(v, func(r rune) bool { return r == ',' || r == ' ' })
	if len(f) == 0 {
		return ""
	}
	return f[0]
}
