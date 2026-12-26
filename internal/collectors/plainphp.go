package collectors

import (
	"context"
	"io/fs"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"agent/internal/collect"
	"agent/internal/privacy"
	"agent/internal/safefs"
)

// PHP of a server without a control panel: the versions that serve sites, their
// settings and their PHP-FPM pools. A version removed from the server often
// leaves its settings behind: it counts only when its program is still there.

const (
	maxPHPConf  = 1 << 20 // one file
	maxPHPFiles = 2000    // in one folder
)

// phpRun is one PHP that serves sites.
type phpRun struct {
	version string // "8.4", "" when not known
	sapi    string // "fpm" or "apache"
	ini     string // main file
	extra   string // folder of the other .ini files
	pools   string // files of the pools
}

var phpFolder = regexp.MustCompile(`^(\d)\.?(\d{1,2})$`)

// plainPHPs lists them: Debian and Ubuntu (deb.sury.org included), the Red Hat
// family, then the parallel versions of the Remi repository.
func plainPHPs(ctx context.Context, d collect.Deps, modPHP bool) []phpRun {
	exists := func(name string) bool { _, err := fs.Stat(d.FS, name); return err == nil }
	var out []phpRun
	dirs, _ := fs.Glob(d.FS, "etc/php/*")
	sort.Strings(dirs)
	for _, dir := range dirs {
		v := path.Base(dir)
		if !phpFolder.MatchString(v) {
			continue
		}
		if exists("usr/sbin/php-fpm" + v) {
			out = append(out, phpRun{v, "fpm", dir + "/fpm/php.ini", dir + "/fpm/conf.d", dir + "/fpm/pool.d/*.conf"})
		}
		if exists("etc/apache2/mods-enabled/php" + v + ".load") {
			out = append(out, phpRun{v, "apache", dir + "/apache2/php.ini", dir + "/apache2/conf.d", ""})
		}
	}
	if len(dirs) == 0 && exists("etc/php.ini") {
		v := ""
		if res, err := run(ctx, d, "rpm-packages"); err == nil {
			for _, p := range parseRPM(string(res)) {
				if p.name == "php-common" {
					_, num, _ := strings.Cut(p.version, ":")
					v = branch(num)
				}
			}
		}
		if exists("usr/sbin/php-fpm") {
			out = append(out, phpRun{v, "fpm", "etc/php.ini", "etc/php.d", "etc/php-fpm.d/*.conf"})
		}
		if modPHP {
			out = append(out, phpRun{v, "apache", "etc/php.ini", "etc/php.d", ""})
		}
	}
	dirs, _ = fs.Glob(d.FS, "etc/opt/remi/php*")
	sort.Strings(dirs)
	for _, dir := range dirs {
		m := phpFolder.FindStringSubmatch(strings.TrimPrefix(path.Base(dir), "php"))
		if m != nil && exists("opt/remi/"+path.Base(dir)+"/root/usr/sbin/php-fpm") {
			out = append(out, phpRun{m[1] + "." + m[2], "fpm", dir + "/php.ini", dir + "/php.d", dir + "/php-fpm.d/*.conf"})
		}
	}
	return out
}

// branch gives "8.4" for "8.4.29-1".
func branch(v string) string {
	if m := regexp.MustCompile(`^(\d+)\.(\d+)`).FindStringSubmatch(v); m != nil {
		return m[1] + "." + m[2]
	}
	return ""
}

// poolAt says which PHP answers behind an address.
type poolAt struct {
	version string
	pool    string
}

// plainPHP adds the PHP facts to f and returns what listens where. complete is
// false when a file could not be read.
func plainPHP(ctx context.Context, d collect.Deps, modPHP bool, f map[string]any) (at map[string]poolAt, module string, complete bool) {
	at, complete = map[string]poolAt{}, true
	inis := []any{}
	pools := []map[string]any{}
	var users []string
	seen := map[string]int{}
	for _, p := range plainPHPs(ctx, d, modPHP) {
		kv, opcache, ok := iniOf(d.FS, p)
		if !ok {
			complete = false
		} else {
			inis = append(inis, iniFacts(p, kv, opcache))
		}
		if p.sapi == "apache" {
			module = p.version
			continue
		}
		files, _ := fs.Glob(d.FS, p.pools)
		sort.Strings(files)
		if len(files) > maxPHPFiles {
			files, complete = files[:maxPHPFiles], false
		}
		for _, name := range files {
			b, err := readSettings(d.FS, name, maxPHPConf)
			if err != nil {
				complete = false
				continue
			}
			for _, x := range poolsIn(b) {
				if x.limit == "" && ok {
					x.limit = firstNonEmpty(iniValue(kv["memory_limit"]), "128M") // default of PHP
				}
				if x.listen != "" {
					at[listenKey(d.FS, x.listen)] = poolAt{p.version, x.name}
				}
				pool := map[string]any{"php": p.version, "domain": siteText("domain", x.name)}
				if a := accountName(x.user); a != "" {
					pool["account"] = a
				}
				if x.displayErrors != "" {
					pool["display_errors"] = shown(x.displayErrors)
				}
				x.into(pool)
				seen[x.name]++
				pools, users = append(pools, pool), append(users, x.user)
			}
		}
	}
	f["php_ini"] = inis
	f["fpm_measure"] = measurePools(d, pools, users)
	for _, p := range pools {
		// "www" is the name of the first pool of every version: the measure cannot
		// tell them apart, and each needs a name of its own.
		if name, _ := p["domain"].(string); seen[name] > 1 {
			for _, k := range []string{"workers", "workers_seen", "worker_mb_avg", "worker_mb_max"} {
				delete(p, k)
			}
			p["domain"] = name + " " + p["php"].(string)
		}
	}
	f["fpm_pools"] = toAny(pools)
	return at, module, complete
}

// listenKey writes the address of a pool one way, whatever link leads to it.
func listenKey(fsys fs.FS, listen string) string {
	p := strings.TrimPrefix(listen, "unix:")
	if !strings.HasPrefix(p, "/") {
		if strings.Trim(p, "0123456789") == "" { // a port alone
			return "127.0.0.1:" + p
		}
		return strings.Replace(p, "localhost:", "127.0.0.1:", 1)
	}
	p, _, _ = strings.Cut(p, ":") // nginx: "unix:/path:/uri"
	p = strings.TrimPrefix(path.Clean(p), "/")
	if real, err := safefs.Resolve(fsys, p); err == nil {
		p = real
	}
	return "/" + strings.Replace(p, "var/run/", "run/", 1)
}

// iniOf reads php.ini, then the other files in alphabetical order: the last
// value wins.
func iniOf(fsys fs.FS, p phpRun) (kv map[string]string, opcache, ok bool) {
	kv = map[string]string{}
	b, err := readSettings(fsys, p.ini, maxPHPConf)
	if err != nil {
		return nil, false, false
	}
	add := func(b []byte) {
		addIni(kv, b)
		opcache = opcache || opcacheLine.Match(b)
	}
	add(b)
	extra, _ := fs.Glob(fsys, p.extra+"/*.ini")
	sort.Strings(extra)
	if len(extra) > maxPHPFiles {
		return nil, false, false
	}
	for _, e := range extra {
		b, err := readSettings(fsys, e, maxPHPConf)
		if err != nil {
			return nil, false, false
		}
		add(b)
	}
	return kv, opcache, true
}

var opcacheLine = regexp.MustCompile(`(?m)^\s*zend_extension\s*=\s*\S*opcache`)

// iniFacts keeps the settings that matter; an absent line has the default of
// the manual: display_errors "1", upload_max_filesize 2M, post_max_size 8M.
func iniFacts(p phpRun, kv map[string]string, opcache bool) map[string]any {
	f := map[string]any{
		"php": p.version, "sapi": p.sapi,
		"expose_php":              iniOn(kv, "expose_php", true),
		"disable_functions_empty": iniValue(kv["disable_functions"]) == "",
		"display_errors":          true,
	}
	if v, ok := kv["display_errors"]; ok {
		f["display_errors"] = shown(v)
	}
	if m := phpFolder.FindStringSubmatch(p.version); m != nil {
		major, _ := strconv.Atoi(m[1])
		minor, _ := strconv.Atoi(m[2])
		builtin := major > 8 || (major == 8 && minor >= 5) // part of PHP since 8.5
		f["opcache"] = (opcache || builtin) && iniOn(kv, "opcache.enable", true)
	}
	for key, d := range map[string]struct{ name, def string }{"memory_limit_mb": {"memory_limit", "128M"}, "upload_mb": {"upload_max_filesize", "2M"}, "post_mb": {"post_max_size", "8M"}} {
		if mb, ok := parseMemoryLimit(firstNonEmpty(iniValue(kv[d.name]), d.def)); ok {
			f[key] = mb
		}
	}
	return f
}

// shown tells whether display_errors writes errors in the pages.
func shown(v string) bool {
	switch strings.ToLower(iniValue(v)) {
	case "1", "on", "yes", "true", "stdout":
		return true
	}
	return false
}

var accountRe = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)

// accountName returns the name of a system account, "" when it is not of the
// usual form.
func accountName(s string) string {
	if !accountRe.MatchString(s) || privacy.Leaks("account", s) {
		return ""
	}
	return s
}
