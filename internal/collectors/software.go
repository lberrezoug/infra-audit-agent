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

	"agent/internal/collect"
	"agent/internal/privacy"
)

// Software lists the packages installed by the system (dpkg or rpm) with
// their versions, so that the platform compares them with the lists of known
// vulnerabilities published by each distribution. Nothing is compared here
// and nothing is sent to anyone else.
type Software struct{}

func (Software) Name() string             { return "software" }
func (Software) Applies(collect.Env) bool { return true }

const (
	dpkgStatus     = "var/lib/dpkg/status"
	maxDpkgStatus  = 64 << 20
	maxPackages    = 8000
	maxPackageText = 128
)

var (
	packageName    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9+._-]*$`)
	packageVersion = regexp.MustCompile(`^(\d{1,9}:)?[0-9A-Za-z][0-9A-Za-z.+~^_-]*$`)
	// Signed boot packages carry the version of the program they sign.
	signedSource = regexp.MustCompile(`^(linux)-signed(?:-(?:amd64|arm64|i386))?(-[a-z0-9.-]+)?$`)
)

// installed is one installed package. For dpkg, source and srcVersion are
// what the advisories of Debian and Ubuntu name.
type installed struct {
	name, version, source, srcVersion string
	foreign                           bool
}

func (Software) Collect(ctx context.Context, d collect.Deps) (map[string]any, error) {
	var (
		pkgs   []installed
		format string
		err    error
	)
	if _, serr := fs.Stat(d.FS, dpkgStatus); serr == nil {
		format = "dpkg"
		pkgs, err = readDpkg(d.FS)
	} else {
		format = "rpm"
		var out []byte
		if out, err = run(ctx, d, "rpm-packages"); err == nil {
			pkgs = parseRPM(string(out))
		}
	}
	if err != nil {
		return nil, errors.New("installed packages could not be listed")
	}
	if len(pkgs) == 0 {
		return nil, errors.New("no installed package found")
	}
	f := map[string]any{"format": format, "installed_total": len(pkgs), "services": packagedServices(pkgs, format == "dpkg")}
	list, dropped := packageList(pkgs, format == "dpkg")
	f["packages"] = list
	if n, ok := dockerContainers(d.FS); ok {
		f["containers"] = n
	}
	if dropped > 0 {
		f["packages_unread"] = dropped
		return f, collect.Partial("some packages could not be read")
	}
	return f, nil
}

// packageList returns one entry per name and version, sorted. Entries whose
// name or version is not of the usual form are counted, never sent.
func packageList(pkgs []installed, bySource bool) (list []any, dropped int) {
	seen := map[string]installed{}
	for _, p := range pkgs {
		n, v := p.name, p.version
		if bySource {
			n, v = p.source, p.srcVersion
		}
		if !packageName.MatchString(n) || len(n) > maxPackageText || !packageVersion.MatchString(v) || len(v) > maxPackageText || privacy.Leaks("name", n) {
			dropped++
			continue
		}
		seen[n+" "+v] = installed{name: n, version: v, foreign: p.foreign || seen[n+" "+v].foreign}
	}
	keys := make([]string, 0, len(seen))
	for k := range seen {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	if len(keys) > maxPackages {
		dropped += len(keys) - maxPackages
		keys = keys[:maxPackages]
	}
	list = []any{}
	for _, k := range keys {
		p := map[string]any{"name": seen[k].name, "pkg_version": seen[k].version}
		if seen[k].foreign {
			p["foreign"] = true
		}
		list = append(list, p)
	}
	return list, dropped
}

// readDpkg reads the dpkg database (man dpkg-query, deb-control): one
// paragraph per package; only those fully installed count.
func readDpkg(fsys fs.FS) ([]installed, error) {
	f, err := fsys.Open(dpkgStatus)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var (
		out []installed
		cur map[string]string
	)
	flush := func() {
		if w := strings.Fields(cur["Status"]); len(w) == 3 && w[2] == "installed" {
			out = append(out, dpkgPackage(cur))
		}
		cur = map[string]string{}
	}
	cur = map[string]string{}
	lr := &io.LimitedReader{R: f, N: maxDpkgStatus + 1}
	sc := bufio.NewScanner(lr)
	sc.Buffer(make([]byte, 64<<10), 4<<20)
	for sc.Scan() {
		l := sc.Text()
		if l == "" {
			flush()
			continue
		}
		if l[0] == ' ' || l[0] == '\t' {
			continue
		}
		if k, v, ok := strings.Cut(l, ":"); ok {
			switch k {
			case "Package", "Status", "Version", "Source", "Maintainer":
				cur[k] = strings.TrimSpace(v)
			}
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if lr.N <= 0 {
		return nil, errors.New("dpkg database too large")
	}
	flush()
	return out, nil
}

// Packages of another repository can carry the name of a package of Debian or
// Ubuntu with versions of their own: the advisories of the system do not speak
// of them. dpkg does not keep the repository; it is told by the marks those
// projects put in their versions, or by who maintains the package.
var (
	foreignVersion    = regexp.MustCompile(`(?i)sury|\+maria~|\.pgdg|nodesource|percona|~ppa|\+p\d+\.\d+|[-~.+](debian|ubuntu)\.?\d+(\.\d+)?~|~(bullseye|bookworm|trixie|forky|focal|jammy|noble|resolute)\d*$|-1(debian1\d|ubuntu2\d\.04)$`)
	foreignMaintainer = regexp.MustCompile(`(?i)@(plesk|cloudlinux|docker|f5|nginx|oracle|mysql|mariadb|percona|redis|elastic|nodesource|grafana|gitlab|crowdsec|microsoft)\.(com|net|org|io)>`)
)

// dpkgPackage names the source of a package: "Source: name (version)", the
// package itself when the field is absent.
func dpkgPackage(kv map[string]string) installed {
	p := installed{name: kv["Package"], version: kv["Version"], source: kv["Package"], srcVersion: kv["Version"]}
	p.foreign = foreignVersion.MatchString(p.version) || foreignMaintainer.MatchString(kv["Maintainer"])
	if s := kv["Source"]; s != "" {
		name, ver, ok := strings.Cut(s, " ")
		p.source = name
		if ok {
			p.srcVersion = strings.Trim(strings.TrimSpace(ver), "()")
		}
	}
	// "linux-signed-amd64" (Debian) and "linux-signed-hwe-6.8" (Ubuntu) are the
	// kernels of "linux" and "linux-hwe-6.8": the advisories name those.
	if m := signedSource.FindStringSubmatch(p.source); m != nil {
		p.source, p.srcVersion = m[1]+m[2], p.version
	}
	return p
}

// parseRPM reads the lines of "rpm-packages": name, epoch:version-release, vendor.
func parseRPM(out string) []installed {
	var pkgs []installed
	for _, l := range strings.Split(out, "\n") {
		c := strings.Split(l, "\t")
		if len(c) != 3 || c[0] == "gpg-pubkey" {
			continue
		}
		p := installed{name: c[0], version: c[1]}
		// The advisories of a distribution say nothing about packages built by others.
		vendor := strings.ToLower(c[2])
		p.foreign = !strings.Contains(vendor, "almalinux") && !strings.Contains(vendor, "rocky") && !strings.Contains(vendor, "cloudlinux") // which built part of AlmaLinux 8
		pkgs = append(pkgs, p)
	}
	return pkgs
}

// packaged is one main service and the packages that install it.
var packaged = []struct {
	service string
	re      *regexp.Regexp
}{
	{"nginx", regexp.MustCompile(`^(sw-)?nginx(-core)?$`)},
	{"apache", regexp.MustCompile(`^(apache2|httpd)$`)},
	{"mariadb", regexp.MustCompile(`^(mariadb-server(-core)?(-\d+\.\d+)?|MariaDB-server)$`)},
	{"mysql", regexp.MustCompile(`^mysql(-community)?-server(-core)?(-\d+\.\d+)?$`)},
	{"postgresql", regexp.MustCompile(`^(postgresql-\d+|postgresql-server|postgresql\d+-server)$`)},
	{"php", regexp.MustCompile(`^(php\d\.\d-(fpm|cli)|php-(fpm|cli))$`)},
	{"openssh", regexp.MustCompile(`^openssh-server$`)},
	{"postfix", regexp.MustCompile(`^postfix$`)},
	{"exim", regexp.MustCompile(`^(exim4-daemon-(light|heavy)|exim)$`)},
	{"dovecot", regexp.MustCompile(`^dovecot(-core)?$`)},
	{"redis", regexp.MustCompile(`^(redis-server|redis|valkey|valkey-server)$`)},
	{"bind", regexp.MustCompile(`^(bind9|bind)$`)},
	{"docker", regexp.MustCompile(`^(docker-ce|docker\.io|moby-engine)$`)},
	{"podman", regexp.MustCompile(`^podman$`)},
	{"nodejs", regexp.MustCompile(`^nodejs$`)},
	{"haproxy", regexp.MustCompile(`^haproxy$`)},
	{"varnish", regexp.MustCompile(`^varnish$`)},
	{"lighttpd", regexp.MustCompile(`^lighttpd$`)},
	{"openlitespeed", regexp.MustCompile(`^openlitespeed$`)},
	{"caddy", regexp.MustCompile(`^caddy$`)},
	{"memcached", regexp.MustCompile(`^memcached$`)},
	{"mongodb", regexp.MustCompile(`^mongodb-org-server$`)},
	{"rabbitmq", regexp.MustCompile(`^rabbitmq-server$`)},
	{"supervisor", regexp.MustCompile(`^supervisor$`)},
	{"grafana", regexp.MustCompile(`^grafana(-enterprise)?$`)},
}

// packagedServices lists the main services with the version of their package.
func packagedServices(pkgs []installed, dpkg bool) []any {
	out := []any{}
	for _, s := range packaged {
		seen := map[string]bool{}
		for _, p := range pkgs {
			if !s.re.MatchString(p.name) || !packageVersion.MatchString(p.version) || len(p.version) > maxPackageText || seen[p.version] || (dpkg && strings.HasPrefix(p.name, "php-")) { // "php-fpm" of Debian only points to a version
				continue
			}
			seen[p.version] = true
			one := map[string]any{"name": s.service, "pkg_version": p.version}
			if p.foreign { // its corrections do not come from the system
				one["foreign"] = true
			}
			out = append(out, one)
		}
	}
	return out
}

// dockerContainers counts the containers Docker keeps, running or not.
func dockerContainers(fsys fs.FS) (int, bool) {
	entries, err := fs.ReadDir(fsys, "var/lib/docker/containers")
	if err != nil {
		return 0, false
	}
	n := 0
	for _, e := range entries {
		if e.IsDir() {
			n++
		}
	}
	return n, true
}
