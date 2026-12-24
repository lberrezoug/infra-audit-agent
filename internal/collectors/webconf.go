package collectors

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"net/netip"
	"path"
	"regexp"
	"sort"
	"strings"
	"time"

	"agent/internal/collect"
	"agent/internal/runner"
	"agent/internal/safefs"
	"agent/internal/scan"
)

// Websites of a server without a control panel, read from the settings of
// nginx and Apache. Only names, ports and "is there a certificate, does it
// send visitors to HTTPS" are kept.

const (
	maxWebConf  = 2 << 20  // one file
	maxWebTotal = 16 << 20 // all files
	maxWebFiles = 2000
	maxWebSites = 500
	webDepth    = 8
)

// webSite is what the blocks of one site add up to.
type webSite struct {
	domain   string
	ssl      bool
	plain    bool // answers over HTTP
	redirect bool // and sends to HTTPS
	addr     string
	server   string
}

// webConf reads configuration files within one budget.
type webConf struct {
	fsys    fs.FS
	left    int64
	files   int
	partial bool
	folders []scan.Folder // of the sites, as written in the settings
}

// folder keeps the directory a site is served from.
func (w *webConf) folder(dir string, names []string) {
	if strings.Contains(dir, "$") {
		w.partial = true
		return
	}
	if !strings.HasPrefix(dir, "/") { // relative to the folder nginx was built with (Debian, Ubuntu, RHEL)
		dir = "/usr/share/nginx/" + dir
	}
	domain := "other"
	if s := named(webSite{}, names); len(s) > 0 {
		domain = s[0].domain
	}
	w.folders = append(w.folders, scan.Folder{Domain: domain, Dir: strings.Trim(path.Clean(dir), "/")})
}

func (w *webConf) read(name string) string {
	if w.files >= maxWebFiles || w.left <= 0 {
		w.partial = true
		return ""
	}
	info, err := fs.Stat(w.fsys, name)
	if err != nil || !info.Mode().IsRegular() {
		w.partial = true
		return ""
	}
	f, err := w.fsys.Open(name)
	if err != nil {
		w.partial = true
		return ""
	}
	defer f.Close()
	limit := min(int64(maxWebConf), w.left)
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(b)) > limit {
		w.partial = true
		return ""
	}
	w.files++
	w.left -= int64(len(b))
	return string(b)
}

// confRoots hold the settings of a web server and what packages add to them.
var confRoots = regexp.MustCompile(`^(etc|usr|opt|srv)/`)

// include lists the files an "include" argument names, below root when it is
// relative. Settings kept elsewhere are not read, and that is said.
func (w *webConf) include(root, arg string) []string {
	p := strings.TrimPrefix(path.Clean(arg), "/")
	if !strings.HasPrefix(arg, "/") {
		p = path.Join(root, arg)
	}
	if !confRoots.MatchString(p) || strings.Contains(p, "$") {
		w.partial = true
		return nil
	}
	names, err := fs.Glob(w.fsys, p)
	if err != nil {
		w.partial = true
	}
	sort.Strings(names)
	return names
}

// block is one directive of nginx with its arguments and its content.
type block struct {
	name string
	args []string
	body []block
}

// nginxTokens cuts a file into words, ";", "{" and "}" (nginx "Beginner's
// guide": simple directives end with ";", block directives hold braces).
func nginxTokens(s string) []string {
	var out []string
	for i := 0; i < len(s); {
		c := s[i]
		switch {
		case c == ' ' || c == '\t' || c == '\n' || c == '\r':
			i++
		case c == '#':
			for i < len(s) && s[i] != '\n' {
				i++
			}
		case c == ';' || c == '{' || c == '}':
			out = append(out, string(c))
			i++
		case c == '"' || c == '\'':
			j := i + 1
			for j < len(s) && s[j] != c {
				if s[j] == '\\' {
					j++
				}
				j++
			}
			out = append(out, "\x00"+s[min(i+1, len(s)):min(j, len(s))]) // quoted: never a brace
			i = j + 1
		default:
			j := i
			for j < len(s) && !strings.ContainsRune(" \t\r\n;", rune(s[j])) {
				if s[j] == '\\' {
					j++
				} else if s[j] == '{' && (j == i || s[j-1] != '$') {
					break
				} else if s[j] == '}' && !strings.Contains(s[i:j], "${") {
					break
				}
				j++
			}
			j = min(max(j, i+1), len(s))
			out = append(out, s[i:j])
			i = j
		}
	}
	return out
}

// nginx reads a file and what it includes, inside etc/nginx.
func (w *webConf) nginx(name string, depth int) []block {
	if depth > webDepth {
		w.partial = true
		return nil
	}
	tokens := nginxTokens(w.read(name))
	pos := 0
	return w.nginxBlocks(tokens, &pos, depth, 0)
}

// nginxBlocks reads up to the closing brace; braces counts those open.
func (w *webConf) nginxBlocks(t []string, pos *int, depth, braces int) []block {
	out := []block{}
	var words []string
	for *pos < len(t) {
		tok := t[*pos]
		*pos++
		switch tok {
		case ";":
			if len(words) == 2 && words[0] == "include" {
				for _, f := range w.include("etc/nginx", words[1]) {
					out = append(out, w.nginx(f, depth+1)...)
				}
			} else if len(words) > 0 {
				out = append(out, block{name: words[0], args: words[1:]})
			}
			words = nil
		case "{":
			b := block{}
			if len(words) > 0 {
				b.name, b.args = words[0], words[1:]
			}
			if braces >= 64 {
				w.partial = true
				*pos = len(t)
				return out
			}
			b.body = w.nginxBlocks(t, pos, depth, braces+1)
			out = append(out, b)
			words = nil
		case "}":
			w.partial = w.partial || braces == 0 // the rest of the file is not read
			return out
		default:
			words = append(words, strings.TrimPrefix(tok, "\x00"))
		}
	}
	return out
}

// serversOf lists the sites; root is the folder they take from "http" when
// they set none.
func serversOf(bs []block, root *block) []block {
	var out []block
	for i, b := range bs {
		if b.name == "root" {
			root = &bs[i]
		}
	}
	for _, b := range bs {
		switch b.name {
		case "server":
			if b.body == nil {
				continue
			}
			own := false
			for _, d := range b.body {
				own = own || d.name == "root"
			}
			if !own && root != nil {
				b.body = append(b.body, *root)
			}
			out = append(out, b)
		case "http":
			out = append(out, serversOf(b.body, root)...)
		}
	}
	return out
}

var (
	toHTTPS = regexp.MustCompile(`(?i)^https://`)
	// Patterns of "rewrite" and "RewriteRule" that match every page.
	everyPage = regexp.MustCompile(`^(\^|\^?/?\??\(?\.\*\)?\$?)$`)
	// Conditions on how the visitor came, not on the page asked for.
	bySchemeOrName = regexp.MustCompile(`^\(?\$(scheme|https|host|http_host|server_port|ssl_protocol|http_x_forwarded_proto)$`)
)

func (w *webConf) nginxSites() []webSite {
	var out []webSite
	for _, srv := range serversOf(w.nginx("etc/nginx/nginx.conf", 0), nil) {
		var names []string
		s := webSite{server: "nginx"}
		listens := false
		var roots []string
		for _, d := range srv.body {
			switch d.name {
			case "server_name":
				names = append(names, d.args...)
			case "listen":
				listens = true
				if len(d.args) == 0 {
					continue
				}
				if hasWord(d.args[1:], "ssl") || hasWord(d.args[1:], "quic") || portOf(d.args[0]) == "443" {
					s.ssl = true
				} else {
					s.plain = true
				}
				s.addr = firstNonEmpty(s.addr, listenAddr(d.args[0]))
			case "root":
				if len(d.args) == 1 {
					roots = append(roots, d.args[0])
				}
			case "return":
				s.redirect = s.redirect || redirects(d.args)
			case "rewrite":
				s.redirect = s.redirect || (len(d.args) > 1 && everyPage.MatchString(d.args[0]) && toHTTPS.MatchString(d.args[1]))
			case "location":
				roots = append(roots, rootsIn(d.body)...)
				// "location / { return 301 https://... }" covers the whole site.
				if len(d.args) == 1 && d.args[0] == "/" {
					for _, l := range d.body {
						s.redirect = s.redirect || (l.name == "return" && redirects(l.args))
					}
				}
			case "if":
				// "if ($scheme = http)" or, as certbot writes it, "if ($host = name)".
				for _, l := range d.body {
					s.redirect = s.redirect || (l.name == "return" && redirects(l.args) && len(d.args) > 0 && bySchemeOrName.MatchString(strings.TrimSuffix(d.args[0], ")")))
				}
			}
		}
		if !listens {
			s.plain = true // nginx then listens on port 80
		}
		for _, dir := range roots {
			w.folder(dir, names)
		}
		out = append(out, named(s, names)...)
	}
	return out
}

// rootsIn lists the folders set inside a "location".
func rootsIn(body []block) []string {
	var out []string
	for _, b := range body {
		if (b.name == "root" || b.name == "alias") && len(b.args) == 1 {
			out = append(out, b.args[0])
		} else if b.name == "location" {
			out = append(out, rootsIn(b.body)...)
		}
	}
	return out
}

func redirects(args []string) bool {
	return len(args) > 0 && toHTTPS.MatchString(args[len(args)-1])
}

func hasWord(list []string, w string) bool {
	for _, x := range list {
		if x == w {
			return true
		}
	}
	return false
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// portOf reads the port of "443", "1.2.3.4:443", "[::]:443" or "*:443".
func portOf(s string) string {
	if i := strings.LastIndex(s, ":"); i >= 0 && !strings.HasSuffix(s, "]") {
		return s[i+1:]
	}
	if strings.Trim(s, "0123456789") == "" {
		return s
	}
	return ""
}

// listenAddr reads the address of a "listen" value, "" for every address.
func listenAddr(s string) string {
	if ap, err := netip.ParseAddrPort(s); err == nil {
		if !ap.Addr().IsUnspecified() {
			return ap.Addr().String()
		}
		return ""
	}
	if a, err := netip.ParseAddr(strings.Trim(s, "[]")); err == nil && !a.IsUnspecified() {
		return a.String()
	}
	return ""
}

// named gives a block to each site it names. "www.x" belongs to "x" when the
// same block names both. Names with a wildcard or a pattern are left out.
func named(s webSite, names []string) []webSite {
	valid := map[string]bool{}
	var order []string
	for _, n := range names {
		n = strings.ToLower(strings.TrimSuffix(n, "."))
		if runner.DomainPattern.MatchString(n) && !valid[n] && !strings.HasSuffix(n, ".localdomain") && netipFail(n) {
			valid[n] = true
			order = append(order, n)
		}
	}
	var out []webSite
	for _, n := range order {
		if rest, ok := strings.CutPrefix(n, "www."); ok && valid[rest] {
			continue
		}
		c := s
		c.domain = n
		out = append(out, c)
	}
	return out
}

func netipFail(n string) bool {
	_, err := netip.ParseAddr(n)
	return err != nil
}

var (
	apacheInclude = regexp.MustCompile(`(?i)^(?:Include|IncludeOptional)$`)
	apacheSpace   = regexp.MustCompile(`"[^"]*"|\S+`)
)

// apacheSites reads the files Apache loads, in the folder of the distribution.
func (w *webConf) apacheSites() []webSite {
	var out []webSite
	for _, c := range []struct{ root, main string }{{"etc/apache2", "etc/apache2/apache2.conf"}, {"etc/httpd", "etc/httpd/conf/httpd.conf"}} {
		if _, err := fs.Stat(w.fsys, c.main); err == nil {
			w.apache(c.root, c.main, 0, &out, nil)
		}
	}
	return out
}

// vhost is the <VirtualHost> being read.
type vhost struct {
	s     webSite
	names []string
	root  string
}

// apache reads one file and what it includes; cur is the site it is included in.
func (w *webConf) apache(root, name string, depth int, out *[]webSite, cur *vhost) {
	if depth > webDepth {
		w.partial = true
		return
	}
	var open []bool // sections inside the site; true for those that cover a part of it, such as <Directory>
	inner := func() bool { return hasTrue(open) }
	for _, l := range strings.Split(strings.ReplaceAll(w.read(name), "\\\n", " "), "\n") {
		l = strings.TrimSpace(l)
		if l == "" || l[0] == '#' {
			continue
		}
		f := apacheSpace.FindAllString(l, -1)
		for i := range f {
			f[i] = strings.Trim(f[i], `"`)
		}
		key := strings.ToLower(f[0])
		switch {
		case key == "<virtualhost":
			cur = &vhost{s: webSite{server: "apache"}}
			for _, a := range f[1:] {
				a = strings.TrimSuffix(a, ">")
				if portOf(a) == "443" {
					cur.s.ssl = true
				} else {
					cur.s.plain = true
				}
				cur.s.addr = firstNonEmpty(cur.s.addr, listenAddr(a))
			}
			open = nil
		case key == "</virtualhost>" && cur != nil:
			if cur.root != "" {
				w.folder(cur.root, cur.names)
			}
			*out = append(*out, named(cur.s, cur.names)...)
			cur = nil
		case apacheInclude.MatchString(f[0]) && len(f) == 2:
			base := root
			for _, inc := range w.include(base, f[1]) {
				files := []string{inc}
				if info, err := fs.Stat(w.fsys, inc); err == nil && info.IsDir() { // Apache then reads all it holds
					files = w.include("", "/"+inc+"/*")
				}
				for _, file := range files {
					w.apache(root, file, depth+1, out, cur)
				}
			}
		case key == "documentroot" && len(f) == 2 && cur != nil:
			cur.root = f[1]
		case key == "documentroot" && len(f) == 2:
			w.folder(f[1], nil) // the main site
		case cur == nil:
		case strings.HasPrefix(key, "</"):
			open = open[:max(len(open)-1, 0)]
		case strings.HasPrefix(key, "<"):
			whole := strings.HasPrefix(key, "<if") || (key == "<location" && len(f) > 1 && strings.Trim(f[1], `">`) == "/")
			open = append(open, !whole)
		case len(f) < 2:
		case key == "servername" || key == "serveralias":
			for _, n := range f[1:] {
				n = strings.TrimPrefix(strings.TrimPrefix(n, "http://"), "https://")
				n, _, _ = strings.Cut(n, ":")
				cur.names = append(cur.names, n)
			}
		case key == "sslengine" && strings.EqualFold(f[1], "on"):
			cur.s.ssl, cur.s.plain = true, false
		case !inner() && (key == "redirect" || key == "redirectpermanent"):
			// Only the whole site: "Redirect [status] / https://...".
			if len(f) >= 3 && f[len(f)-2] == "/" {
				cur.s.redirect = cur.s.redirect || toHTTPS.MatchString(f[len(f)-1])
			}
		case !inner() && key == "rewriterule" && len(f) >= 3:
			cur.s.redirect = cur.s.redirect || everyPage.MatchString(f[1]) && toHTTPS.MatchString(f[2])
		}
	}
}

func hasTrue(list []bool) bool {
	for _, x := range list {
		if x {
			return true
		}
	}
	return false
}

// otherWebServers are the settings of web servers this file does not read.
var otherWebServers = []string{"etc/caddy/Caddyfile", "etc/lighttpd/lighttpd.conf", "usr/local/lsws/conf/httpd_config.conf", "usr/local/nginx/conf/nginx.conf", "usr/local/apache2/conf/httpd.conf", "etc/openresty/nginx.conf", "usr/local/openresty/nginx/conf/nginx.conf"}

// all reads the sites of nginx and Apache.
func (w *webConf) all() []webSite {
	var out []webSite
	if _, err := fs.Stat(w.fsys, "etc/nginx/nginx.conf"); err == nil {
		out = append(out, w.nginxSites()...)
	}
	out = append(out, w.apacheSites()...)
	for _, name := range otherWebServers {
		if _, err := fs.Stat(w.fsys, name); err == nil {
			w.partial = true
		}
	}
	return out
}

// mergeSites adds up the blocks of each site. When nginx and Apache both name
// it, the one that serves HTTPS, or nginx, is in front.
func mergeSites(all []webSite) []webSite {
	byName := map[string]*webSite{}
	var order []string
	for _, s := range all {
		m := byName[s.domain]
		if m == nil {
			c := s
			c.redirect = !s.plain || s.redirect
			byName[s.domain] = &c
			order = append(order, s.domain)
			continue
		}
		if m.server != s.server {
			if m.ssl || !s.ssl {
				continue
			}
			c := s
			c.redirect = !s.plain || s.redirect
			*m = c
			continue
		}
		m.ssl = m.ssl || s.ssl
		if s.plain {
			m.redirect = m.redirect && s.redirect
			m.plain = true
		}
		m.addr = firstNonEmpty(m.addr, s.addr)
	}
	sort.Strings(order)
	out := make([]webSite, 0, len(order))
	for _, n := range order {
		out = append(out, *byName[n])
	}
	return out
}

// neverSites are folders a wrong setting could name and that are not scanned:
// kernel files, and whole branches of the system.
var neverSites = regexp.MustCompile(`^((proc|sys|dev|run|boot|etc)(/.*)?|var|usr|home|opt|lib|root|tmp|)$`)

// siteFolders lists the real folders of the sites, each one once and none
// inside another; ok is false when one of them could not be found or read.
func siteFolders(fsys fs.FS) (folders []scan.Folder, ok bool) {
	w := &webConf{fsys: fsys, left: maxWebTotal}
	w.all()
	ok = !w.partial
	gone := false
	var found []scan.Folder
	for _, f := range w.folders {
		dir, err := safefs.Resolve(fsys, f.Dir)
		if errors.Is(err, fs.ErrNotExist) {
			gone = true // an old setting, or a disk that is not there
			continue
		}
		if info, e := fs.Stat(fsys, dir); err == nil && e == nil && info.Mode().IsRegular() {
			continue // "alias" of a single file
		}
		if err != nil || neverSites.MatchString(dir) || !safefs.IsRealDir(fsys, dir) {
			ok = false
			continue
		}
		found = append(found, scan.Folder{Domain: f.Domain, Dir: dir})
	}
	// A named site first: its folder keeps its name when the main site shares it.
	sort.SliceStable(found, func(i, j int) bool {
		return found[i].Dir < found[j].Dir || (found[i].Dir == found[j].Dir && found[i].Domain != "other" && found[j].Domain == "other")
	})
	for _, f := range found {
		inside := false
		for _, k := range folders {
			inside = inside || f.Dir == k.Dir || strings.HasPrefix(f.Dir, k.Dir+"/")
		}
		if !inside {
			folders = append(folders, f)
		}
	}
	return folders, ok && (len(folders) > 0 || !gone)
}

// plainWeb is the "web" section of a server without a control panel.
func plainWeb(ctx context.Context, d collect.Deps, now time.Time) (map[string]any, error) {
	w := &webConf{fsys: d.FS, left: maxWebTotal}
	merged := mergeSites(w.all())
	if len(merged) > maxWebSites {
		merged, w.partial = merged[:maxWebSites], true
	}
	sites := []any{}
	for _, m := range merged {
		s := map[string]any{"domain": m.domain, "hosting": "physical", "server": m.server, "ssl": m.ssl, "https_redirect": m.ssl && m.redirect}
		if m.ssl && d.Probe != nil && ctx.Err() == nil {
			s["certificate"] = certificate(ctx, d, firstNonEmpty(m.addr, "127.0.0.1"), m.domain, now)
		}
		sites = append(sites, s)
	}
	f := map[string]any{"panel": "none", "sites": sites}
	if w.partial {
		return f, collect.Partial("some settings of the web server could not be read")
	}
	return f, nil
}
