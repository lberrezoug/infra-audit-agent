package collectors

import (
	"errors"
	"io"
	"io/fs"
	"maps"
	"net/netip"
	"path"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"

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
	maxWebWords = 500_000 // words kept once the includes are expanded
	maxWebNames = 2000    // names of one site
	maxWebTests = 500_000 // conditions judged
	webDepth    = 8
)

// webSite is what the blocks of one site add up to.
type webSite struct {
	domain   string
	ssl      bool
	plain    bool // answers over HTTP
	redirect bool // and sends to HTTPS
	unsure   bool // or may do so: a condition could not be judged
	on80     bool // answers on port 80 to other machines
	addr     string
	server   string
	cert     string // file of its certificate
	fastcgi  string // where its PHP pages are sent
	modPHP   bool   // PHP runs inside Apache
	proxied  bool   // handed to another program
	ports    []int  // of that program, on this server
}

// absorb adds what another block says of how the pages are made.
func (s *webSite) absorb(o webSite) {
	s.cert = firstNonEmpty(s.cert, o.cert)
	s.fastcgi = firstNonEmpty(s.fastcgi, o.fastcgi)
	s.modPHP = s.modPHP || o.modPHP
	s.proxied = s.proxied || o.proxied
	s.unsure = s.unsure || o.unsure
	s.ports = append(s.ports[:len(s.ports):len(s.ports)], o.ports...)
}

// webConf reads configuration files within one budget.
type webConf struct {
	fsys    fs.FS
	left    int64
	files   int
	partial bool
	unread  bool          // settings were left out: what was not seen is unknown
	folders []scan.Folder // of the sites, as written in the settings
	listing []string      // sites that show the list of a folder
	wide    []string      // sites that serve a whole branch of the system
	nginx   []block       // settings of nginx, includes expanded (nil: not read)
	apache  []block       // settings of Apache, the same way

	words      int // kept so far
	tried      int // files asked for, read or not
	includes   int
	tests      int                       // conditions judged
	compiled   int                       // regular expressions
	patterns   map[string]*regexp.Regexp // compiled once; nil when Go does not read one
	unsureList bool                      // a site may show the list of a folder
	unsureWide bool                      // a site may serve a whole branch of the system
	nginx80    bool                      // nginx answers on port 80 to other machines
	done       []string                  // files read since the main one
	open       map[string]bool           // files being read, from the main one down
	nginxRead  []string                  // files that were read
	apacheRead []string
	modules    map[string]bool // that Apache loads, without "mod_" and "_module"
	defined    map[string]bool // names set by "Define"
	named      map[string]bool // the same, in the sections that do not apply too
	muted      int             // inside a section of Apache that does not apply
}

// spend counts words against the budget; false when it is used up.
func (w *webConf) spend(n int) bool {
	if w.words += n; w.words > maxWebWords {
		w.miss()
		return false
	}
	return true
}

// enter notes that a file is being read; false for one that includes itself.
func (w *webConf) enter(name string, depth int) bool {
	w.tried++
	if w.tried > maxWebFiles || depth > webDepth || w.open[name] || w.words > maxWebWords {
		w.miss()
		return false
	}
	if w.open == nil {
		w.open = map[string]bool{}
	}
	w.open[name] = true
	return true
}

// miss notes settings that could not be read.
func (w *webConf) miss() { w.partial, w.unread = true, true }

// siteName is the first real name of a block, or "other".
func siteName(names []string) string {
	if s := named(webSite{}, names); len(s) > 0 {
		return s[0].domain
	}
	return "other"
}

// folder keeps the directory a site is served from.
// site is its name, as siteName gives it.
func (w *webConf) folder(dir, site string) {
	if fixed, _, ok := strings.Cut(dir, "$"); ok {
		w.partial = true
		w.unsureWide = w.unsureWide || tooWide.MatchString(fixed) // "/var/www/$host" is narrow, "/$x" may be anything
		return
	}
	if !strings.HasPrefix(dir, "/") { // relative to the folder nginx was built with (Debian, Ubuntu, RHEL)
		dir = "/usr/share/nginx/" + dir
	}
	w.folders = append(w.folders, scan.Folder{Domain: site, Dir: strings.Trim(path.Clean(dir), "/")})
}

func (w *webConf) read(name string) string {
	if w.files >= maxWebFiles || w.left <= 0 {
		w.miss()
		return ""
	}
	b, err := readSettings(w.fsys, name, min(maxWebConf, w.left))
	if err != nil {
		w.miss()
		return ""
	}
	w.files++
	w.done = append(w.done, name)
	w.left -= int64(len(b))
	return string(b)
}

// readSettings reads a regular file of at most limit bytes. Links are followed:
// packages make them in /etc, which only root can write.
func readSettings(fsys fs.FS, name string, limit int64) ([]byte, error) {
	info, err := fs.Stat(fsys, name)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, safefs.ErrUnsafe
	}
	f, err := fsys.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err == nil && int64(len(b)) > limit {
		err = safefs.ErrTooLarge
	}
	return b, err
}

// confRoots hold the settings of a web server and what packages add to them.
var confRoots = regexp.MustCompile(`^(etc|usr|opt|srv)/`)

// include lists the files an "include" argument names, below root when it is
// relative. Settings kept elsewhere are not read, and that is said.
func (w *webConf) include(root, arg string) []string {
	if w.includes++; w.includes > maxWebFiles || w.tried > maxWebFiles {
		w.miss()
		return nil
	}
	p := strings.TrimPrefix(path.Clean(arg), "/")
	if !strings.HasPrefix(arg, "/") {
		p = path.Join(root, arg)
	}
	if !confRoots.MatchString(p) || strings.Contains(p, "$") || wildcards(p) > 2 {
		w.miss()
		return nil
	}
	names, err := fs.Glob(w.fsys, p)
	if err != nil {
		w.miss()
	}
	sort.Strings(names)
	return names
}

// wildcards counts the folders of a path that hold one: each multiplies the reading.
func wildcards(p string) int {
	n := 0
	for _, part := range strings.Split(p, "/") {
		if strings.ContainsAny(part, "*?[") {
			n++
		}
	}
	return n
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

// nginxFile reads a file and what it includes, inside etc/nginx.
func (w *webConf) nginxFile(name string, depth int) []block {
	if !w.enter(name, depth) {
		return nil
	}
	defer delete(w.open, name)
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
		if !w.spend(1) {
			*pos = len(t)
			return out
		}
		switch tok {
		case ";":
			if len(words) == 2 && words[0] == "include" {
				for _, f := range w.include("etc/nginx", words[1]) {
					out = append(out, w.nginxFile(f, depth+1)...)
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
				w.miss()
				*pos = len(t)
				return out
			}
			b.body = w.nginxBlocks(t, pos, depth, braces+1)
			out = append(out, b)
			words = nil
		case "}":
			if braces == 0 { // the rest of the file is not read
				w.miss()
			}
			return out
		default:
			words = append(words, strings.TrimPrefix(tok, "\x00"))
		}
	}
	return out
}

// inherited are the settings of "http" a site takes when it sets none.
var inherited = []string{"root", "autoindex", "ssl_certificate", "ssl", "server_tokens", "client_max_body_size"}

// serversOf lists the sites, with what they take from "http".
func serversOf(bs []block, from map[string]block) []block {
	here := map[string]block{}
	maps.Copy(here, from)
	for _, b := range bs {
		if slices.Contains(inherited, b.name) {
			here[b.name] = b
		}
	}
	var out []block
	for _, b := range bs {
		switch b.name {
		case "server":
			if b.body == nil {
				continue
			}
			for _, name := range inherited {
				if _, own := setting(b.body, name); own {
					continue
				}
				if d, ok := here[name]; ok {
					b.body = append(b.body, d)
				}
			}
			out = append(out, b)
		case "http":
			out = append(out, serversOf(b.body, here)...)
		}
	}
	return out
}

// setting returns the last value of a directive with one argument or more.
func setting(bs []block, name string) (args []string, ok bool) {
	for _, b := range bs {
		if b.name == name && b.body == nil && len(b.args) > 0 {
			args, ok = b.args, true
		}
	}
	return args, ok
}

var (
	toHTTPS = regexp.MustCompile(`(?i)^https://`)
	// Patterns of "rewrite" and "RewriteRule" that match every page.
	everyPage = regexp.MustCompile(`^(\^|\^?/?\??\(?\.\*\)?\$?)$`)
)

func (w *webConf) nginxSites() []webSite {
	var out []webSite
	ups := upstreams(w.nginx)
	servers := serversOf(w.nginx, nil)
	secure := secureListens(servers)
	for _, srv := range servers {
		var names []string
		var ifs []block
		on, _ := setting(srv.body, "ssl") // until nginx 1.25: "ssl on"
		always := len(on) > 0 && on[0] == "on"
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
				if always || secure[listenID(d.args[0])] {
					s.ssl = true
				} else {
					s.plain = true
				}
				s.on80 = s.on80 || (strings.HasSuffix(listenID(d.args[0]), ":80") && !onlyLocal(d.args[0]))
				s.addr = firstNonEmpty(s.addr, listenAddr(d.args[0]))
			case "root":
				if len(d.args) == 1 {
					roots = append(roots, d.args[0])
				}
			case "return", "rewrite":
				s.redirect = s.redirect || sendsAll(d)
			case "location":
				roots = append(roots, rootsIn(d.body)...)
				// "location / { return 301 https://... }" covers the whole site.
				if len(d.args) == 1 && d.args[0] == "/" {
					for _, l := range d.body {
						s.redirect = s.redirect || sendsAll(l)
						if l.name == "if" && slices.ContainsFunc(l.body, sendsAll) {
							ifs = append(ifs, l)
						}
					}
				}
			case "if":
				if slices.ContainsFunc(d.body, sendsAll) {
					ifs = append(ifs, d)
				}
			}
		}
		if !listens {
			s.plain, s.on80 = true, true // nginx then listens on port 80
		}
		w.nginx80 = w.nginx80 || s.on80
		names = w.few(names)
		site := siteName(names)
		if v, ok := setting(srv.body, "ssl_certificate"); ok {
			s.cert = v[0]
		}
		s.behind(srv.body, ups)
		if showsFolders(srv.body, false, false) {
			w.listing = append(w.listing, site)
		}
		if servesTooMuch(srv.body) {
			w.wide = append(w.wide, site)
		}
		for _, dir := range roots {
			w.folder(dir, site)
		}
		out = append(out, s.byName(names, func(host string) (bool, bool) {
			return anyOf(ifs, func(b block) (bool, bool) { return w.nginxIf(b.args, host) })
		})...)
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

// redirects reads "return [code] address": the other codes send a text.
func redirects(args []string) bool {
	switch len(args) {
	case 1:
		return toHTTPS.MatchString(args[0])
	case 2:
		return slices.Contains([]string{"301", "302", "303", "307", "308"}, args[0]) && toHTTPS.MatchString(args[1])
	}
	return false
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

var apacheSpace = regexp.MustCompile(`"[^"]*"|\S+`)

// apacheMains are the main files of Apache, by distribution.
var apacheMains = []struct{ root, main string }{{"etc/apache2", "etc/apache2/apache2.conf"}, {"etc/httpd", "etc/httpd/conf/httpd.conf"}}

// apacheFile reads one file and what it includes. A section is a block whose
// name starts with "<"; the content of <IfModule> and the like stands in its place.
func (w *webConf) apacheFile(root, name string, depth int) []block {
	if !w.enter(name, depth) {
		return nil
	}
	defer delete(w.open, name)
	lines := strings.Split(strings.ReplaceAll(w.read(name), "\\\n", " "), "\n")
	pos := 0
	return w.apacheBlocks(root, lines, &pos, depth, 0)
}

// apacheBlocks reads up to the end of the section; nested counts those open.
func (w *webConf) apacheBlocks(root string, lines []string, pos *int, depth, nested int) []block {
	out := []block{}
	for *pos < len(lines) {
		l := strings.TrimSpace(lines[*pos])
		*pos++
		if l == "" || l[0] == '#' {
			continue
		}
		f := apacheSpace.FindAllString(l, -1)
		if !w.spend(len(f)) {
			*pos = len(lines)
			return out
		}
		key := strings.ToLower(f[0])
		section := key[0] == '<'
		args := []string{}
		for i, a := range f[1:] {
			a = strings.Trim(a, `"`)
			if section && (a != ">" || i == len(f)-2) { // "<IfVersion > 2.2>" keeps the first one
				a = strings.TrimRight(a, `">`)
			}
			if a != "" {
				args = append(args, a)
			}
		}
		switch {
		case strings.HasPrefix(key, "</"):
			if nested > 0 {
				return out
			}
		case section:
			if nested >= 64 {
				w.miss()
				*pos = len(lines)
				return out
			}
			name := strings.TrimRight(key, ">")
			applies, atStart := w.applies(name, args)
			if !applies {
				w.muted++
			}
			body := w.apacheBlocks(root, lines, pos, depth, nested+1)
			if !applies {
				w.muted--
			} else if atStart {
				out = append(out, body...)
			} else {
				out = append(out, block{name: name, args: args, body: body})
			}
		case w.muted > 0:
			if key == "define" && len(args) > 0 {
				w.named = with(w.named, args[0])
			}
		case (key == "include" || key == "includeoptional") && len(args) == 1:
			for _, inc := range w.include(root, args[0]) {
				files := []string{inc}
				if info, err := fs.Stat(w.fsys, inc); err == nil && info.IsDir() { // Apache then reads all it holds
					files = w.include("", "/"+inc+"/*")
				}
				for _, file := range files {
					out = append(out, w.apacheFile(root, file, depth+1)...)
				}
			}
		default:
			if len(args) > 0 && key == "loadmodule" {
				w.modules = with(w.modules, moduleName(args[0]))
			}
			if len(args) > 0 && key == "define" {
				w.defined, w.named = with(w.defined, args[0]), with(w.named, args[0])
			}
			if len(args) > 0 && key == "undefine" {
				delete(w.defined, args[0])
			}
			out = append(out, block{name: key, args: args})
		}
	}
	return out
}

func with(m map[string]bool, name string) map[string]bool {
	if m == nil {
		m = map[string]bool{}
	}
	m[name] = true
	return m
}

// moduleName writes "mod_ssl.c" and "ssl_module" one way, as well as
// "prefork.c" and "mpm_prefork_module".
func moduleName(s string) string {
	return strings.TrimPrefix(strings.TrimSuffix(strings.TrimPrefix(strings.TrimSuffix(s, ".c"), "mod_"), "_module"), "mpm_")
}

// builtIn are the modules that distributions compile into Apache.
var builtIn = []string{"core", "so", "http", "log_config", "logio", "unixd", "version", "watchdog"}

// applies tells whether the content of a section counts, and whether Apache
// settles it when it starts (core.html, "ifmodule", "ifdefine", "if"; mod_version).
func (w *webConf) applies(section string, args []string) (yes, atStart bool) {
	first, not := "", false
	if len(args) > 0 {
		first, not = strings.CutPrefix(args[0], "!")
	}
	switch section {
	case "<ifmodule":
		m := moduleName(first)
		return (w.modules[m] || slices.Contains(builtIn, m)) != not, true
	case "<ifdefine":
		if !w.named[first] && w.muted == 0 {
			w.miss() // it may be set on the command line of Apache
		}
		return w.defined[first] != not, true
	case "<ifversion":
		yes, sure := sinceApache24(args)
		if !sure && w.muted == 0 {
			w.miss()
		}
		return yes, true
	case "<if", "<elseif", "<else":
		w.partial = w.partial || w.muted == 0 // depends on each request
	}
	return true, false
}

var versionRe = regexp.MustCompile(`^(\d{1,3})(?:\.(\d{1,3}))?(?:\.(\d{1,3}))?$`)

// sinceApache24 judges "<IfVersion>" (mod_version) for any Apache from 2.4.6,
// the oldest one still met (Red Hat 7), to the end of 2.4; sure is false when
// it depends on the exact version.
func sinceApache24(args []string) (yes, sure bool) {
	if len(args) == 1 {
		args = []string{"=", args[0]}
	}
	if len(args) != 2 {
		return false, false
	}
	op, not := strings.CutPrefix(args[0], "!")
	m := versionRe.FindStringSubmatch(args[1])
	if m == nil {
		return false, false
	}
	n := 0
	for _, part := range m[1:] {
		v, _ := strconv.Atoi(part) // absent: 0
		n = n*1000 + v
	}
	older, newer := n < 2_004_006, n >= 2_005_000 // than the Apache of this server
	if !older && !newer {
		return false, false
	}
	switch op {
	case ">", ">=":
		yes = older
	case "<", "<=":
		yes = newer
	case "=", "==":
	default:
		return false, false
	}
	return yes != not, true
}

// few keeps the names of a site within a limit: each is compared with its conditions.
func (w *webConf) few(names []string) []string {
	if len(names) > maxWebNames {
		w.miss()
		return names[:maxWebNames]
	}
	return names
}

// apacheSites lists the sites of Apache.
func (w *webConf) apacheSites() []webSite {
	var out []webSite
	common := webSite{}
	common.madeBy(w.apache)
	engine, _ := setting(w.apache, "sslengine")
	if v, ok := setting(w.apache, "sslcertificatefile"); ok {
		common.cert = v[0]
	}
	for _, b := range w.apache {
		if b.name == "documentroot" && len(b.args) == 1 {
			w.folder(b.args[0], "other") // the main site
			w.apacheFolder(b.args[0], "other", nil)
		}
		if b.name != "<virtualhost" {
			continue
		}
		s := webSite{server: "apache", cert: common.cert}
		https := false
		for _, a := range b.args {
			if portOf(a) == "443" {
				https = true
			} else {
				s.plain = true
			}
			s.on80 = s.on80 || (portOf(a) == "80" && !onlyLocal(a))
			s.addr = firstNonEmpty(s.addr, listenAddr(a))
		}
		var names []string
		dir := ""
		tls := engine
		var conds [][]string
		var rules [][][]string // conditions of each rule that sends to HTTPS
		// part is true inside a section that covers a part of the site, such as <Directory>.
		var walk func(bs []block, part bool)
		walk = func(bs []block, part bool) {
			for _, d := range bs {
				if d.name[0] == '<' {
					walk(d.body, part || d.name != "<location" || len(d.args) != 1 || d.args[0] != "/")
					continue
				}
				if len(d.args) == 0 {
					continue
				}
				last := d.args[len(d.args)-1]
				switch d.name {
				case "documentroot":
					dir = d.args[0]
				case "servername", "serveralias":
					for _, n := range d.args {
						n = strings.TrimPrefix(strings.TrimPrefix(n, "http://"), "https://")
						n, _, _ = strings.Cut(n, ":")
						names = append(names, n)
					}
				case "sslengine":
					tls = d.args
				case "sslcertificatefile":
					s.cert = d.args[0]
				case "redirect", "redirectpermanent":
					// Only the whole site: "Redirect [status] / https://...".
					if !part && len(d.args) >= 2 && d.args[len(d.args)-2] == "/" {
						s.redirect = s.redirect || toHTTPS.MatchString(last)
					}
				case "rewritecond":
					conds = append(conds, d.args)
				case "rewriterule": // the conditions before it are for it alone
					if !part && len(d.args) >= 2 && everyPage.MatchString(d.args[0]) && toHTTPS.MatchString(d.args[1]) && (len(d.args) < 3 || !hasFlag(d.args[2], "p", "proxy")) {
						rules = append(rules, conds)
					}
					conds = nil
				}
			}
		}
		walk(b.body, false)
		if v, ok := setting(b.body, "rewriteengine"); !ok || !strings.EqualFold(v[0], "on") {
			rules = nil // off unless the site turns it on
		}
		// Port 443 with a certificate is enough: "Listen 443" stands for "Listen 443 https".
		switch {
		case len(tls) > 0 && strings.EqualFold(tls[0], "on"):
			s.ssl, s.plain = true, false
		case https && s.cert != "" && len(tls) == 0:
			s.ssl = true
		case https:
			s.plain = true
		}
		s.madeBy(b.body)
		if !s.proxied {
			s.fastcgi, s.modPHP = firstNonEmpty(s.fastcgi, common.fastcgi), common.modPHP
		}
		names = w.few(names)
		if dir != "" {
			w.folder(dir, siteName(names))
			w.apacheFolder(dir, siteName(names), b.body)
		}
		out = append(out, s.byName(names, func(host string) (bool, bool) {
			return anyOf(rules, func(c [][]string) (bool, bool) { return w.rewriteConds(c, host) })
		})...)
	}
	return out
}

// otherWebServers are the settings of web servers this file does not read.
var otherWebServers = []string{"etc/caddy/Caddyfile", "etc/lighttpd/lighttpd.conf", "usr/local/lsws/conf/httpd_config.conf", "usr/local/nginx/conf/nginx.conf", "usr/local/apache2/conf/httpd.conf", "etc/openresty/nginx.conf", "usr/local/openresty/nginx/conf/nginx.conf"}

// all reads the sites of nginx and Apache.
func (w *webConf) all() []webSite {
	var out []webSite
	if _, err := fs.Stat(w.fsys, "etc/nginx/nginx.conf"); err == nil {
		w.nginx = w.nginxFile("etc/nginx/nginx.conf", 0)
		w.nginxRead, w.done = w.done, nil
		out = append(out, w.nginxSites()...)
	}
	for _, c := range apacheMains {
		if _, err := fs.Stat(w.fsys, c.main); err == nil {
			if w.apache == nil {
				w.apache = []block{} // read, even when nothing is set
			}
			w.apache = append(w.apache, w.apacheFile(c.root, c.main, 0)...)
		}
	}
	w.apacheRead = w.done
	apache := w.apacheSites()
	if w.nginx80 || !slices.ContainsFunc(w.apache, func(b block) bool {
		return b.name == "listen" && len(b.args) > 0 && portOf(b.args[0]) == "80" && !onlyLocal(b.args[0])
	}) {
		for i := range apache {
			apache[i].on80 = false // the port is not its own
		}
	}
	out = append(out, apache...)
	for _, name := range otherWebServers {
		if _, err := fs.Stat(w.fsys, name); err == nil {
			w.partial = true
		}
	}
	return out
}

// beside adds what the other web server answers on port 80 when the one in
// front does not listen there.
func (s *webSite) beside(o webSite) {
	if o.on80 && o.plain && !s.on80 {
		s.redirect = s.redirect && o.redirect
		s.on80, s.plain = true, true
	}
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
				m.absorb(s)
				m.beside(s)
				continue
			}
			c := s
			c.absorb(*m)
			c.redirect = !s.plain || s.redirect
			c.beside(*m)
			*m = c
			continue
		}
		m.absorb(s)
		m.ssl, m.on80 = m.ssl || s.ssl, m.on80 || s.on80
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
