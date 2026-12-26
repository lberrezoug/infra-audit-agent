package collectors

import (
	"context"
	"io/fs"
	"net/netip"
	"path"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"syscall"

	"agent/internal/safefs"
)

// What the settings of nginx and Apache say beyond the list of the sites:
// lists of folders, status pages, folders served too widely, limits. Only
// yes or no, counts and names of sites are kept.

// tooWide are folders no site has a reason to serve whole.
var tooWide = regexp.MustCompile(`^/*(|(etc|root|boot|proc|sys)(/.*)?|var|usr|opt|home(/[^/]+)?)/*$`)

// upstreams maps the groups of nginx to the addresses they hold.
func upstreams(bs []block) map[string][]string {
	out := map[string][]string{}
	for _, h := range bs {
		if h.name != "http" {
			continue
		}
		for _, u := range h.body {
			if u.name != "upstream" || len(u.args) != 1 {
				continue
			}
			for _, d := range u.body {
				if d.name == "server" && len(d.args) > 0 {
					out[u.args[0]] = append(out[u.args[0]], d.args[0])
				}
			}
		}
	}
	return out
}

// behind reads where nginx sends the pages of a site.
func (s *webSite) behind(body []block, ups map[string][]string) {
	for _, d := range body {
		if d.body != nil {
			s.behind(d.body, ups)
			continue
		}
		if len(d.args) != 1 {
			continue
		}
		switch d.name {
		case "fastcgi_pass":
			to := d.args[0]
			if u := ups[to]; len(u) > 0 {
				to = u[0]
			}
			s.fastcgi = firstNonEmpty(s.fastcgi, to)
		case "proxy_pass":
			s.proxied = true
			host := hostOf(d.args[0])
			targets := ups[host]
			if len(targets) == 0 {
				targets = []string{host}
			}
			for _, t := range targets {
				s.addPort(t)
			}
		}
	}
}

// hostOf returns "host:port" of an address such as "http://host:port/path".
func hostOf(url string) string {
	_, rest, ok := strings.Cut(url, "://")
	if !ok {
		rest = url
	}
	host, _, _ := strings.Cut(rest, "/")
	return host
}

// addPort keeps the port of a program of this server.
func (s *webSite) addPort(target string) {
	i := strings.LastIndex(target, ":")
	if i < 0 {
		return
	}
	host := strings.Trim(target[:i], "[]")
	a, err := netip.ParseAddr(host)
	if host != "localhost" && (err != nil || !a.IsLoopback()) {
		return
	}
	if n, err := strconv.Atoi(target[i+1:]); err == nil && n > 0 && n < 65536 && !slices.Contains(s.ports, n) {
		s.ports = append(s.ports, n)
	}
}

// madeBy reads where Apache sends the pages of a site, or of all of them.
func (s *webSite) madeBy(body []block) {
	for _, d := range body {
		if d.name == "<virtualhost" {
			continue
		}
		if d.body != nil {
			s.madeBy(d.body)
			continue
		}
		if len(d.args) == 0 {
			continue
		}
		last := d.args[len(d.args)-1]
		switch d.name {
		case "sethandler", "proxypassmatch", "proxypass":
			target := strings.TrimPrefix(last, "proxy:")
			// "proxy:unix:/run/php/php8.4-fpm.sock|fcgi://localhost"
			if sock, to, ok := strings.Cut(target, "|"); ok && strings.HasPrefix(to, "fcgi:") {
				s.fastcgi = firstNonEmpty(s.fastcgi, sock)
			} else if strings.HasPrefix(target, "fcgi://") {
				s.fastcgi = firstNonEmpty(s.fastcgi, hostOf(target))
			} else if d.name != "sethandler" && last != "!" {
				s.proxied = true
				s.addPort(hostOf(target))
			}
		case "loadmodule":
			s.modPHP = s.modPHP || regexp.MustCompile(`^php\d*_module$`).MatchString(d.args[0])
		}
	}
}

// showsFolders tells whether a site of nginx lists the files of a folder:
// "autoindex on" where files are served (ngx_http_autoindex_module). on and
// files are what the block takes from the one around it.
func showsFolders(body []block, on, files bool) bool {
	if v, ok := setting(body, "autoindex"); ok {
		on = v[0] == "on"
	}
	whole := false // "location /" answers for the block itself
	elsewhere := false
	for _, d := range body {
		switch d.name {
		case "root", "alias":
			files = true
		case "proxy_pass", "fastcgi_pass", "uwsgi_pass", "scgi_pass", "grpc_pass", "return":
			elsewhere = true
		case "location":
			whole = whole || (len(d.args) == 1 && d.args[0] == "/")
		}
	}
	if on && files && !whole && !elsewhere {
		return true
	}
	for _, d := range body {
		if d.name == "location" && showsFolders(d.body, on, files) {
			return true
		}
	}
	return false
}

// servesTooMuch tells whether a site of nginx hands out a whole branch of the
// system. A "root" set for one address only serves what is below it.
func servesTooMuch(body []block) bool {
	if v, ok := setting(body, "root"); ok && tooWide.MatchString(v[0]) {
		return true
	}
	for _, d := range body {
		if d.name != "location" {
			continue
		}
		if v, ok := setting(d.body, "alias"); ok && tooWide.MatchString(v[0]) {
			return true
		}
		if len(d.args) == 1 && d.args[0] == "/" && servesTooMuch(d.body) {
			return true
		}
	}
	return false
}

// closing is what keeps visitors out of a block of nginx. Each part is taken
// from the block around as long as the block does not set it.
type closing struct{ network, password, request, internal bool }

func (c closing) shut() bool { return c.network || c.password || c.request || c.internal }

// inside reads what a block changes.
func (c closing) inside(body []block) closing {
	rules, settled := false, false
	for _, d := range body {
		if d.name == "internal" {
			c.internal = true
		}
		if len(d.args) == 0 {
			continue
		}
		switch d.name {
		case "allow", "deny":
			if !rules {
				rules, c.network = true, false
			}
			// The first rule that matches wins.
			if !settled && len(d.args) == 1 && (d.args[0] == "all" || (d.name == "allow" && everyone(d.args[0]))) {
				c.network, settled = d.name == "deny", true
			}
		case "auth_basic":
			c.password = d.args[0] != "off"
		case "auth_request":
			c.request = d.args[0] != "off"
		}
	}
	return c
}

// everyone is true for a network that holds every address, as "0.0.0.0/0".
func everyone(network string) bool {
	return strings.HasSuffix(network, "/0") || strings.HasSuffix(network, "/0.0.0.0")
}

// statusOpen tells whether nginx shows its status page to anyone.
func statusOpen(bs []block) bool {
	var http closing
	for _, b := range bs {
		if b.name == "http" {
			http = http.inside(b.body)
		}
	}
	for _, srv := range serversOf(bs, nil) {
		public, listens := false, false
		for _, d := range srv.body {
			if d.name == "listen" && len(d.args) > 0 {
				listens = true
				public = public || !onlyLocal(d.args[0])
			}
		}
		if (public || !listens) && statusIn(srv.body, http.inside(srv.body)) {
			return true
		}
	}
	return false
}

func statusIn(body []block, c closing) bool {
	for _, d := range body {
		if d.name == "stub_status" && !c.shut() {
			return true
		}
		if d.name == "location" && statusIn(d.body, c.inside(d.body)) {
			return true
		}
	}
	return false
}

// onlyLocal is true for a "listen" value that no other machine can reach.
func onlyLocal(listen string) bool {
	if strings.HasPrefix(listen, "unix:") {
		return true
	}
	if strings.HasPrefix(listen, "localhost") {
		return true
	}
	a, err := netip.ParseAddr(listenAddr(listen))
	return err == nil && a.IsLoopback()
}

// nginxFacts are the settings of nginx itself; those left out are unknown.
func (w *webConf) nginxFacts(ctx context.Context, f map[string]any) {
	if w.nginx == nil {
		return
	}
	n := map[string]any{}
	open := statusOpen(w.nginx)
	if open || !w.unread {
		n["status_open"] = open
	}
	var http, events []block
	for _, b := range w.nginx {
		switch b.name {
		case "http":
			http = append(http, b.body...)
		case "events":
			events = append(events, b.body...)
		}
	}
	if !w.unread {
		// Defaults of the documentation: 1 process, "gzip off", "server_tokens on", 1 MB.
		f["nginx_worker_processes"], f["nginx_gzip"] = "1", false
		if v, ok := setting(w.nginx, "worker_processes"); ok {
			f["nginx_worker_processes"] = v[0]
		}
		if v, ok := setting(http, "gzip"); ok {
			f["nginx_gzip"] = v[0] == "on"
		}
		shown := func(v string) bool { return v != "off" && v != "" } // "build" and a text show it too
		n["version_shown"] = slices.ContainsFunc(everywhere(w.nginx, http, "server_tokens", "on"), shown)
		// Sites with limits of their own: no single value stands for the server.
		if v := everywhere(w.nginx, http, "client_max_body_size", "1m"); len(v) == 1 {
			if v[0] == "0" {
				n["max_body_mb"] = 0 // no limit
			} else if mb, ok := parseMemoryLimit(v[0]); ok && mb >= 0 {
				n["max_body_mb"] = mb
			}
		}
	}
	if v, ok := setting(events, "worker_connections"); ok {
		if c, err := strconv.Atoi(v[0]); err == nil && c > 0 {
			n["worker_connections"] = c
		}
	}
	if c, ok := looseFiles(ctx, w.fsys, w.nginxRead, "etc/nginx"); ok || c > 0 {
		n["writable_files"] = c
	}
	f["nginx"] = n
}

// everywhere lists the values a directive takes in the sites and their
// locations, each one once; def is its default.
func everywhere(all, http []block, name, def string) []string {
	var out []string
	add := func(v string) {
		if !slices.Contains(out, v) {
			out = append(out, v)
		}
	}
	var inside func(bs []block)
	inside = func(bs []block) {
		for _, b := range bs {
			if v, ok := setting(b.body, name); ok {
				add(v[0])
			}
			inside(b.body)
		}
	}
	servers := serversOf(all, nil)
	if len(servers) == 0 {
		servers = []block{{body: http}}
	}
	for _, s := range servers {
		if v, ok := setting(s.body, name); ok {
			add(v[0])
		} else {
			add(def)
		}
		inside(s.body)
	}
	return out
}

// apacheFolder looks at the folder of a site: list of files, .htaccess, width.
func (w *webConf) apacheFolder(dir, site string, vhost []block) {
	if strings.Contains(dir, "$") { // folder() says the rest
		w.unsureList = true
		return
	}
	if tooWide.MatchString(dir) {
		w.wide = append(w.wide, site)
	}
	if folderList(w.apache, vhost, dir) {
		w.listing = append(w.listing, site)
	} else if loads(w.apache, "autoindex_module") && (listsByPattern(w.apache) || listsByPattern(vhost)) {
		w.unsureList = true
	}
}

// loads tells whether Apache loads a module.
func loads(bs []block, module string) bool {
	return slices.ContainsFunc(bs, func(b block) bool {
		return b.name == "loadmodule" && len(b.args) > 0 && b.args[0] == module
	})
}

// folderList tells whether Apache shows the list of the files of dir: the
// "Options" of each <Directory> around it, the shortest first and those of the
// site last (core.html, "options" and "directory").
func folderList(common, vhost []block, dir string) bool {
	if !loads(common, "autoindex_module") {
		return false
	}
	on := false
	for _, d := range directories(common, vhost, dir) {
		for _, o := range d.body {
			if o.name == "options" {
				on = indexes(o.args, on)
			}
		}
	}
	return on
}

// listsByPattern is true when a section that is not followed turns the lists on:
// folders given by a regular expression, addresses, or a condition.
func listsByPattern(bs []block) bool {
	return slices.ContainsFunc(bs, func(b block) bool {
		if b.body == nil || b.name == "<virtualhost" || (b.name == "<directory" && len(b.args) == 1) {
			return slices.ContainsFunc(b.body, func(d block) bool { return strings.HasPrefix(d.name, "<") && listsByPattern([]block{d}) })
		}
		return slices.ContainsFunc(b.body, func(d block) bool { return d.name == "options" && indexes(d.args, false) }) || listsByPattern(b.body)
	})
}

// indexes applies one "Options" line.
func indexes(args []string, on bool) bool {
	relative := len(args) > 0 && (args[0][0] == '+' || args[0][0] == '-')
	if !relative {
		on = false
	}
	for _, a := range args {
		switch strings.ToLower(a) {
		case "indexes", "+indexes", "all", "+all":
			on = true
		case "-indexes", "-all":
			on = false
		}
	}
	return on
}

// directories lists the <Directory> sections that cover dir, in the order
// Apache applies them. Those written as a regular expression are not read.
func directories(common, vhost []block, dir string) []block {
	dir = path.Clean("/" + dir)
	var out []block
	for _, bs := range [][]block{common, vhost} {
		for _, b := range bs {
			if b.name != "<directory" || len(b.args) != 1 {
				continue
			}
			want := path.Clean("/" + b.args[0])
			at := dir
			for {
				if ok, err := path.Match(want, at); ok && err == nil {
					b.args = []string{want}
					out = append(out, b)
					break
				}
				if at == "/" {
					break
				}
				at = path.Dir(at)
			}
		}
	}
	depth := func(b block) int { return strings.Count(strings.TrimSuffix(b.args[0], "/"), "/") }
	sort.SliceStable(out, func(i, j int) bool { return depth(out[i]) < depth(out[j]) })
	return out
}

// access is what the rules of a section of Apache say of visitors.
type access int

const (
	accessNone    access = iota // no rule
	accessOpen                  // anyone
	accessClosed                // some only
	accessUnclear               // depends on each request
)

// accessOf reads the access rules of a section: "Require" lines, of which one
// is enough (mod_authz_core), or the older "Order", "Allow" and "Deny".
func accessOf(body []block) access {
	now := requires(body, false)
	order, allow, deny, anyWay := "", false, false, false
	for _, d := range body {
		if (d.name == "<if" || d.name == "<elseif" || d.name == "<else") && accessOf(d.body) != accessNone {
			return accessUnclear
		}
		if len(d.args) == 0 {
			continue
		}
		all := strings.EqualFold(d.args[len(d.args)-1], "all")
		switch d.name {
		case "order":
			order = strings.ToLower(strings.Join(d.args, ""))
		case "allow":
			allow = allow || all || slices.ContainsFunc(d.args, everyone)
		case "deny":
			deny = deny || all
		case "satisfy":
			anyWay = strings.EqualFold(d.args[0], "any")
		}
	}
	old := accessNone
	switch {
	case order == "allow,deny":
		old = accessClosed
		if allow && !deny {
			old = accessOpen
		}
	case allow:
		old = accessOpen
	case deny:
		old = accessClosed
	case anyWay: // the older rules let everyone in when none is written
		old = accessOpen
	}
	switch {
	case old == accessNone:
		return now
	case now == accessNone:
		return old
	case old == now:
		return now
	case anyWay: // one of the two is enough
		if old == accessOpen || now == accessOpen {
			return accessOpen
		}
		return accessUnclear
	case old == accessClosed || now == accessClosed: // both are needed
		return accessClosed
	}
	return accessUnclear
}

// requires adds up the "Require" lines of a section: all of them are needed
// when all is true, one is enough otherwise. A refusal ("Require not") opens
// nothing and, among others, keeps out only those it names.
func requires(body []block, all bool) access {
	seen := map[access]bool{}
	for _, d := range body {
		v := accessNone
		switch d.name {
		case "<requireall":
			v = requires(d.body, true)
		case "<requireany":
			v = requires(d.body, false)
		case "<requirenone":
			continue
		case "require":
			if len(d.args) == 0 {
				continue
			}
			switch strings.ToLower(d.args[0]) {
			case "not":
				if all {
					continue
				}
				v = accessClosed
			case "all":
				v = accessClosed
				if len(d.args) > 1 && strings.EqualFold(d.args[1], "granted") {
					v = accessOpen
				}
			case "method":
				v = accessOpen
			case "ip":
				v = accessClosed
				if slices.ContainsFunc(d.args[1:], everyone) {
					v = accessOpen
				}
			case "env", "expr":
				v = accessUnclear
			default:
				v = accessClosed
			}
		}
		seen[v] = true
	}
	strong, weak := accessOpen, accessClosed
	if all {
		strong, weak = accessClosed, accessOpen
	}
	for _, v := range []access{strong, accessUnclear, weak} {
		if seen[v] {
			return v
		}
	}
	return accessNone
}

// apacheStatus tells who can see the status page of Apache (mod_status);
// accessNone when no one can or there is none. from is the access of the
// section around.
func apacheStatus(bs []block, from access) access {
	worst := accessNone
	for _, b := range bs {
		v := accessNone
		if b.name == "sethandler" && len(b.args) == 1 && strings.EqualFold(b.args[0], "server-status") {
			v = from
		}
		if b.body != nil {
			inner := from
			if own := accessOf(b.body); own != accessNone && b.name != "<virtualhost" {
				inner = own
			}
			v = apacheStatus(b.body, inner)
		}
		if v == accessOpen || (v == accessUnclear && worst == accessNone) {
			worst = v
		}
	}
	return worst
}

// reopened tells whether another section may let visitors see a status page
// that its own section closes: the last one that matches wins.
func reopened(bs []block) bool {
	var pages []string
	var others []block
	var walk func(bs []block)
	walk = func(bs []block) {
		for _, b := range bs {
			if b.name == "<location" || b.name == "<locationmatch" {
				if v, ok := setting(b.body, "sethandler"); ok && strings.EqualFold(v[0], "server-status") && len(b.args) == 1 {
					pages = append(pages, b.args[0])
				}
				if v := accessOf(b.body); v == accessOpen || v == accessUnclear {
					others = append(others, b)
				}
			}
			walk(b.body)
		}
	}
	walk(bs)
	return len(pages) > 0 && slices.ContainsFunc(others, func(b block) bool {
		if b.name == "<locationmatch" || len(b.args) != 1 {
			return true // a pattern: not followed
		}
		at := strings.TrimSuffix(b.args[0], "/")
		return len(pages) > 100 || slices.ContainsFunc(pages, func(p string) bool { return p == at || strings.HasPrefix(p, at+"/") })
	})
}

// apacheFacts are the settings of Apache itself; those left out are unknown.
func (w *webConf) apacheFacts(ctx context.Context, f map[string]any) {
	if w.apache == nil {
		return
	}
	a := apacheMPM(w.fsys)
	if a == nil {
		a = map[string]any{}
	}
	status := accessNone
	if loads(w.apache, "status_module") {
		status = apacheStatus(w.apache, accessOpen)
		if status == accessNone && reopened(w.apache) {
			status = accessUnclear
		}
	}
	if status == accessOpen || (status == accessNone && !w.unread) {
		a["status_open"] = status == accessOpen
	}
	if !w.unread {
		// Defaults of the documentation: "ServerTokens Full", "TraceEnable on".
		a["version_shown"], a["trace"] = true, true
		if v, ok := setting(w.apache, "servertokens"); ok {
			t := strings.ToLower(v[0])
			a["version_shown"] = t != "prod" && t != "productonly"
		}
		if v, ok := setting(w.apache, "traceenable"); ok {
			a["trace"] = !strings.EqualFold(v[0], "off")
		}
		for _, b := range w.apache {
			if v, ok := setting(b.body, "traceenable"); ok && b.name == "<virtualhost" && !strings.EqualFold(v[0], "off") {
				a["trace"] = true
			}
		}
		root := accessOpen
		for _, d := range directories(w.apache, nil, "/") {
			if v := accessOf(d.body); v != accessNone { // the last section replaces the others
				root = v
			}
		}
		for _, b := range w.apache {
			pattern := ""
			if b.name == "<directorymatch" && len(b.args) == 1 {
				pattern = b.args[0]
			} else if b.name == "<directory" && len(b.args) == 2 && b.args[0] == "~" {
				pattern = b.args[1]
			}
			if v := accessOf(b.body); pattern != "" && v != accessNone {
				if yes, sure := w.matches(pattern, "/", false); !sure {
					root = accessUnclear
				} else if yes {
					root = v // applied after the plain ones
				}
			}
		}
		if root != accessUnclear {
			a["root_denied"] = root == accessClosed
		}
	}
	var roots []string
	for _, c := range apacheMains {
		if _, err := fs.Stat(w.fsys, c.main); err == nil {
			roots = append(roots, c.root)
		}
	}
	if total, sure := looseFiles(ctx, w.fsys, w.apacheRead, roots...); sure || total > 0 {
		a["writable_files"] = total
	}
	f["apache"] = a
}

const maxConfFiles = 20000

// looseFiles counts the settings another account than root can change: all the
// folders hold, and the files read elsewhere. ok is false when some could not
// be looked at.
func looseFiles(ctx context.Context, fsys fs.FS, read []string, dirs ...string) (n int, ok bool) {
	ok = true
	loose := func(info fs.FileInfo, err error) bool {
		if err != nil {
			ok = false
			return false
		}
		uid, gid := uint32(0), uint32(0)
		if st, ok := info.Sys().(*syscall.Stat_t); ok {
			uid, gid = st.Uid, st.Gid
		}
		return info.Mode()&fs.ModeSymlink == 0 && (uid != 0 || info.Mode().Perm()&0o002 != 0 || (gid != 0 && info.Mode().Perm()&0o020 != 0))
	}
	look := func(info fs.FileInfo, err error) {
		if loose(info, err) {
			n++
		}
	}
	var roots []string
	for _, dir := range dirs {
		root, err := safefs.Resolve(fsys, dir)
		if err != nil {
			ok = false
			continue
		}
		roots = append(roots, root)
		look(fs.Lstat(fsys, root))
		res, err := safefs.Walk(ctx, fsys, root, maxConfFiles, func(_ string, e fs.DirEntry) error {
			look(e.Info())
			return nil
		})
		ok = ok && err == nil && res.Unreadable == 0
	}
	seen := map[string]bool{}
	for _, name := range read {
		real, err := safefs.Resolve(fsys, name)
		if err != nil {
			ok = false
			continue
		}
		if seen[real] || slices.ContainsFunc(roots, func(r string) bool { return strings.HasPrefix(real, r+"/") }) {
			continue
		}
		seen[real] = true
		// Whoever owns a folder above can put another file in its place.
		for at := real; at != "."; at = path.Dir(at) {
			if loose(fs.Lstat(fsys, at)) {
				n++
				break
			}
		}
	}
	return n, ok
}
