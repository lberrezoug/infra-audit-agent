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

// restricted tells whether a block of nginx is closed to visitors.
func restricted(body []block, outer bool) bool {
	rules, closed := false, false
	for _, d := range body {
		switch d.name {
		case "allow", "deny":
			rules = true
			closed = closed || (d.name == "deny" && len(d.args) == 1 && d.args[0] == "all")
		case "internal":
			return true
		case "auth_basic", "auth_request":
			if len(d.args) > 0 && d.args[0] != "off" {
				return true
			}
		}
	}
	return closed || (outer && !rules)
}

// statusOpen tells whether nginx shows its status page to anyone.
func statusOpen(bs []block) bool {
	for _, srv := range serversOf(bs, nil) {
		public, listens := false, false
		for _, d := range srv.body {
			if d.name == "listen" && len(d.args) > 0 {
				listens = true
				public = public || !onlyLocal(d.args[0])
			}
		}
		if (public || !listens) && statusIn(srv.body, restricted(srv.body, false)) {
			return true
		}
	}
	return false
}

func statusIn(body []block, closed bool) bool {
	for _, d := range body {
		if d.name == "stub_status" && !closed {
			return true
		}
		if d.name == "location" && statusIn(d.body, restricted(d.body, closed)) {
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
		f["nginx_worker_processes"], f["nginx_gzip"], n["version_shown"], n["max_body_mb"] = "1", false, true, 1
		if v, ok := setting(w.nginx, "worker_processes"); ok {
			f["nginx_worker_processes"] = v[0]
		}
		if v, ok := setting(http, "gzip"); ok {
			f["nginx_gzip"] = v[0] == "on"
		}
		if v, ok := setting(http, "server_tokens"); ok {
			n["version_shown"] = v[0] == "on"
		}
		if v, ok := setting(http, "client_max_body_size"); ok {
			delete(n, "max_body_mb")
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
	if c, ok := looseFiles(ctx, w.fsys, "etc/nginx"); ok || c > 0 {
		n["writable_files"] = c
	}
	f["nginx"] = n
}

// apacheFolder looks at the folder of a site: list of files, .htaccess, width.
func (w *webConf) apacheFolder(dir string, names []string, vhost []block) {
	if tooWide.MatchString(dir) {
		w.wide = append(w.wide, siteName(names))
	}
	if folderList(w.apache, vhost, dir) {
		w.listing = append(w.listing, siteName(names))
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

// denies tells whether the access rules of a section keep visitors out.
func denies(body []block) bool {
	for _, d := range body {
		if strings.HasPrefix(d.name, "<require") && denies(d.body) {
			return true
		}
		if len(d.args) == 0 {
			continue
		}
		switch d.name {
		case "require":
			if len(d.args) < 2 || !strings.EqualFold(d.args[0], "all") || !strings.EqualFold(d.args[1], "granted") {
				return true
			}
		case "deny":
			if strings.EqualFold(d.args[len(d.args)-1], "all") {
				return true
			}
		}
	}
	return false
}

// apacheStatus tells whether Apache shows its status page to anyone (mod_status).
func apacheStatus(bs []block, closed bool) bool {
	for _, b := range bs {
		if b.name == "sethandler" && len(b.args) == 1 && strings.EqualFold(b.args[0], "server-status") && !closed {
			return true
		}
		if b.body != nil && apacheStatus(b.body, closed || (b.name != "<virtualhost" && denies(b.body))) {
			return true
		}
	}
	return false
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
	open := loads(w.apache, "status_module") && apacheStatus(w.apache, false)
	if open || !w.unread {
		a["status_open"] = open
	}
	if !w.unread {
		// Defaults of the documentation: "ServerTokens Full", "TraceEnable on".
		a["version_shown"], a["trace"], a["root_denied"] = true, true, false
		if v, ok := setting(w.apache, "servertokens"); ok {
			t := strings.ToLower(v[0])
			a["version_shown"] = t != "prod" && t != "productonly"
		}
		if v, ok := setting(w.apache, "traceenable"); ok {
			a["trace"] = !strings.EqualFold(v[0], "off")
		}
		for _, d := range directories(w.apache, nil, "/") {
			if denies(d.body) {
				a["root_denied"] = true
			}
		}
	}
	total, sure := 0, true
	for _, c := range apacheMains {
		if _, err := fs.Stat(w.fsys, c.main); err == nil {
			n, ok := looseFiles(ctx, w.fsys, c.root)
			total, sure = total+n, sure && ok
		}
	}
	if sure || total > 0 {
		a["writable_files"] = total
	}
	f["apache"] = a
}

const maxConfFiles = 20000

// looseFiles counts the settings another account than root can change; ok is
// false when some could not be looked at.
func looseFiles(ctx context.Context, fsys fs.FS, dir string) (n int, ok bool) {
	root, err := safefs.Resolve(fsys, dir)
	if err != nil {
		return 0, false
	}
	failed := false
	look := func(info fs.FileInfo) {
		uid, gid := uint32(0), uint32(0)
		if st, ok := info.Sys().(*syscall.Stat_t); ok {
			uid, gid = st.Uid, st.Gid
		}
		if info.Mode()&fs.ModeSymlink == 0 && (uid != 0 || info.Mode().Perm()&0o002 != 0 || (gid != 0 && info.Mode().Perm()&0o020 != 0)) {
			n++
		}
	}
	info, err := fs.Lstat(fsys, root)
	if err != nil {
		return 0, false
	}
	look(info)
	res, err := safefs.Walk(ctx, fsys, root, maxConfFiles, func(_ string, e fs.DirEntry) error {
		info, err := e.Info()
		if err != nil {
			failed = true
			return nil
		}
		look(info)
		return nil
	})
	return n, err == nil && !failed && res.Unreadable == 0
}
