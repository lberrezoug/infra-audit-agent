package collectors

import (
	"context"
	"io/fs"
	"path"
	"regexp"
	"sort"
	"strings"

	"agent/internal/collect"
	"agent/internal/runner"
	"agent/internal/safefs"
)

// DNS reports what this server does for the names of its sites: the zones it
// holds, who may copy them, who may use it as a resolver, and whether other
// servers receive its zones. Read from the configuration of BIND, nothing is
// asked to another host: the view from the Internet is taken by the platform.
type DNS struct{}

func (DNS) Name() string             { return "dns" }
func (DNS) Applies(collect.Env) bool { return true }

const (
	maxNamedConf     = 8 << 20 // all the files together
	maxNamedWords    = 1000000
	maxNamedFiles    = 200
	maxZones         = 5000
	slaveDNSFolder   = "usr/local/psa/var/modules/slave-dns-manager"
	pleskNamedChroot = "var/named/run-root"
)

// The file of each secondary server, by its name only: it holds a key
// (github.com/plesk/ext-slave-dns-manager, plib/library/Slave.php).
var slaveFile = regexp.MustCompile(`^slave_[0-9.]+\.conf$`)

// Extensions that hand the zones of Plesk to a DNS service (their ids in the
// catalogue of Plesk). Only one of them can be installed at a time.
var dnsExtensions = map[string]string{"slave-dns-manager": "secondary", "route53": "external", "digitaloceandns": "external"}

func (DNS) Collect(ctx context.Context, d collect.Deps) (map[string]any, error) {
	f := map[string]any{}
	_, err := fs.Stat(d.FS, "usr/sbin/named")
	f["server"] = err == nil
	if out, err := run(ctx, d, "extensions"); err == nil {
		tool := "none"
		for _, l := range strings.Split(string(out), "\n") {
			id, _, _ := strings.Cut(l, " - ")
			if dnsExtensions[strings.TrimSpace(id)] != "" {
				tool = strings.TrimSpace(id)
			}
		}
		f["sync_tool"] = tool
		if tool == "slave-dns-manager" {
			if entries, err := fs.ReadDir(d.FS, slaveDNSFolder); err == nil {
				n := 0
				for _, e := range entries {
					if slaveFile.MatchString(e.Name()) {
						n++
					}
				}
				f["secondaries"] = n
			}
		}
	}
	if f["server"] == false {
		return f, nil
	}
	for _, c := range []struct{ root, file string }{{pleskNamedChroot, "etc/named.conf"}, {"", "etc/named.conf"}, {"", "etc/bind/named.conf"}} {
		r := &namedReader{fsys: d.FS, root: c.root}
		stmts, ok := r.parse(c.file)
		if !ok {
			continue
		}
		namedFacts(stmts, f)
		if r.incomplete {
			return f, collect.Partial("a file included by the DNS server could not be read")
		}
		return f, nil
	}
	return f, collect.Partial("the configuration of the DNS server could not be read")
}

// stmt is one statement of named.conf: its words, then its block.
type stmt struct {
	words []string
	block []stmt
}

func (s stmt) child(name string) (stmt, bool) {
	for i := len(s.block) - 1; i >= 0; i-- { // the last one wins
		if b := s.block[i]; len(b.words) > 0 && b.words[0] == name {
			return b, true
		}
	}
	return stmt{}, false
}

type namedReader struct {
	fsys       fs.FS
	root       string // folder BIND is confined to: its paths start there
	files      int
	size       int64
	words      int
	incomplete bool
}

// parse reads one file. Its path stays inside root whatever it holds, and all
// the files share one budget: a file that includes itself cannot fill the memory.
func (r *namedReader) parse(name string) ([]stmt, bool) {
	if r.files++; r.files > maxNamedFiles {
		return nil, false
	}
	p := strings.TrimPrefix(path.Join(r.root, path.Clean("/"+name)), "/")
	b, err := safefs.ReadFile(r.fsys, p, maxNamedConf-r.size)
	if err != nil {
		return nil, false
	}
	r.size += int64(len(b))
	toks, ok := namedTokens(string(b), maxNamedWords-r.words)
	r.words += len(toks)
	if !ok {
		r.incomplete = true
	}
	pos := 0
	return r.statements(toks, &pos, 0), true
}

func (r *namedReader) statements(toks []string, pos *int, depth int) []stmt {
	var out []stmt
	var cur stmt
	for *pos < len(toks) {
		t := toks[*pos]
		*pos++
		switch {
		case t == "{" && depth < 20:
			cur.block = r.statements(toks, pos, depth+1)
		case t == "}" && depth == 0: // one too many: the rest still counts
		case t == "}":
			if len(cur.words) > 0 {
				out = append(out, cur)
			}
			return out
		case t == ";":
			if len(cur.words) == 2 && cur.words[0] == "include" && cur.block == nil {
				if in, ok := r.parse(cur.words[1]); ok {
					out = append(out, in...)
				} else {
					r.incomplete = true
				}
			} else if len(cur.words) > 0 {
				out = append(out, cur)
			}
			cur = stmt{}
		default:
			cur.words = append(cur.words, t)
		}
	}
	return out
}

// namedTokens cuts named.conf into words, "{", "}" and ";", without its
// comments (//, # and /* */); false when there are more than limit.
func namedTokens(s string, limit int) ([]string, bool) {
	var out []string
	for i := 0; i < len(s); {
		if len(out) >= limit {
			return out, false
		}
		c := s[i]
		switch {
		case c == ' ' || c == '\t' || c == '\n' || c == '\r':
			i++
		case c == '#' || strings.HasPrefix(s[i:], "//"):
			n := strings.IndexByte(s[i:], '\n')
			if n < 0 {
				return out, true
			}
			i += n
		case strings.HasPrefix(s[i:], "/*"):
			n := strings.Index(s[i+2:], "*/")
			if n < 0 {
				return out, true
			}
			i += n + 4
		case c == '{' || c == '}' || c == ';':
			out = append(out, string(c))
			i++
		case c == '"':
			n := strings.IndexByte(s[i+1:], '"')
			if n < 0 {
				return out, true
			}
			out = append(out, s[i+1:i+1+n])
			i += n + 2
		default:
			n := strings.IndexAny(s[i:], " \t\r\n{};\"")
			if n < 0 {
				n = len(s) - i
			}
			out = append(out, s[i:i+n])
			i += n
		}
	}
	return out, true
}

// namedScope is what applies to a group of zones: the options of the server, and
// those of the view the zones are in.
type namedScope struct {
	options stmt
	zones   []stmt
	limited bool // a view kept for some addresses
}

func namedFacts(stmts []stmt, f map[string]any) {
	acls := map[string][]stmt{}
	main := namedScope{}
	var views []stmt
	for _, s := range stmts {
		switch {
		case s.words[0] == "acl" && len(s.words) > 1:
			acls[s.words[1]] = s.block
		case s.words[0] == "options":
			main.options.block = append(main.options.block, s.block...)
		case s.words[0] == "zone" && len(s.words) > 1:
			main.zones = append(main.zones, s)
		case s.words[0] == "view":
			views = append(views, s)
		}
	}
	scopes := []namedScope{main}
	if len(views) > 0 { // every zone is then in a view
		scopes = nil
	}
	for _, v := range views {
		sc := namedScope{options: stmt{block: append(append([]stmt{}, main.options.block...), v.block...)}}
		for _, b := range v.block {
			if len(b.words) > 1 && b.words[0] == "zone" {
				sc.zones = append(sc.zones, b)
			}
		}
		if m, ok := v.child("match-clients"); ok {
			sc.limited = !matchesAnyone(m.block, acls, 0)
		}
		scopes = append(scopes, sc)
	}
	who := 0
	for _, sc := range scopes {
		w := recursion(sc.options, acls)
		if sc.limited {
			w = min(w, forListed)
		}
		who = max(who, w)
	}
	f["recursion"] = [...]string{"none", "local", "listed", "anyone"}[who]
	list := []any{}
	open, unset, seen := 0, 0, map[string]bool{}
	for _, sc := range scopes {
		defaultTransfer, hasDefault := sc.options.child("allow-transfer")
		for _, z := range sc.zones {
			name := strings.ToLower(strings.TrimSuffix(z.words[1], "."))
			kind := ""
			if t, ok := z.child("type"); ok && len(t.words) > 1 {
				kind = map[string]string{"master": "primary", "primary": "primary", "slave": "secondary", "secondary": "secondary"}[t.words[1]]
			}
			if kind == "" || seen[name] || strings.HasSuffix(name, ".arpa") || !runner.DomainPattern.MatchString(name) || siteText("name", name) != name {
				continue
			}
			seen[name] = true
			if kind == "primary" {
				switch t, ok := z.child("allow-transfer"); {
				case ok && matchesAnyone(t.block, acls, 0):
					open++
				case !ok && hasDefault && matchesAnyone(defaultTransfer.block, acls, 0):
					open++
				case !ok && !hasDefault:
					unset++ // depends on the version of BIND: open before 9.20
				}
			}
			if len(list) < maxZones {
				list = append(list, map[string]any{"name": name, "type": kind})
			}
		}
	}
	sort.Slice(list, func(i, j int) bool {
		return list[i].(map[string]any)["name"].(string) < list[j].(map[string]any)["name"].(string)
	})
	f["zones"], f["zones_total"] = list, len(seen)
	f["transfer_open"], f["transfer_unset"] = open, unset
}

// Who may use the server as a resolver, from the most to the least closed.
const (
	forNobody = iota
	forLocal
	forListed
	forAnyone
)

// recursion follows BIND: a client needs allow-recursion, allow-query-cache and
// allow-query together. The first two stand for one another when one is missing,
// then allow-query does; without any of them, only the local networks are served.
func recursion(options stmt, acls map[string][]stmt) int {
	if r, ok := options.child("recursion"); ok && len(r.words) > 1 && (r.words[1] == "no" || r.words[1] == "false" || r.words[1] == "0") {
		return forNobody
	}
	first := func(names ...string) int {
		for _, n := range names {
			if l, ok := options.child(n); ok {
				return audience(l.block, acls)
			}
		}
		return forLocal
	}
	who := min(first("allow-recursion", "allow-query-cache", "allow-query"), first("allow-query-cache", "allow-recursion", "allow-query"))
	if _, ok := options.child("allow-query"); ok {
		who = min(who, first("allow-query"))
	}
	return who
}

// audience says who an address list lets in.
func audience(list []stmt, acls map[string][]stmt) int {
	if matchesAnyone(list, acls, 0) {
		return forAnyone
	}
	who := forNobody
	for _, s := range list {
		if len(s.words) == 1 {
			w := s.words[0]
			if w == "none" || w == "!any" {
				return who
			}
			if strings.HasPrefix(w, "!") {
				continue
			}
			if w == "localnets" || w == "localhost" || strings.HasPrefix(w, "127.") || w == "::1" {
				who = max(who, forLocal)
				continue
			}
		}
		who = forListed
	}
	return who
}

// matchesAnyone tells whether an address list accepts every address. The first
// element that matches decides, so "none" or a leading "!any" closes the list.
func matchesAnyone(list []stmt, acls map[string][]stmt, depth int) bool {
	for _, s := range list {
		if len(s.words) == 0 {
			if matchesAnyone(s.block, acls, depth+1) {
				return true
			}
			continue
		}
		switch w := s.words[0]; w {
		case "any", "0.0.0.0/0", "::/0":
			return true
		case "none", "!any":
			return false
		default:
			if in, ok := acls[w]; ok && depth < 10 && matchesAnyone(in, acls, depth+1) {
				return true
			}
		}
	}
	return false
}
