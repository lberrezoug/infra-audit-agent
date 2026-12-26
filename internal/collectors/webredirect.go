package collectors

import (
	"regexp"
	"slices"
	"strings"
)

// Which visitors a site sends to HTTPS. A condition is judged for a visitor who
// comes over HTTP; one that cannot be judged leaves the answer unknown.

// secureListens are the addresses on which nginx speaks TLS: "ssl" on one site
// counts for all those that listen on the same address.
func secureListens(servers []block) map[string]bool {
	out := map[string]bool{}
	for _, srv := range servers {
		for _, d := range srv.body {
			if d.name == "listen" && len(d.args) > 1 && (hasWord(d.args[1:], "ssl") || hasWord(d.args[1:], "quic")) {
				out[listenID(d.args[0])] = true
			}
		}
	}
	return out
}

// listenID writes "443", "*:443" and "0.0.0.0:443" one way.
func listenID(s string) string {
	port := portOf(s)
	if port == "" {
		port = "80"
	}
	host := listenAddr(s)
	if host == "" && strings.HasPrefix(s, "[") {
		host = "[::]"
	}
	if host == "" && strings.HasPrefix(s, "unix:") {
		return s
	}
	return host + ":" + port
}

// sendsAll is true for a directive of nginx that sends every page to HTTPS.
func sendsAll(d block) bool {
	switch d.name {
	case "return":
		return redirects(d.args)
	case "rewrite":
		return len(d.args) > 1 && everyPage.MatchString(d.args[0]) && toHTTPS.MatchString(d.args[1])
	}
	return false
}

// byName gives a block to each site it names; sent tells whether the visitors
// of a name are sent to HTTPS, and whether that is certain. "www.x" counts
// with "x" when the block names both.
func (s webSite) byName(names []string, sent func(host string) (yes, sure bool)) []webSite {
	out := named(s, names)
	all := map[string]bool{}
	for _, n := range names {
		all[strings.ToLower(n)] = true
	}
	for i := range out {
		c := &out[i]
		if c.redirect {
			continue
		}
		hosts := []string{c.domain}
		if all["www."+c.domain] {
			hosts = append(hosts, "www."+c.domain)
		}
		yes, sure := allOf(hosts, sent)
		c.redirect, c.unsure = yes, c.unsure || !sure
	}
	return out
}

// anyOf and allOf add up answers of which some are not certain.
func anyOf[T any](list []T, f func(T) (yes, sure bool)) (yes, sure bool) {
	sure = true
	for _, x := range list {
		y, s := f(x)
		if y && s {
			return true, true
		}
		sure = sure && s
	}
	return false, sure
}

func allOf[T any](list []T, f func(T) (yes, sure bool)) (yes, sure bool) {
	no, sure := anyOf(list, func(x T) (bool, bool) { y, s := f(x); return !y, s })
	return sure && !no, sure
}

const (
	maxPattern  = 200  // bytes of one regular expression
	maxPatterns = 200  // kept compiled
	maxCompiled = 5000 // in the whole reading
)

// A repeat multiplies the size of a compiled expression: one of nine at most is accepted.
var longRepeat = regexp.MustCompile(`\{[^}]*\d\d|\{.*\{`)

// matches applies a regular expression of the settings; sure is false when Go
// does not read it.
func (w *webConf) matches(pattern, value string, fold bool) (yes, sure bool) {
	if len(pattern) > maxPattern || longRepeat.MatchString(pattern) {
		return false, false
	}
	if fold {
		pattern = "(?i)" + pattern
	}
	re, known := w.patterns[pattern]
	if !known {
		if w.patterns == nil {
			w.patterns = map[string]*regexp.Regexp{}
		}
		if w.compiled++; w.compiled > maxCompiled {
			return false, false
		}
		re, _ = regexp.Compile(pattern) // nil when it is not valid here
		if len(w.patterns) < maxPatterns {
			w.patterns[pattern] = re
		}
	}
	if re == nil {
		return false, false
	}
	return re.MatchString(value), true
}

// enough counts the conditions judged: past the limit, the others are not.
func (w *webConf) enough() bool {
	w.tests++
	return w.tests > maxWebTests
}

// nginxIf judges "if (...)" (ngx_http_rewrite_module) for a visitor of host.
func (w *webConf) nginxIf(args []string, host string) (yes, sure bool) {
	if len(args) > 8 || w.enough() {
		return false, false
	}
	s := strings.TrimSpace(strings.Join(args, " "))
	s = strings.TrimSuffix(strings.TrimPrefix(s, "("), ")")
	f := strings.Fields(s)
	if len(f) == 0 || len(f) > 3 {
		return false, false
	}
	value := ""
	switch f[0] {
	case "$http_x_forwarded_proto":
		return forwarded(func(v string) (bool, bool) { return w.nginxTest(f, v) })
	case "$scheme":
		value = "http"
	case "$server_port":
		value = "80"
	case "$https", "$ssl_protocol":
	case "$host", "$http_host":
		value = host
	case "$uri", "$request_uri", "$document_uri": // some pages only
		return false, true
	default:
		return false, false
	}
	return w.nginxTest(f, value)
}

// forwarded judges a condition on X-Forwarded-Proto: a proxy in front writes
// "http" in it, and a visitor who comes directly sends nothing.
func forwarded(judge func(value string) (yes, sure bool)) (yes, sure bool) {
	a, sureA := judge("http")
	b, sureB := judge("")
	return a && b, sureA && sureB && a == b
}

// nginxTest applies the operator of a condition, cut in words, to a value.
func (w *webConf) nginxTest(f []string, value string) (yes, sure bool) {
	if len(f) == 1 {
		return value != "" && value != "0", true
	}
	want := ""
	if len(f) == 3 {
		want = f[2]
	}
	op, not := strings.CutPrefix(f[1], "!")
	switch op {
	case "=":
		yes, sure = value == want, true
	case "~", "~*":
		yes, sure = w.matches(want, value, op == "~*")
	}
	return sure && yes != not, sure
}

// rewriteConds judges the "RewriteCond" lines of a rule (mod_rewrite): all must
// hold, those joined by [OR] being one. The rule covers the site when they hold
// for its home page and for any other.
func (w *webConf) rewriteConds(conds [][]string, host string) (yes, sure bool) {
	var groups [][][]string
	joined := false
	for _, c := range conds {
		if joined {
			groups[len(groups)-1] = append(groups[len(groups)-1], c)
		} else {
			groups = append(groups, [][]string{c})
		}
		joined = len(c) > 2 && hasFlag(c[2], "or", "ornext")
	}
	return allOf([]string{"/", "/some/page"}, func(uri string) (bool, bool) {
		return allOf(groups, func(g [][]string) (bool, bool) {
			return anyOf(g, func(c []string) (bool, bool) { return w.rewriteCond(c, host, uri) })
		})
	})
}

func hasFlag(flags string, names ...string) bool {
	for _, f := range strings.Split(strings.Trim(strings.ToLower(flags), "[]"), ",") {
		if slices.Contains(names, strings.TrimSpace(f)) {
			return true
		}
	}
	return false
}

func (w *webConf) rewriteCond(c []string, host, uri string) (yes, sure bool) {
	if len(c) < 2 || w.enough() {
		return false, false
	}
	value := ""
	switch strings.ToUpper(c[0]) {
	case "%{HTTPS}":
		value = "off"
	case "%{SERVER_PORT}":
		value = "80"
	case "%{HTTP:X-FORWARDED-PROTO}":
		return forwarded(func(v string) (bool, bool) { return w.rewriteTest(c, v) })
	case "%{REQUEST_SCHEME}":
		value = "http"
	case "%{HTTP_HOST}", "%{SERVER_NAME}":
		value = host
	case "%{REQUEST_URI}":
		value = uri
	default:
		return false, false
	}
	return w.rewriteTest(c, value)
}

// rewriteTest applies the pattern of a condition to a value.
func (w *webConf) rewriteTest(c []string, value string) (yes, sure bool) {
	want, not := strings.CutPrefix(c[1], "!")
	fold := len(c) > 2 && hasFlag(c[2], "nc", "nocase")
	if text, ok := strings.CutPrefix(want, "="); ok {
		yes, sure = value == text || (fold && strings.EqualFold(value, text)), true
	} else if want == "" || strings.ContainsAny(want[:1], "-<>") { // tests on files, comparisons
		return false, false
	} else {
		yes, sure = w.matches(want, value, fold)
	}
	return sure && yes != not, sure
}
