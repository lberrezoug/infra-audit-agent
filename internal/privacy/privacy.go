// Package privacy keeps personal data and secrets out of the audit document.
package privacy

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/netip"
	"regexp"
	"sort"
	"strings"

	"agent/internal/report"
)

var (
	emailRe          = regexp.MustCompile(`[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}`)
	dottedRe         = regexp.MustCompile(`(?:^|[^0-9])(\d{1,3}(?:\.\d{1,3}){3})(/\d{1,3})?`)
	dashedRe         = regexp.MustCompile(`(?:^|[^0-9])(\d{1,3}(?:-\d{1,3}){3})(?:$|[^0-9])`)
	ipv6Re           = regexp.MustCompile(`[0-9A-Fa-f:]*:[0-9A-Fa-f]*:[0-9A-Fa-f:.]*(/\d{1,3})?`)
	privateKey       = regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----`)
	secretKeyRe      = regexp.MustCompile(`(?i)(password|passwd|secret|token|api_?key|key_id|private|serial)`)
	packageVersionRe = regexp.MustCompile(`^(\d{1,9}:)?[0-9A-Za-z][0-9A-Za-z.+~^_-]*$`)
	versionRe        = regexp.MustCompile(`^v?\d+(\.\d+){1,3}([-+~][A-Za-z0-9.+~-]*)?$`)
)

// TruncateIP returns the /24 network of an IPv4 address or the /48 of an
// IPv6 address, or "" when s is not an address.
func TruncateIP(s string) string {
	a, err := netip.ParseAddr(strings.TrimSpace(s))
	if err != nil {
		return ""
	}
	bits := 48
	if a.Is4() || a.Is4In6() {
		a, bits = a.Unmap(), 24
	}
	pfx, _ := a.Prefix(bits)
	return pfx.String()
}

// Check lists the JSON paths of values that must not leave the server:
// e-mail addresses, private keys, full IP addresses, and text stored under
// keys named like secrets.
func Check(doc report.Document) []string {
	b, err := json.Marshal(doc)
	if err != nil {
		return []string{"<document cannot be encoded>"}
	}
	var root any
	_ = json.Unmarshal(b, &root)
	var bad []string
	walk("", "", root, &bad)
	sort.Strings(bad)
	return bad
}

// Leaks reports whether Check would refuse the text value stored under key.
// Collectors use it on strings that hosted sites control (package names,
// folder names) to hide or drop one value instead of losing the whole
// document; Check stays the final filter.
func Leaks(key, value string) bool {
	return leaks(key, value) || (value != "" && secretKeyRe.MatchString(key))
}

func walk(path, key string, v any, bad *[]string) {
	switch t := v.(type) {
	case map[string]any:
		for k, child := range t {
			p := k
			if path != "" {
				p = path + "." + k
			}
			// Keys can carry data too (map keys built from server output).
			if leaks("", k) {
				*bad = append(*bad, p)
				continue
			}
			// A secret-like name is only a problem when it holds text;
			// flags and counts (password_auth, users_without_password) are fine.
			if str, ok := child.(string); ok && str != "" && secretKeyRe.MatchString(k) {
				*bad = append(*bad, p)
				continue
			}
			walk(p, k, child, bad)
		}
	case []any:
		for i, child := range t {
			walk(fmt.Sprintf("%s[%d]", path, i), key, child, bad)
		}
	case string:
		if leaks(key, t) {
			*bad = append(*bad, path)
		}
	}
}

func leaks(key, s string) bool {
	if emailRe.MatchString(s) || privateKey.MatchString(s) {
		return true
	}
	// Version strings look like IPv4 addresses (18.0.82.5): exempt them only
	// under a version key and only when the whole value is a version.
	low := strings.ToLower(key)
	// Versions of installed packages ("1:9.2.0.4-1.el9"), read from the package
	// database of the system: nobody but its administrator writes there.
	if key == "pkg_version" && packageVersionRe.MatchString(s) {
		return false
	}
	if (strings.Contains(low, "version") || strings.Contains(low, "release")) && versionRe.MatchString(strings.TrimSpace(s)) {
		return false
	}
	for _, m := range dottedRe.FindAllStringSubmatch(s, -1) {
		if hostAddress(m[1], m[2]) {
			return true
		}
	}
	for _, m := range dashedRe.FindAllStringSubmatch(s, -1) {
		if hostAddress(strings.ReplaceAll(m[1], "-", "."), "") {
			return true
		}
	}
	for _, m := range ipv6Re.FindAllStringSubmatch(s, -1) {
		addr := strings.TrimSuffix(m[0], m[1])
		if strings.Count(addr, ":") >= 2 && hostAddress(addr, m[1]) {
			return true
		}
	}
	return false
}

// hostAddress is true when addr is a real address that would identify a
// host: a single address, or a network narrower than /24 (IPv4) or /48
// (IPv6), or a network written with host bits. Loopback and unspecified
// addresses are allowed.
func hostAddress(addr, prefix string) bool {
	a, err := netip.ParseAddr(addr)
	if err != nil || a.IsLoopback() || a.IsUnspecified() {
		return false
	}
	if prefix == "" {
		return true
	}
	p, err := netip.ParsePrefix(addr + prefix)
	if err != nil {
		return true
	}
	limit := 48
	if a.Is4() {
		limit = 24
	}
	return p.Bits() > limit || p != p.Masked()
}

var (
	// hostRe matches a host name, alone or in a path, ending with a label
	// that starts with a letter: never a bare address.
	hostRe      = regexp.MustCompile(`^[A-Za-z0-9._/*-]*\.[A-Za-z][A-Za-z0-9-]*(/[A-Za-z0-9._/*-]*)?$`)
	hostAddrRe  = regexp.MustCompile(`\d{1,3}(?:-\d{1,3}){3}|\d{1,3}(?:\.\d{1,3}){3}`)
	hostDigitRe = regexp.MustCompile(`\d+`)
)

// Hidden stands for a value that must not leave the server.
const Hidden = "(hidden)"

const hiddenNote = "some values were hidden: they looked like personal data or a secret"

// Redact hides every value of the sections that Check would refuse and
// returns their paths: a name chosen by one hosted site, or a single odd
// value, never costs the audit of the whole server. An entry whose name is
// itself the problem is left out. Check stays the final filter.
func Redact(doc report.Document) (report.Document, []string, error) {
	var hidden []string
	sections := make(map[string]report.Section, len(doc.Sections))
	for name, s := range doc.Sections {
		facts, err := plainFacts(s)
		if err != nil {
			return doc, nil, err
		}
		before := len(hidden)
		redact("sections."+name+".facts", "", facts, &hidden)
		notes := make([]string, 0, len(s.Notes)+1)
		for _, n := range s.Notes {
			if leaks("", n) {
				hidden = append(hidden, "sections."+name+".notes")
				n = Hidden
			}
			notes = append(notes, n)
		}
		if len(hidden) > before {
			notes = append(notes, hiddenNote)
		}
		s.Facts, s.Notes = facts, notes
		sections[name] = s
	}
	doc.Sections = sections
	sort.Strings(hidden)
	return doc, hidden, nil
}

func redact(path, key string, v any, hidden *[]string) any {
	switch t := v.(type) {
	case map[string]any:
		for k, child := range t {
			if leaks("", k) {
				*hidden = append(*hidden, path+".<name>")
				delete(t, k)
			} else if str, ok := child.(string); ok && str != "" && secretKeyRe.MatchString(k) {
				*hidden = append(*hidden, path+"."+k)
				delete(t, k)
			} else {
				t[k] = redact(path+"."+k, k, child, hidden)
			}
		}
	case []any:
		for i, child := range t {
			t[i] = redact(fmt.Sprintf("%s[%d]", path, i), key, child, hidden)
		}
	case string:
		if leaks(key, t) {
			*hidden = append(*hidden, path)
			return Hidden
		}
	}
	return v
}

// plainFacts returns the facts as they are written in JSON.
func plainFacts(s report.Section) (map[string]any, error) {
	b, err := json.Marshal(s.Facts)
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber() // numbers are written back exactly as they were
	var facts map[string]any
	if err := dec.Decode(&facts); err != nil {
		return nil, err
	}
	return facts, nil
}

// MaskHosts replaces an address inside a host name ("x.192-0-2-1.plesk.page",
// the form Plesk and many providers give to servers) by "x-x-x-x", so that the
// site keeps a name. Every other leak is left in place for Redact.
func MaskHosts(doc report.Document) (report.Document, error) {
	sections := make(map[string]report.Section, len(doc.Sections))
	for name, s := range doc.Sections {
		facts, err := plainFacts(s)
		if err != nil {
			return doc, err
		}
		for k, v := range facts {
			facts[k] = maskHosts(k, v)
		}
		s.Facts = facts
		sections[name] = s
	}
	doc.Sections = sections
	return doc, nil
}

func maskHosts(key string, v any) any {
	switch t := v.(type) {
	case map[string]any:
		for k, child := range t {
			t[k] = maskHosts(k, child)
		}
	case []any:
		for i, child := range t {
			t[i] = maskHosts(key, child)
		}
	case string:
		if leaks(key, t) && hostRe.MatchString(t) {
			return hostAddrRe.ReplaceAllStringFunc(t, func(a string) string {
				return hostDigitRe.ReplaceAllString(a, "x")
			})
		}
	}
	return v
}
