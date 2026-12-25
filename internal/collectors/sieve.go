package collectors

import (
	"net/url"
	"strings"
)

// sieveToken is one lexical unit of a Sieve script (RFC 5228, section 2).
type sieveToken struct {
	str  bool   // a quoted or multi-line string
	text string // the string content, or the word or punctuation
}

// sieveTokens splits a Sieve script into words, strings and punctuation.
// Comments ("#" to the end of the line, "/* */") are dropped outside
// strings only; strings may hold backslash escapes, and "text:" strings run
// to a line holding a single ".". ok is false when the script cannot be read
// with confidence (an unterminated string or comment).
func sieveTokens(s string) (toks []sieveToken, ok bool) {
	for i := 0; i < len(s); {
		c := s[i]
		switch {
		case c == ' ' || c == '\t' || c == '\r' || c == '\n':
			i++
		case c == '#':
			for i < len(s) && s[i] != '\n' {
				i++
			}
		case strings.HasPrefix(s[i:], "/*"):
			end := strings.Index(s[i+2:], "*/")
			if end < 0 {
				return nil, false
			}
			i += 2 + end + 2
		case c == '"':
			var b strings.Builder
			for i++; ; i++ {
				if i >= len(s) {
					return nil, false
				}
				if s[i] == '\\' && i+1 < len(s) {
					i++
				} else if s[i] == '"' {
					i++
					break
				}
				b.WriteByte(s[i])
			}
			toks = append(toks, sieveToken{str: true, text: b.String()})
		case len(s)-i >= len("text:") && strings.EqualFold(s[i:i+len("text:")], "text:"): // no copy: linear time
			text, n, ok := sieveMultiLine(s[i+len("text:"):])
			if !ok {
				return nil, false
			}
			toks = append(toks, sieveToken{str: true, text: text})
			i += len("text:") + n
		case isSieveWordByte(c):
			j := i
			for j < len(s) && isSieveWordByte(s[j]) && (j == i || s[j] != ':') { // ":" starts a tag: "redirect:copy" is two words
				j++
			}
			toks = append(toks, sieveToken{text: s[i:j]})
			i = j
		default:
			toks = append(toks, sieveToken{text: string(c)})
			i++
		}
	}
	return toks, true
}

// sieveMultiLine reads the rest of a "text:" string: spaces and an optional
// comment up to the end of the line, then lines up to a line holding a
// single "." (a leading ".." stands for "."). It returns the content and the
// number of bytes used.
func sieveMultiLine(s string) (text string, n int, ok bool) {
	nl := strings.IndexByte(s, '\n')
	if nl < 0 {
		return "", 0, false
	}
	var lines []string
	for pos := nl + 1; pos < len(s); {
		end := strings.IndexByte(s[pos:], '\n')
		if end < 0 {
			return "", 0, false
		}
		line := strings.TrimSuffix(s[pos:pos+end], "\r")
		pos += end + 1
		if line == "." {
			return strings.Join(lines, "\n"), pos, true
		}
		lines = append(lines, strings.TrimPrefix(line, "."))
	}
	return "", 0, false
}

func isSieveWordByte(c byte) bool {
	return c == '_' || c == ':' || c == '.' || c == '-' || c == '@' ||
		(c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
}

// sieveRedirects returns the lower-case domain of every "redirect" target of
// a Sieve script ("" for an address without a domain), and of every address a
// "notify" action writes to: its message can hold the text of the mail. ok is false when the
// script cannot be read with confidence (a target built from a variable, for
// instance): the domains returned are then real but may be incomplete.
func sieveRedirects(script string) (domains []string, ok bool) {
	toks, ok := sieveTokens(script)
	if !ok {
		return nil, false
	}
	for i := 0; i < len(toks); i++ {
		notify := strings.EqualFold(toks[i].text, "notify")
		if toks[i].str || !notify && !strings.EqualFold(toks[i].text, "redirect") {
			continue
		}
		// Tags (":copy", ":notify ...") come first; the target is the last string.
		target, found, ended := "", false, false
		method := true // whether the last string is the method of "notify", not the value of a tag
		for i++; i < len(toks); i++ {
			if !toks[i].str && toks[i].text == ";" {
				ended = true
				break
			}
			if toks[i].str {
				target, found = toks[i].text, true
				before := toks[i-1]
				method = before.str || before.text == "]" || strings.EqualFold(before.text, "notify")
			}
		}
		if !found || !ended {
			return nil, false
		}
		if strings.Contains(target, "${") { // RFC 5229 variable: target unknown
			ok = false
			continue
		}
		if notify && !method { // the draft: ":method", ":options" and no address of its own
			ok = false
			continue
		}
		if notify {
			list, known := notifyDomains(target)
			domains, ok = append(domains, list...), ok && known
			continue
		}
		dom := ""
		if at := strings.LastIndexByte(target, '@'); at >= 0 {
			dom = strings.ToLower(strings.Trim(target[at+1:], " \t\r\n<>"))
		}
		domains = append(domains, dom)
	}
	return domains, ok
}

// notifyDomains reads the method of a "notify" action (RFC 5435): only "mailto:"
// (RFC 5436) sends a mail. ok is false for a form this agent does not know, such
// as the draft that came before the RFC.
func notifyDomains(method string) (domains []string, ok bool) {
	scheme, rest, found := strings.Cut(method, ":")
	if !found {
		return nil, false
	}
	if !strings.EqualFold(strings.TrimSpace(scheme), "mailto") {
		return nil, true
	}
	to, query, _ := strings.Cut(rest, "?")
	list := strings.Split(to, ",")
	for _, field := range strings.Split(query, "&") { // "?to=" and "?cc=" add addresses
		k, v, _ := strings.Cut(field, "=")
		k, err := url.PathUnescape(k)
		if err != nil {
			return nil, false
		}
		if strings.EqualFold(k, "to") || strings.EqualFold(k, "cc") || strings.EqualFold(k, "bcc") {
			list = append(list, strings.Split(v, ",")...)
		}
	}
	for _, a := range list {
		a, err := url.PathUnescape(a)
		if err != nil {
			return domains, false
		}
		for _, one := range strings.Split(a, ",") {
			if at := strings.LastIndexByte(one, '@'); at >= 0 {
				domains = append(domains, strings.ToLower(strings.Trim(one[at+1:], " \t\r\n<>")))
			}
		}
	}
	return domains, true
}
