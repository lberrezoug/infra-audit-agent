package report

import (
	"bytes"
	"encoding/json"
	"sort"
	"strings"
)

// What the platform accepts, with a margin: 5 MB and 100 000 lists and objects.
const (
	MaxBytes      = 5<<20 - 64<<10
	MaxContainers = 95_000
)

const tooLargeNote = "left out: the audit was too large to be sent"

// Encode writes the document as it is stored and sent.
func Encode(doc Document) ([]byte, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetIndent("", "  ")
	err := enc.Encode(doc)
	return b.Bytes(), err
}

// containers counts the lists and objects of an encoded document. Brackets
// inside a text are not counted: a site chooses some of these texts.
func containers(b []byte) int {
	n, text := 0, false
	for i := 0; i < len(b); i++ {
		switch c := b[i]; {
		case text && c == '\\':
			i++ // the next byte is escaped
		case c == '"':
			text = !text
		case !text && (c == '[' || c == '{'):
			n++
		}
	}
	return n
}

// Fit encodes the document within these limits: hosted sites choose how much
// some lists hold, and an audit that is too large would be refused whole. The
// longest package lists of the applications go first (status "too_large"),
// then the largest sections (unknown). cut names what was left out. The facts
// are those of a decoded JSON document (see privacy.Redact).
func Fit(doc Document, maxBytes, maxContainers int) (b []byte, cut []string, err error) {
	if b, err = Encode(doc); err != nil {
		return nil, nil, err
	}
	lists := packageLists(doc)
	for len(b) > maxBytes || containers(b) > maxContainers {
		bytesOver, containersOver := len(b)-maxBytes, containers(b)-maxContainers
		if len(lists) == 0 {
			name := largest(doc)
			if name == "" {
				return b, cut, nil // nothing left to leave out
			}
			doc.Sections[name] = Section{Status: StatusUnknown, Facts: map[string]any{}, Notes: []string{tooLargeNote}, DurationMs: doc.Sections[name].DurationMs}
			cut = append(cut, name)
		}
		for len(lists) > 0 && (bytesOver > 0 || containersOver > 0) {
			l := lists[0]
			lists = lists[1:]
			bytesOver -= l.bytes
			containersOver -= l.containers
			for k := range l.deps {
				if k != "ecosystem" {
					delete(l.deps, k)
				}
			}
			l.deps["status"] = "too_large"
			cut = append(cut, "packages of an application")
		}
		if b, err = Encode(doc); err != nil {
			return nil, nil, err
		}
	}
	return b, cut, nil
}

type packageList struct {
	deps              map[string]any
	bytes, containers int
}

// packageLists finds the dependencies of the applications, longest list first.
func packageLists(doc Document) []packageList {
	var out []packageList
	for _, kind := range []string{"laravel", "node"} {
		apps, _ := doc.Sections["apps"].Facts[kind].([]any)
		for _, a := range apps {
			app, _ := a.(map[string]any)
			deps, _ := app["deps"].(map[string]any)
			if list, _ := deps["packages"].([]any); len(list) > 0 {
				b, _ := json.MarshalIndent(list, strings.Repeat(" ", 14), "  ") // as Encode writes it there; decoded from JSON, it always encodes
				out = append(out, packageList{deps, len(b), containers(b)})
			}
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].bytes > out[j].bytes })
	return out
}

// largest names the section that takes the most room, "" when all are empty.
func largest(doc Document) string {
	names := make([]string, 0, len(doc.Sections))
	for n := range doc.Sections {
		names = append(names, n)
	}
	sort.Strings(names)
	best, size := "", 0
	for _, n := range names {
		if len(doc.Sections[n].Facts) == 0 {
			continue
		}
		if b, err := json.Marshal(doc.Sections[n].Facts); err == nil && len(b) > size {
			best, size = n, len(b)
		}
	}
	return best
}
