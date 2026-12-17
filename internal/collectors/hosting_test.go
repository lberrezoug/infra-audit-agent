package collectors

import (
	"context"
	"strings"
	"testing"

	"agent/internal/runner"
)

// noHosting is "plesk bin site --info" of a domain registered without
// hosting, as seen on a production server: the "Hosting" block is empty.
const noHosting = `General
=============================
Domain ID:                              338
Domain name:                            only-domain.test
Domain status:                          OK

Hosting
=============================

Web Users
=============================
`

func TestHostingKind(t *testing.T) {
	cases := map[string]string{
		"physical":       "Hosting\n=====\nHosting type:    Physical hosting\nIP Address: 192.0.2.1\n",
		"forwarding":     "Hosting\n=====\nHosting type:    Frame forwarding\n",
		"empty block":    noHosting,
		"empty at end":   "General\n=====\nDomain name: a.test\n\nHosting\n=====\n\n",
		"unknown field":  "Hosting\n=====\nType d'hebergement: Physique\n",
		"no block":       "General\n=====\nDomain name: a.test\n",
		"empty document": "",
	}
	want := map[string]string{
		"physical": "physical", "forwarding": "none", "empty block": "none", "empty at end": "none",
		"unknown field": "unknown", "no block": "unknown", "empty document": "unknown",
	}
	for name, in := range cases {
		if got := hostingKind([]byte(in)); got != want[name] {
			t.Errorf("%s: got %q, want %q", name, got, want[name])
		}
	}
}

func TestWebMarksDomainsWithoutHostingAndWithoutPHP(t *testing.T) {
	d := webDeps(t)
	run := d.Run
	d.Run = runnerFunc(func(ctx context.Context, id string, args ...string) (runner.Result, error) {
		res, err := run.Run(ctx, id, args...)
		if id == "site-info" && len(args) == 1 && args[0] == "lab-mail.test" {
			res.Stdout, res.ExitCode, err = []byte(strings.ReplaceAll(noHosting, "only-domain.test", "lab-mail.test")), 0, nil
		}
		return res, err
	})
	f, err := Web{}.Collect(context.Background(), d)
	if err != nil && !strings.Contains(err.Error(), "partial") {
		t.Fatal(err)
	}
	sites := map[string]map[string]any{}
	for _, s := range f["sites"].([]any) {
		m := s.(map[string]any)
		sites[m["domain"].(string)] = m
	}
	if s := sites["lab-mail.test"]; s["hosting"] != "none" || s["ssl"] != false {
		t.Errorf("lab-mail = %v", s)
	}
	if s := sites["lab-php.test"]; s["hosting"] != "physical" || s["php"] != true {
		t.Errorf("lab-php = %v", s)
	}
	for dom, s := range sites {
		if _, ok := s["php_version"]; !ok && s["php"] != false {
			t.Errorf("%s: no PHP must be said, got %v", dom, s)
		}
	}
}
