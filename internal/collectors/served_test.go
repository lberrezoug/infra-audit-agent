package collectors

import "testing"

func TestServedUnderPicksTheDeepestRoot(t *testing.T) {
	sites := map[string]hostedSite{
		"a.dz":      {root: "var/www/vhosts/a.dz/httpdocs"},
		"soft.a.dz": {root: "var/www/vhosts/a.dz/soft.a.dz"},
	}
	if d, sub := servedUnder(sites, "var/www/vhosts/a.dz/httpdocs/@core"); d != "a.dz" || sub != "/@core" {
		t.Fatalf("%q %q", d, sub)
	}
	if d, sub := servedUnder(sites, "var/www/vhosts/a.dz/soft.a.dz/old version"); d != "soft.a.dz" || sub != "/old version" {
		t.Fatalf("%q %q", d, sub)
	}
	if d, _ := servedUnder(sites, "var/www/vhosts/a.dz/private/app"); d != "" {
		t.Fatal("outside any document root")
	}
}
