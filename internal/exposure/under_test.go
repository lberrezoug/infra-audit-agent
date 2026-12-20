package exposure

import "testing"

func TestUnderPrefixesAndEscapes(t *testing.T) {
	c := Under("/old version/@core", Laravel)
	if c[0].Path != "/old%20version/@core/.env" || Laravel[0].Path != "/.env" {
		t.Fatalf("%q %q", c[0].Path, Laravel[0].Path)
	}
}
