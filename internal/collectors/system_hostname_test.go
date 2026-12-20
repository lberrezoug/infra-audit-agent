package collectors

import (
	"testing"
	"testing/fstest"
)

func TestHostname(t *testing.T) {
	cases := map[string]string{"hosting.issal.dz\n": "hosting.issal.dz", "Web01\n": "web01", "bad name;rm\n": "", "vigilant.41-223-236-18.plesk.page\n": "", "": ""}
	for in, want := range cases {
		m := fstest.MapFS{}
		if in != "" {
			m["proc/sys/kernel/hostname"] = &fstest.MapFile{Data: []byte(in)}
		}
		if got := hostname(m); got != want {
			t.Errorf("%q: %q", in, got)
		}
	}
}
