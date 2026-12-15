package collectors

import (
	"context"
	"testing"
	"testing/fstest"

	"agent/internal/runner"
)

func TestIPv6FirewallIsReadWhenTheServerHasAPublicIPv6Address(t *testing.T) {
	const loopback = "00000000000000000000000000000001 01 80 10 80       lo\n"
	const link = "fe800000000000000000000000000001 02 40 20 80     eth0\n"
	const private = "fd000000000000000000000000000001 02 40 00 80     eth0\n"
	const public = "20010db8000000000000000000000001 02 40 00 80     eth0\n"
	for _, tt := range []struct {
		name, file string
		want       any
	}{{"public", loopback + link + public, true}, {"none", loopback + link + private, false}, {"disabled", "", false}} {
		d := labDeps(t)
		fsys := d.FS.(fstest.MapFS)
		if tt.file != "" {
			fsys["proc/net/if_inet6"] = &fstest.MapFile{Data: []byte(tt.file)}
		}
		d.Run = failRunner(d.Run, nil, map[string]runner.Result{"ip6tables-rules": {Stdout: []byte("-P INPUT ACCEPT\n")}})
		f, _ := Security{}.Collect(context.Background(), d)
		if f["ipv6_public"] != tt.want {
			t.Errorf("%s: ipv6_public = %v, want %v", tt.name, f["ipv6_public"], tt.want)
		}
		if fw := f["firewall6"].(map[string]any); fw["input_policy"] != "ACCEPT" || fw["filtering_rules"] != 0 {
			t.Errorf("%s: firewall6 = %v", tt.name, fw)
		}
	}
}
