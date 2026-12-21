package collectors

import "testing"

func TestAdminAccess(t *testing.T) {
	for in, want := range map[string]any{
		"allow\t0\t0\n": false, "deny\t2\t0\n": true, "allow\t0\t3\n": false, "deny\t0\t0": false, "x\t1\t1": nil, "": nil,
	} {
		a, ok := adminAccess([]byte(in))
		if want == nil {
			if ok {
				t.Errorf("%q accepted", in)
			}
			continue
		}
		if !ok || a["restricted"] != want {
			t.Errorf("%q: %v", in, a)
		}
	}
}
