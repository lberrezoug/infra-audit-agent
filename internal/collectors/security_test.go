package collectors

import (
	"context"
	"testing"

	"agent/internal/runner"
)

func TestSecurityFromLab(t *testing.T) {
	f, err := Security{}.Collect(context.Background(), labDeps(t))
	if err != nil {
		t.Fatal(err)
	}
	ssh := f["sshd"].(map[string]any)
	if ssh["port"] != 22 || ssh["permit_root_login"] != "yes" || ssh["password_auth"] != true || ssh["max_auth_tries"] != 6 {
		t.Errorf("sshd = %v", ssh)
	}
	if f["root_keys_count"] != 1 || f["uid0_extra_count"] != 0 {
		t.Errorf("keys=%v uid0=%v", f["root_keys_count"], f["uid0_extra_count"])
	}
	fb := f["fail2ban"].(map[string]any)
	if fb["active"] != true || fb["recidive"] != true || fb["ban_s"] != 600 || fb["window_s"] != 600 || fb["max_retry"] != 5 || fb["recidive_ban_s"] != 604800 || fb["jails_count"] != 14 {
		t.Errorf("fail2ban = %v", fb)
	}
	fw := f["firewall"].(map[string]any)
	if fw["input_policy"] != "ACCEPT" || fw["filtering_rules"] != 0 {
		t.Errorf("firewall = %v", fw)
	}
	if f["ssh_failed_24h"] != 352 || f["ssh_password_logins_24h"] == nil {
		t.Errorf("journal: failed=%v password=%v", f["ssh_failed_24h"], f["ssh_password_logins_24h"])
	}
	if f["imunify_version"] != "8.12.1" || f["malicious_files_count"] != 0 {
		t.Errorf("imunify: %v %v", f["imunify_version"], f["malicious_files_count"])
	}
	pub := 0
	for _, l := range f["listening"].([]any) {
		m := l.(map[string]any)
		if m["scope"] == "public" && m["proto"] == "tcp" && (m["port"] == 21 || m["port"] == 8443) {
			pub++
		}
	}
	if pub != 2 {
		t.Errorf("public tcp 21 and 8443 expected, listening = %v", f["listening"])
	}
}

func TestListeningScope(t *testing.T) {
	got := parseListening([]byte("tcp LISTEN 0 4096 127.0.0.1:3306 0.0.0.0:*\ntcp LISTEN 0 511 0.0.0.0:443 0.0.0.0:*\ntcp LISTEN 0 511 [::]:443 [::]:*\n"))
	if len(got) != 2 {
		t.Fatalf("got %v", got)
	}
}

func TestSecurityUnexpectedSshdOutput(t *testing.T) {
	if _, err := parseSshd([]byte("garbage")); err == nil {
		t.Fatal("want error")
	}
}

// overrideRunner replays the lab, except for the commands it replaces.
type overrideRunner struct {
	base runner.Runner
	out  map[string]runner.Result
}

func (o overrideRunner) Run(ctx context.Context, id string, extra ...string) (runner.Result, error) {
	if r, ok := o.out[id]; ok {
		return r, nil
	}
	return o.base.Run(ctx, id, extra...)
}

func TestFail2banUnreadableValueIsLeftOut(t *testing.T) {
	d := labDeps(t)
	d.Run = overrideRunner{base: d.Run, out: map[string]runner.Result{
		"ip-ban": {Stdout: []byte("Status                         active\nIP address ban period          unlimited\nThe maximum number of failed login attempts 5\n")},
	}}
	f, err := Security{}.Collect(context.Background(), d)
	if err != nil {
		t.Fatal(err)
	}
	fb := f["fail2ban"].(map[string]any)
	if _, ok := fb["ban_s"]; ok || fb["max_retry"] != 5 {
		t.Errorf("fail2ban = %v, want no ban_s and max_retry 5", fb)
	}
}
