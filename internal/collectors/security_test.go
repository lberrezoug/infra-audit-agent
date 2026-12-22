package collectors

import (
	"context"
	"strings"
	"testing"

	"agent/internal/collect"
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
	if fb["active"] != true || fb["recidive"] != true || fb["ban_s"] != 600 || fb["window_s"] != 600 || fb["max_retry"] != 5 || fb["recidive_ban_s"] != 604800 || fb["jails_count"] != 14 || fb["guards_smtp"] != true || fb["guards_imap"] != true || fb["guards_panel"] != true {
		t.Errorf("fail2ban = %v", fb)
	}
	fw := f["firewall"].(map[string]any)
	if fw["input_policy"] != "ACCEPT" || fw["filtering_rules"] != 0 {
		t.Errorf("firewall = %v", fw)
	}
	if f["ssh_failed_24h"] != 352 || f["ssh_password_logins_24h"] == nil {
		t.Errorf("journal: failed=%v password=%v", f["ssh_failed_24h"], f["ssh_password_logins_24h"])
	}
	if f["imunify_version"] != "8.12.1" || f["malicious_files_count"] != 0 || f["antivirus"] != "imunify-av" {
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

func TestActiveMalware(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want int
		ok   bool
	}{
		{"lab, nothing found", `{"max_count": 0, "items": [], "malicious_count": 0}`, 0, true},
		{"found and cleaned", `{"max_count": 3, "items": [{"status": "found"}, {"status": "cleanup_done"}, {"status": "cleanup_removed"}], "malicious_count": 3}`, 1, true},
		{"unknown status counts", `{"max_count": 1, "items": [{"status": "quarantine_maybe"}]}`, 1, true},
		{"list cut to one page", `{"max_count": 60, "items": [{"status": "cleanup_done"}, {"status": "found"}]}`, 59, true},
		{"old format", `{"malicious_count": 4}`, 4, true},
		{"nothing usable", `{"version": "8"}`, 0, false},
		{"not json", `oops`, 0, false},
	}
	for _, c := range cases {
		got, ok := activeMalware([]byte(c.in))
		if got != c.want || ok != c.ok {
			t.Errorf("%s: got %d %v, want %d %v", c.name, got, ok, c.want, c.ok)
		}
	}
}

func TestAntivirusFound(t *testing.T) {
	lab := labDeps(t).Run
	only := func(found map[string]string) collect.Deps {
		d := labDeps(t)
		d.Run = runnerFunc(func(ctx context.Context, id string, args ...string) (runner.Result, error) {
			if strings.HasPrefix(id, "imunify") {
				out, ok := found[id]
				if !ok {
					return runner.Result{}, runner.ErrNotFound
				}
				return runner.Result{Stdout: []byte(out)}, nil
			}
			return lab.Run(ctx, id, args...)
		})
		return d
	}
	f, _ := Security{}.Collect(context.Background(), only(nil))
	if f["antivirus"] != "none" || f["malicious_files_count"] != nil {
		t.Errorf("no antivirus: %v %v", f["antivirus"], f["malicious_files_count"])
	}
	f, _ = Security{}.Collect(context.Background(), only(map[string]string{
		"imunify360-version": "8.1", "imunify360-malicious": `{"max_count": 1, "items": [{"status": "found"}], "license": {"license_type": "imunify360"}}`,
	}))
	if f["antivirus"] != "imunify360" || f["malicious_files_count"] != 1 {
		t.Errorf("imunify360: %v %v", f["antivirus"], f["malicious_files_count"])
	}
	f, _ = Security{}.Collect(context.Background(), only(map[string]string{"imunify-version": "8.12.1"}))
	if f["antivirus"] != "imunify-av" || f["malicious_files_count"] != nil {
		t.Errorf("list not readable must stay unknown: %v %v", f["antivirus"], f["malicious_files_count"])
	}
}

func TestImunifyAVWithItsImunify360Link(t *testing.T) {
	// The lab: imunify360-agent is a link to imunify-antivirus; the license says ImunifyAV.
	list := `{"max_count": 0, "items": [], "malicious_count": 0, "license": {"id": "IMUNIFYAV", "license_type": "imunifyAV"}}`
	d := labDeps(t)
	lab := d.Run
	d.Run = runnerFunc(func(ctx context.Context, id string, args ...string) (runner.Result, error) {
		switch id {
		case "imunify-version", "imunify360-version":
			return runner.Result{Stdout: []byte("8.12.1")}, nil
		case "imunify-malicious", "imunify360-malicious":
			return runner.Result{Stdout: []byte(list)}, nil
		}
		return lab.Run(ctx, id, args...)
	})
	f, _ := Security{}.Collect(context.Background(), d)
	if f["antivirus"] != "imunify-av" || f["malicious_files_count"] != 0 {
		t.Errorf("got %v %v", f["antivirus"], f["malicious_files_count"])
	}
	if imunifyProduct([]byte(`{"license": {"license_type": "Imunify360"}}`)) != "imunify360" || imunifyProduct([]byte(`{}`)) != "" {
		t.Error("product")
	}
}
