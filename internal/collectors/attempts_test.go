package collectors

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"agent/internal/runner"
)

func TestPanelAttempts(t *testing.T) {
	now := time.Date(2026, 12, 22, 14, 0, 0, 0, time.UTC)
	fail := func(at, login, ip string) string {
		return "[" + at + ".385] 2463007:6b2a80625e1e3 ERR [panel] [Action Log] Failed login attempt with login '" + login + "' from IP " + ip
	}
	old := "[2026-12-20 10:00:00.000] 1:a ERR [extension/x] Something else"
	log := strings.Join([]string{old,
		fail("2026-12-21 13:59:59", "admin", "192.0.2.1"), // more than 24 hours ago
		fail("2026-12-22 13:51:30", "admin", "192.0.2.1"),
		fail("2026-12-22 13:52:30", "x' from IP 192.0.2.77", "2001:db8::1"),
		strings.Repeat("y", 200<<10) + fail("2026-12-22 13:52:30", "admin", "192.0.2.3"),
		"[2026-12-22 13:53:00.000] 1:a ERR [panel] Failed login attempt with login 'a' from IP nowhere", ""}, "\n")
	for _, c := range []struct {
		name  string
		files fstest.MapFS
		want  string
	}{
		{"counted", fstest.MapFS{"var/log/plesk/panel.log": {Data: []byte(log)}, "var/log/plesk/panel.log.1.gz": {}}, `{"failed":2,"partial":false,"sources":2}`},
		{"rotated today", fstest.MapFS{"var/log/plesk/panel.log": {Data: []byte(fail("2026-12-22 13:51:30", "a", "192.0.2.1"))}, "var/log/plesk/panel.log.1.gz": {}}, `{"failed":1,"partial":true,"sources":1}`},
		{"new server", fstest.MapFS{"var/log/plesk/panel.log": {}}, `{"failed":0,"partial":false,"sources":0}`},
		{"no log", fstest.MapFS{}, `null`},
	} {
		if j, _ := json.Marshal(panelAttempts(context.Background(), c.files, now)); string(j) != c.want {
			t.Errorf("%s: %s", c.name, j)
		}
	}
}

func TestRecentBans(t *testing.T) {
	for in, want := range map[string]string{"67,3\n": `{"addresses":67,"repeat_offenders":3}`, "0,0": `{"addresses":0,"repeat_offenders":0}`, "": `null`, "ssh,3": `null`} {
		d := labDeps(t)
		d.Run = runnerFunc(func(context.Context, string, ...string) (runner.Result, error) {
			return runner.Result{Stdout: []byte(in)}, nil
		})
		if j, _ := json.Marshal(recentBans(context.Background(), d)); string(j) != want {
			t.Errorf("%q: %s", in, j)
		}
	}
}

func TestSSHAttackLargerThanTheOutput(t *testing.T) {
	d := labDeps(t)
	lab := d.Run
	d.Run = runnerFunc(func(ctx context.Context, id string, args ...string) (runner.Result, error) {
		if id == "ssh-journal" {
			return runner.Result{Stdout: []byte("Failed password for root from 192.0.2.1 port 1 ssh2\nFailed pass"), Truncated: true, ExitCode: -1}, nil
		}
		return lab.Run(ctx, id, args...)
	})
	f, _ := Security{}.Collect(context.Background(), d)
	if f["ssh_failed_24h"] != 1 || f["ssh_failed_partial"] != true {
		t.Errorf("got %v, partial %v", f["ssh_failed_24h"], f["ssh_failed_partial"])
	}
}

func TestSSHCountersCannotBeForged(t *testing.T) {
	failed, sources, pwd, key := parseSSHJournal([]byte(strings.Join([]string{
		"Failed password for invalid user x from 1.2.3.4 port 9 from 192.0.2.1 port 40 ssh2",
		"Failed password for root from 192.0.2.1 port 41 ssh2",
		"Invalid user Accepted publickey for root from 192.0.2.1 port 42",
		"Connection closed by authenticating user Failed password for x 192.0.2.9 port 43 [preauth]",
		"Accepted publickey for root from 198.51.100.7 port 44 ssh2: ED25519 SHA256:abc+/=",
		"Accepted password for deploy from 198.51.100.7 port 45 ssh2",
	}, "\n")))
	if failed != 2 || sources != 1 || pwd != 1 || key != 1 {
		t.Errorf("failed=%d sources=%d password=%d key=%d", failed, sources, pwd, key)
	}
}
