package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"agent/internal/buildinfo"
	"agent/internal/permanent"
	"agent/internal/upload"
)

type fakeSystem struct{ calls []string }

func (f *fakeSystem) Systemctl(args ...string) error {
	f.calls = append(f.calls, strings.Join(args, " "))
	return nil
}
func (f *fakeSystem) HasSystemd() bool { return true }

// fakePlatform answers like the platform and records what it received.
type fakePlatform struct {
	mu        sync.Mutex
	srv       *httptest.Server
	beats     []map[string]any
	audits    int
	goodbyes  int
	answer    string // body of the heartbeat answer
	auditCode int    // status for audits
	beatCode  int
	beatBody  string
}

func newPlatform(t *testing.T) *fakePlatform {
	f := &fakePlatform{answer: `{"orders":{}}`, auditCode: 201, beatCode: 200}
	f.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		if r.Header.Get("Signature") == "" && r.URL.Path != "/api/agent/enroll" {
			t.Errorf("%s not signed", r.URL.Path)
		}
		switch r.URL.Path {
		case "/api/agent/enroll":
			_, _ = w.Write([]byte(`{"key_id":"srv-1-aa","server":"web-1","client":"ACME","deep":true,"mode":"permanent",
				"schedule":{"full":"daily","day":7,"from":2,"to":5,"deep":"weekly","beat":15}}`))
		case "/api/agent/heartbeat":
			var b map[string]any
			_ = json.NewDecoder(r.Body).Decode(&b)
			f.beats = append(f.beats, b)
			w.WriteHeader(f.beatCode)
			if f.beatBody != "" {
				_, _ = w.Write([]byte(f.beatBody))
				return
			}
			_, _ = w.Write([]byte(f.answer))
		case "/api/agent/audits":
			w.WriteHeader(f.auditCode)
			if f.auditCode/100 == 2 {
				f.audits++
			}
			_, _ = w.Write([]byte(`{"run":7,"error":"no"}`))
		case "/api/agent/goodbye":
			f.goodbyes++
			_, _ = w.Write([]byte(`{}`))
		}
	}))
	return f
}

func (f *fakePlatform) client(p string) (*upload.Client, error) {
	c, err := upload.New(p)
	if c != nil {
		c.HTTP = f.srv.Client()
	}
	return c, err
}

func testPerm(t *testing.T, f *fakePlatform, now *time.Time) (permEnv, *fakeSystem, *int) {
	t.Helper()
	sys := &fakeSystem{}
	audits := 0
	return permEnv{
		Paths: permanent.Paths{Root: t.TempDir()}, System: sys, Client: f.client,
		Now: func() time.Time { return *now },
		Audit: func(_ context.Context, args []string, _, _ io.Writer) int {
			audits++
			return map[bool]int{true: 0, false: 1}[os.WriteFile(args[1], []byte(`{"x":1}`), 0o600) == nil]
		},
	}, sys, &audits
}

// installed runs the install command with a permanent code.
func installed(t *testing.T) (permEnv, *fakePlatform, *fakeSystem, *time.Time, *int) {
	t.Helper()
	f := newPlatform(t)
	t.Cleanup(f.srv.Close)
	now := time.Date(2026, 12, 10, 15, 0, 0, 0, time.Local)
	perm, sys, audits := testPerm(t, f, &now)
	dir := t.TempDir()
	self := filepath.Join(dir, "infra-audit-agent")
	if err := os.WriteFile(self, []byte("bin"), 0o700); err != nil {
		t.Fatal(err)
	}
	env := remoteEnv{Audit: func(a []string, o, e io.Writer) int { return perm.Audit(context.Background(), a, o, e) }, Self: self, Fallback: filepath.Join(dir, "fallback.json"), TempDir: dir,
		Client: f.client, Getenv: func(string) string { return "" }, Perm: perm, IsRoot: func() bool { return true }}
	var out, errb bytes.Buffer
	if code := remote([]string{"--platform", f.srv.URL, "--code", goodCode}, &out, &errb, env); code != 0 {
		t.Fatalf("exit %d: %s", code, errb.String())
	}
	if !strings.Contains(out.String(), "stays installed") {
		t.Fatalf("output: %s", out.String())
	}
	return perm, f, sys, &now, audits
}

func TestRunInstallsThePermanentAgent(t *testing.T) {
	perm, f, sys, _, audits := installed(t)
	p := perm.Paths
	for path, mode := range map[string]os.FileMode{p.Key(): 0o600, p.Config(): 0o600, p.ConfDir(): 0o700, p.Outbox().Dir: 0o700, p.Binary(): 0o755} {
		info, err := os.Stat(path)
		if err != nil || info.Mode().Perm() != mode {
			t.Errorf("%s: %v %v", path, info, err)
		}
	}
	if *audits != 1 || f.audits != 1 {
		t.Fatalf("first audit: ran %d, received %d", *audits, f.audits)
	}
	if items, _ := p.Outbox().List(); len(items) != 0 {
		t.Fatal("sent audit left in the outbox")
	}
	if strings.Join(sys.calls, ";") != "daemon-reload;enable infra-audit-agent.timer;start infra-audit-agent.timer" {
		t.Fatalf("systemctl: %v", sys.calls)
	}
	cfg, _, err := p.LoadConfig()
	if err != nil || cfg.KeyID != "srv-1-aa" || cfg.Schedule != permanent.DefaultSchedule {
		t.Fatalf("config %+v %v", cfg, err)
	}
}

func TestRunRefusesPermanentWithoutRoot(t *testing.T) {
	f := newPlatform(t)
	defer f.srv.Close()
	now := time.Now()
	perm, _, _ := testPerm(t, f, &now)
	env := remoteEnv{Audit: func(a []string, o, e io.Writer) int { return perm.Audit(context.Background(), a, o, e) }, Client: f.client, Getenv: func(string) string { return "" }, Perm: perm, IsRoot: func() bool { return false }}
	var out, errb bytes.Buffer
	if code := remote([]string{"--platform", f.srv.URL, "--code", goodCode}, &out, &errb, env); code != 2 || perm.Paths.Installed() {
		t.Fatalf("exit %d installed %v", code, perm.Paths.Installed())
	}
}

func TestTickBeatsThenAuditsAtNight(t *testing.T) {
	perm, f, _, now, audits := installed(t)
	var out, errb bytes.Buffer
	*now = now.Add(5 * time.Minute)
	tick(&out, &errb, perm)
	if len(f.beats) != 0 {
		t.Fatal("heartbeat before its interval")
	}
	*now = now.Add(10 * time.Minute)
	tick(&out, &errb, perm)
	if len(f.beats) != 1 || f.beats[0]["version"] == nil || f.beats[0]["next_full"] == nil {
		t.Fatalf("beats %v", f.beats)
	}
	if *audits != 1 {
		t.Fatal("audit in the afternoon")
	}
	*now = time.Date(2026, 12, 11, 5, 1, 0, 0, time.Local) // after the window: always due
	tick(&out, &errb, perm)
	if *audits != 2 || f.audits != 2 {
		t.Fatalf("night audit: ran %d, received %d (%s)", *audits, f.audits, errb.String())
	}
	*now = now.Add(15 * time.Minute)
	tick(&out, &errb, perm)
	if *audits != 2 {
		t.Fatal("audit twice a night")
	}
}

func TestTickFollowsOrdersAndNewRhythm(t *testing.T) {
	perm, f, _, now, audits := installed(t)
	f.answer = `{"orders":{"audit":true,"deep":true},"schedule":{"full":"weekly","day":3,"from":1,"to":4,"deep":"manual","beat":5}}`
	*now = now.Add(20 * time.Minute)
	var out, errb bytes.Buffer
	tick(&out, &errb, perm)
	if *audits != 2 || f.audits != 2 {
		t.Fatalf("ordered audit: %d %d", *audits, f.audits)
	}
	cfg, _, _ := perm.Paths.LoadConfig()
	if cfg.Schedule.Full != "weekly" || cfg.Schedule.Beat != 5 {
		t.Fatalf("rhythm %+v", cfg.Schedule)
	}
	// A broken rhythm is ignored, the agent keeps the last good one.
	f.answer = `{"orders":{},"schedule":{"full":"hourly","beat":1}}`
	*now = now.Add(6 * time.Minute)
	tick(&out, &errb, perm)
	if cfg, _, _ = perm.Paths.LoadConfig(); cfg.Schedule.Full != "weekly" {
		t.Fatal("bad rhythm saved")
	}
}

func TestTickKeepsAuditsWhileThePlatformIsDown(t *testing.T) {
	perm, f, _, now, _ := installed(t)
	f.beatCode, f.auditCode, f.beatBody = 503, 503, `{"error":"down"}`
	var out, errb bytes.Buffer
	*now = time.Date(2026, 12, 11, 5, 1, 0, 0, time.Local)
	tick(&out, &errb, perm)
	if items, _ := perm.Paths.Outbox().List(); len(items) != 1 {
		t.Fatalf("outbox %v (%s)", items, errb.String())
	}
	// Back up: the waiting audit is sent once, then removed.
	f.beatCode, f.auditCode, f.beatBody = 200, 201, ""
	*now = now.Add(15 * time.Minute)
	tick(&out, &errb, perm)
	if items, _ := perm.Paths.Outbox().List(); len(items) != 0 || f.audits != 2 {
		t.Fatalf("outbox %v, received %d", items, f.audits)
	}
}

func TestTickRemovesTheAgentWhenRevoked(t *testing.T) {
	perm, f, sys, now, _ := installed(t)
	f.beatCode, f.beatBody = 401, `{"error":"bad signature","revoked":true}`
	*now = now.Add(20 * time.Minute)
	var out, errb bytes.Buffer
	if code := tick(&out, &errb, perm); code != 0 || perm.Paths.Installed() {
		t.Fatalf("exit %d, installed %v: %s", code, perm.Paths.Installed(), errb.String())
	}
	for _, path := range []string{perm.Paths.Key(), perm.Paths.Binary(), perm.Paths.Unit(permanent.TimerName), perm.Paths.StateDir()} {
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Errorf("%s left", path)
		}
	}
	for _, c := range sys.calls {
		if c == "stop infra-audit-agent.service" {
			t.Fatal("the service stopped itself")
		}
	}
}

func TestTickIgnoresAPlainRefusal(t *testing.T) {
	perm, f, _, now, _ := installed(t)
	f.beatCode, f.beatBody = 401, `{"error":"signature too old"}`
	*now = now.Add(20 * time.Minute)
	var out, errb bytes.Buffer
	tick(&out, &errb, perm)
	if !perm.Paths.Installed() {
		t.Fatal("removed without an explicit revocation")
	}
}

func TestUninstallByHand(t *testing.T) {
	perm, f, sys, _, _ := installed(t)
	f.answer = `{"orders":{"uninstall":true}}`
	var out, errb bytes.Buffer
	if code := uninstall(&out, &errb, perm); code != 0 || perm.Paths.Installed() || f.goodbyes != 1 {
		t.Fatalf("exit %d installed %v goodbyes %d", code, perm.Paths.Installed(), f.goodbyes)
	}
	if !strings.Contains(strings.Join(sys.calls, ";"), "stop infra-audit-agent.service") {
		t.Fatalf("calls %v", sys.calls)
	}
	// Offline: still removed.
	perm2, f2, _, _, _ := installed(t)
	f2.srv.Close()
	if code := uninstall(&out, &errb, perm2); code != 0 || perm2.Paths.Installed() {
		t.Fatal("offline removal failed")
	}
}

func TestTickRemovesOnOrder(t *testing.T) {
	perm, f, _, now, _ := installed(t)
	f.answer = `{"orders":{"uninstall":true}}`
	*now = now.Add(20 * time.Minute)
	var out, errb bytes.Buffer
	if code := tick(&out, &errb, perm); code != 0 || perm.Paths.Installed() || f.goodbyes != 1 {
		t.Fatalf("exit %d installed %v", code, perm.Paths.Installed())
	}
}

func TestFlushKeepsAuditsOnAPassingRefusal(t *testing.T) {
	perm, f, _, now, _ := installed(t)
	f.auditCode = 403 // firewall in front of the platform, for instance
	*now = time.Date(2026, 12, 11, 5, 1, 0, 0, time.Local)
	var out, errb bytes.Buffer
	tick(&out, &errb, perm)
	if items, _ := perm.Paths.Outbox().List(); len(items) != 1 {
		t.Fatalf("audit dropped on 403: %v", items)
	}
	f.auditCode = 422 // the audit itself is refused: it would be refused again
	*now = now.Add(15 * time.Minute)
	tick(&out, &errb, perm)
	if items, _ := perm.Paths.Outbox().List(); len(items) != 0 {
		t.Fatalf("refused audit kept: %v", items)
	}
}

func TestAKilledAuditIsNotStartedAgainAtEveryPass(t *testing.T) {
	perm, _, _, now, audits := installed(t)
	perm.Audit = func(_ context.Context, args []string, _, _ io.Writer) int {
		*audits++
		st := perm.Paths.LoadState()
		if st.Pending || !st.LastFull.Equal(*now) {
			t.Error("state not saved before the audit")
		}
		return 4 // stopped
	}
	*now = time.Date(2026, 12, 11, 5, 1, 0, 0, time.Local)
	var out, errb bytes.Buffer
	tick(&out, &errb, perm)
	*now = now.Add(5 * time.Minute)
	tick(&out, &errb, perm)
	if *audits != 2 { // the first audit at installation, then one at night
		t.Fatalf("audits %d", *audits)
	}
}

func TestTickUpdatesOnlyToANewerRelease(t *testing.T) {
	perm, f, _, now, _ := installed(t)
	var asked []string
	perm.Update = func(_ context.Context, version, current, dest string) error {
		asked = append(asked, version)
		return nil
	}
	old := buildinfo.Version
	buildinfo.Version = "1.6.0"
	defer func() { buildinfo.Version = old }()
	for _, v := range []string{"1.5.0", "1.6.0", "1.6.0; rm -rf /", "1.7.0"} {
		f.answer = `{"orders":{},"update":"` + strings.ReplaceAll(v, `"`, "") + `"}`
		*now = now.Add(15 * time.Minute)
		var out, errb bytes.Buffer
		tick(&out, &errb, perm)
	}
	if strings.Join(asked, ",") != "1.7.0" {
		t.Fatalf("asked %v", asked)
	}
}

func TestAFailedUpdateWaitsBeforeTheNextTry(t *testing.T) {
	perm, f, _, now, _ := installed(t)
	tries := 0
	perm.Update = func(context.Context, string, string, string) error {
		tries++
		return errors.New("bad signature")
	}
	old := buildinfo.Version
	buildinfo.Version = "1.6.0"
	defer func() { buildinfo.Version = old }()
	f.answer = `{"orders":{},"update":"1.7.0"}`
	for i := 0; i < 4; i++ { // one hour of heartbeats
		*now = now.Add(15 * time.Minute)
		var out, errb bytes.Buffer
		tick(&out, &errb, perm)
	}
	if tries != 1 {
		t.Fatalf("%d tries within the hour", tries)
	}
	*now = now.Add(15 * time.Minute)
	var out, errb bytes.Buffer
	tick(&out, &errb, perm)
	if tries != 2 {
		t.Fatalf("%d tries after the hour", tries)
	}
}

func TestFlushDropsAnAuditTooLargeAndSendsTheNext(t *testing.T) {
	perm, f, _, now, _ := installed(t)
	big := make([]byte, upload.MaxBody+1<<20)
	if _, err := rand.Read(big); err != nil {
		t.Fatal(err)
	}
	box := perm.Paths.Outbox()
	for i, doc := range [][]byte{big, []byte(`{"ok":true}`)} {
		if _, err := box.Put(doc, now.Add(time.Duration(i)*time.Minute), false); err != nil {
			t.Fatal(err)
		}
	}
	sent := f.audits
	var out, errb bytes.Buffer
	*now = now.Add(16 * time.Minute)
	tick(&out, &errb, perm)
	if items, _ := box.List(); len(items) != 0 || f.audits != sent+1 {
		t.Fatalf("waiting %v, sent %d: %s", items, f.audits-sent, errb.String())
	}
}

func TestOrdersAreHeardDuringALongAudit(t *testing.T) {
	for name, c := range map[string]struct {
		answer, body string
		code         int
		removed      bool
	}{
		"nothing new": {`{"orders":{}}`, "", 200, false},
		"uninstall":   {`{"orders":{"uninstall":true}}`, "", 200, true},
		"revoked":     {"", `{"error":"x","revoked":true}`, 401, true},
	} {
		t.Run(name, func(t *testing.T) {
			perm, f, _, now, _ := installed(t)
			perm.BeatEvery = 5 * time.Millisecond
			f.answer = `{"orders":{"audit":true,"deep":true}}`
			stopped := false
			perm.Audit = func(ctx context.Context, args []string, _, _ io.Writer) int {
				f.mu.Lock()
				first := len(f.beats)
				f.answer, f.beatBody, f.beatCode = c.answer, c.body, c.code
				f.mu.Unlock()
				for range 400 {
					select {
					case <-ctx.Done():
						stopped = true
						return 1
					case <-time.After(5 * time.Millisecond):
					}
					f.mu.Lock()
					n := len(f.beats)
					f.mu.Unlock()
					if !c.removed && n >= first+2 {
						break
					}
				}
				_ = os.WriteFile(args[1], []byte(`{"x":1}`), 0o600)
				return 0
			}
			*now = now.Add(time.Hour)
			var out, errb bytes.Buffer
			tick(&out, &errb, perm)
			_, err := os.Stat(perm.Paths.Binary())
			if gone := errors.Is(err, os.ErrNotExist); gone != c.removed || stopped != c.removed {
				t.Fatalf("removed %v, audit stopped %v: %s %s", gone, stopped, out.String(), errb.String())
			}
			if !c.removed && f.audits != 2 { // the first one was sent by the installation
				t.Errorf("%d audits sent", f.audits)
			}
		})
	}
}

func TestAFailedDeepAuditLeavesTheNextTurnToAnOrdinaryOne(t *testing.T) {
	perm, _, _, now, _ := installed(t)
	var kinds []bool
	fail := true
	perm.Audit = func(_ context.Context, args []string, _, _ io.Writer) int {
		deep := len(args) > 2
		kinds = append(kinds, deep)
		if deep && fail {
			return 4
		}
		return map[bool]int{true: 0, false: 1}[os.WriteFile(args[1], []byte(`{"x":1}`), 0o600) == nil]
	}
	*now = now.AddDate(0, 0, 8)
	for range 4 {
		tick(io.Discard, io.Discard, perm)
		*now = now.AddDate(0, 0, 1)
	}
	fail = false
	for range 2 {
		tick(io.Discard, io.Discard, perm)
		*now = now.AddDate(0, 0, 1)
	}
	if fmt.Sprint(kinds) != "[true false true false true false]" {
		t.Fatalf("deep: %v", kinds)
	}
}

func TestTheTimerRunsBeforeTheFirstAudit(t *testing.T) {
	f := newPlatform(t)
	defer f.srv.Close()
	now := time.Date(2026, 12, 10, 15, 0, 0, 0, time.Local)
	perm, sys, _ := testPerm(t, f, &now)
	started := false
	perm.Audit = func(context.Context, []string, io.Writer, io.Writer) int {
		started = strings.Contains(strings.Join(sys.calls, ";"), "start infra-audit-agent.timer")
		return 4
	}
	self := filepath.Join(t.TempDir(), "infra-audit-agent")
	if err := os.WriteFile(self, []byte("bin"), 0o700); err != nil {
		t.Fatal(err)
	}
	env := remoteEnv{Self: self, TempDir: t.TempDir(), Client: f.client, Getenv: func(string) string { return "" }, Perm: perm, IsRoot: func() bool { return true }}
	remote([]string{"--platform", f.srv.URL, "--code", goodCode}, io.Discard, io.Discard, env)
	if !started {
		t.Fatal("an audit killed here would leave the agent silent")
	}
}
