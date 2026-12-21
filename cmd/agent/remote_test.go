package main

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"agent/internal/upload"
)

func remoteSetup(t *testing.T, sendStatus int) (remoteEnv, string, *httptest.Server) {
	t.Helper()
	dir := t.TempDir()
	self := filepath.Join(dir, "reperio-agent")
	if err := os.WriteFile(self, []byte("bin"), 0o700); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/agent/enroll" {
			_, _ = w.Write([]byte(`{"key_id":"srv-1-aa","server":"web-1","client":"ACME","deep":true}`))
			return
		}
		w.WriteHeader(sendStatus)
		_, _ = w.Write([]byte(`{"run":9,"error":"refused"}`))
	}))
	env := remoteEnv{
		Audit: func(args []string, _, _ io.Writer) int {
			if strings.Join(args[2:], " ") != "--deep" {
				t.Errorf("audit args: %v", args)
			}
			return map[bool]int{true: 0, false: 1}[os.WriteFile(args[1], []byte(`{"x":1}`), 0o600) == nil]
		},
		Getenv: func(string) string { return "" },
		Self:   self, Fallback: filepath.Join(dir, "reperio-audit.json"), TempDir: dir,
		Client: func(p string) (*upload.Client, error) {
			c, err := upload.New(p)
			if c != nil {
				c.HTTP = srv.Client()
			}
			return c, err
		},
	}
	return env, dir, srv
}

const goodCode = "ABCD-EFGH-JKMN-PQRS-TVWX-YZ23"

func TestRunSendsAndLeavesNothing(t *testing.T) {
	env, dir, srv := remoteSetup(t, 201)
	defer srv.Close()
	var out, errb bytes.Buffer
	if code := remote([]string{"--platform", srv.URL, "--code", strings.ToLower(goodCode)}, &out, &errb, env); code != 0 {
		t.Fatalf("exit %d: %s", code, errb.String())
	}
	left, _ := os.ReadDir(dir)
	if len(left) != 0 {
		t.Fatalf("left behind: %v", left)
	}
	if !strings.Contains(out.String(), "(audit 9)") || !strings.Contains(out.String(), "Nothing is left") {
		t.Fatalf("output: %s", out.String())
	}
}

func TestRunAcceptsAShortCode(t *testing.T) {
	env, _, srv := remoteSetup(t, 201)
	defer srv.Close()
	var out, errb bytes.Buffer
	if code := remote([]string{"--platform", srv.URL, "--code", "ABCD-EFGH-JKMN-PQRS"}, &out, &errb, env); code != 0 {
		t.Fatalf("exit %d: %s", code, errb.String())
	}
}

func TestRunReadsTheCodeFromTheEnvironment(t *testing.T) {
	env, _, srv := remoteSetup(t, 201)
	defer srv.Close()
	env.Getenv = func(k string) string { return map[string]string{"REPERIO_CODE": goodCode}[k] }
	var out, errb bytes.Buffer
	if code := remote([]string{"--platform", srv.URL}, &out, &errb, env); code != 0 {
		t.Fatalf("exit %d: %s", code, errb.String())
	}
}

func TestRunKeepsTheAuditWhenRefused(t *testing.T) {
	env, dir, srv := remoteSetup(t, 403)
	defer srv.Close()
	var out, errb bytes.Buffer
	if code := remote([]string{"--platform", srv.URL, "--code", goodCode}, &out, &errb, env); code != 6 {
		t.Fatalf("exit %d: %s", code, errb.String())
	}
	info, err := os.Stat(filepath.Join(dir, "reperio-audit.json"))
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("fallback: %v %v", info, err)
	}
	if _, err := os.Stat(env.Self); !os.IsNotExist(err) {
		t.Fatal("binary not removed")
	}
}

func TestRunRefusesABadCodeOrAddress(t *testing.T) {
	for _, args := range [][]string{
		{"--platform", "https://x.example", "--code", "short"},
		{"--platform", "http://x.example", "--code", goodCode},
		{"--code", goodCode},
	} {
		env, _, srv := remoteSetup(t, 201)
		var out, errb bytes.Buffer
		if code := remote(args, &out, &errb, env); code != 2 {
			t.Errorf("%v: exit %d", args, code)
		}
		srv.Close()
	}
}

func TestRunInTheBackgroundReturnsOnceEnrolled(t *testing.T) {
	env, dir, srv := remoteSetup(t, 201)
	defer srv.Close()
	env.LogPath = filepath.Join(dir, "reperio-audit.log")
	env.Detach = func(log string) (<-chan int, error) {
		if err := os.WriteFile(log, []byte("Audit started: 2026-12-21 14:00:00 (server time)\nEnrolled as web-1 (ACME).\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		return make(chan int), nil // still running
	}
	var out, errb bytes.Buffer
	if code := remote([]string{"--platform", srv.URL, "--code", goodCode}, &out, &errb, env); code != 0 {
		t.Fatalf("exit %d: %s", code, errb.String())
	}
	if !strings.Contains(out.String(), "Enrolled as web-1") || !strings.Contains(out.String(), "tail -f "+env.LogPath) {
		t.Fatalf("got %q", out.String())
	}
	if _, err := os.Stat(env.Self); err != nil {
		t.Fatal("the parent must leave the binary to the audit running")
	}
}

func TestRunInTheBackgroundReportsAnEarlyFailure(t *testing.T) {
	env, dir, srv := remoteSetup(t, 201)
	defer srv.Close()
	env.LogPath = filepath.Join(dir, "reperio-audit.log")
	env.Detach = func(log string) (<-chan int, error) {
		_ = os.WriteFile(log, []byte("enrollment failed: code already used\n"), 0o600)
		c := make(chan int, 1)
		c <- 5
		return c, nil
	}
	var out, errb bytes.Buffer
	if code := remote([]string{"--platform", srv.URL, "--code", goodCode}, &out, &errb, env); code != 5 || !strings.Contains(out.String(), "code already used") {
		t.Fatalf("exit %d: %q", code, out.String())
	}
}

func TestRunWritesStartEndAndDuration(t *testing.T) {
	env, dir, srv := remoteSetup(t, 201)
	defer srv.Close()
	env.LogPath, env.LockPath = filepath.Join(dir, "reperio-audit.log"), filepath.Join(dir, "lock")
	at := time.Date(2026, 12, 21, 14, 0, 0, 0, time.Local)
	env.Now = func() time.Time { at = at.Add(36 * time.Minute); return at }
	var out, errb bytes.Buffer
	if code := remote([]string{"--platform", srv.URL, "--code", goodCode}, &out, &errb, env); code != 0 {
		t.Fatalf("exit %d: %s", code, errb.String())
	}
	for _, want := range []string{"Audit started: 2026-12-21 14:36:00", "Audit ended: 2026-12-21 15:12:00 (server time), took 36m0s", "Only this log is left"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("missing %q in %q", want, out.String())
		}
	}
}

func TestOneAuditAtATime(t *testing.T) {
	env, dir, srv := remoteSetup(t, 201)
	defer srv.Close()
	env.LogPath, env.LockPath = filepath.Join(dir, "reperio-audit.log"), filepath.Join(dir, "lock")
	release, ok := lockRun(env.LockPath)
	if !ok {
		t.Fatal("first lock refused")
	}
	defer release()
	var out, errb bytes.Buffer
	if code := remote([]string{"--platform", srv.URL, "--code", goodCode}, &out, &errb, env); code != 7 || !strings.Contains(errb.String(), "another Reperio audit") {
		t.Fatalf("exit %d: %s", code, errb.String())
	}
}

func TestASecondRunLeavesTheRunningAuditAlone(t *testing.T) {
	env, dir, srv := remoteSetup(t, 201)
	defer srv.Close()
	env.LogPath, env.LockPath = filepath.Join(dir, "reperio-audit.log"), filepath.Join(dir, "lock")
	if err := os.WriteFile(env.LogPath, []byte("first audit\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	release, _ := lockRun(env.LockPath)
	defer release()
	env.Detach = func(string) (<-chan int, error) { t.Fatal("must not start"); return nil, nil }
	var out, errb bytes.Buffer
	if code := remote([]string{"--platform", srv.URL, "--code", goodCode}, &out, &errb, env); code != 7 {
		t.Fatalf("exit %d", code)
	}
	if b, _ := os.ReadFile(env.LogPath); string(b) != "first audit\n" {
		t.Fatal("log of the running audit replaced")
	}
	if _, err := os.Stat(env.Self); err != nil {
		t.Fatal("binary of the running audit removed")
	}
}
