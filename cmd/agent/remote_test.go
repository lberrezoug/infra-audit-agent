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
