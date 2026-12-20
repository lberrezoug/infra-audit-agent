package runner

import (
	"context"
	"errors"
	"regexp"
	"strings"
	"testing"
	"time"
)

func testRunner() Runner {
	return New([]Spec{
		{ID: "echo", Path: "/bin/echo", Args: []string{"hello"}, ExtraPattern: regexp.MustCompile(`^[a-z.-]+$`)},
		{ID: "echo-raw", Path: "/bin/echo", Args: []string{"$(id)", "`id`"}},
		{ID: "sleep", Path: "/bin/sleep", Args: []string{"5"}, Timeout: 200 * time.Millisecond},
		{ID: "yes", Path: "/usr/bin/yes", Timeout: 5 * time.Second},
		{ID: "missing", Path: "/nonexistent/bin"},
		{ID: "false", Path: "/bin/false"},
	})
}

func TestUnknownIDIsRefused(t *testing.T) {
	_, err := testRunner().Run(context.Background(), "rm")
	if !errors.Is(err, ErrNotAllowed) {
		t.Fatalf("want ErrNotAllowed, got %v", err)
	}
}

func TestExtraArgMustMatchPattern(t *testing.T) {
	r := testRunner()
	for _, bad := range []string{"-o", "a;b", "a b", ""} {
		if _, err := r.Run(context.Background(), "echo", bad); !errors.Is(err, ErrNotAllowed) {
			t.Errorf("extra %q: want ErrNotAllowed, got %v", bad, err)
		}
	}
	if _, err := r.Run(context.Background(), "echo-raw", "x"); !errors.Is(err, ErrNotAllowed) {
		t.Errorf("spec without pattern must refuse extras, got %v", err)
	}
	res, err := r.Run(context.Background(), "echo", "lab-wp.test")
	if err != nil || strings.TrimSpace(string(res.Stdout)) != "hello lab-wp.test" {
		t.Fatalf("valid extra: %q %v", res.Stdout, err)
	}
}

func TestTimeoutKillsProcess(t *testing.T) {
	start := time.Now()
	_, err := testRunner().Run(context.Background(), "sleep")
	if !errors.Is(err, ErrTimeout) {
		t.Fatalf("want ErrTimeout, got %v", err)
	}
	if time.Since(start) > time.Second {
		t.Fatalf("took %v", time.Since(start))
	}
}

func TestOutputIsCapped(t *testing.T) {
	res, err := testRunner().Run(context.Background(), "yes")
	if err != nil {
		t.Fatalf("unexpected error %v", err)
	}
	if !res.Truncated || len(res.Stdout) > MaxOutput {
		t.Fatalf("truncated=%v len=%d", res.Truncated, len(res.Stdout))
	}
}

func TestMissingBinaryIsNotFound(t *testing.T) {
	if _, err := testRunner().Run(context.Background(), "missing"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("want ErrNotFound, got %v", err)
	}
}

func TestNonZeroExitIsReported(t *testing.T) {
	res, err := testRunner().Run(context.Background(), "false")
	if err != nil || res.ExitCode != 1 {
		t.Fatalf("exit=%d err=%v", res.ExitCode, err)
	}
}

func TestNoShellExpansion(t *testing.T) {
	res, _ := testRunner().Run(context.Background(), "echo-raw")
	if got := strings.TrimSpace(string(res.Stdout)); got != "$(id) `id`" {
		t.Fatalf("got %q", got)
	}
}

func TestFakeReturnsRecordedOutput(t *testing.T) {
	f := NewFake(map[string]Result{"echo lab-wp.test": {Stdout: []byte("x")}})
	res, err := f.Run(context.Background(), "echo", "lab-wp.test")
	if err != nil || string(res.Stdout) != "x" {
		t.Fatalf("got %q %v", res.Stdout, err)
	}
	if _, err := f.Run(context.Background(), "other"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unrecorded command: want ErrNotFound, got %v", err)
	}
}

func TestPlaceholdersAreFilledInOrder(t *testing.T) {
	r := New([]Spec{{ID: "p", Path: "/bin/echo", Args: []string{"a", "{}", "--", "{}"}, ExtraPattern: regexp.MustCompile(`^[0-9]+$`)}})
	res, err := r.Run(context.Background(), "p", "1", "2")
	if err != nil || strings.TrimSpace(string(res.Stdout)) != "a 1 -- 2" {
		t.Fatalf("got %q %v", res.Stdout, err)
	}
	if _, err := r.Run(context.Background(), "p", "1"); !errors.Is(err, ErrNotAllowed) {
		t.Fatalf("missing placeholder value: want ErrNotAllowed, got %v", err)
	}
}

func TestFixedStdinIsSent(t *testing.T) {
	r := New([]Spec{{ID: "cat", Path: "/bin/cat", Stdin: []byte("<query/>")}})
	res, err := r.Run(context.Background(), "cat")
	if err != nil || string(res.Stdout) != "<query/>" {
		t.Fatalf("got %q %v", res.Stdout, err)
	}
}

type counting struct{ n map[string]int }

func (c *counting) Run(_ context.Context, id string, extra ...string) (Result, error) {
	c.n[id]++
	if id == "fails" {
		return Result{ExitCode: 1}, nil
	}
	return Result{Stdout: []byte(id)}, nil
}

func TestMemoAsksOnceForTheSameQuestion(t *testing.T) {
	c := &counting{n: map[string]int{}}
	m := Memo(c, "site-info", "fails")
	for i := 0; i < 3; i++ {
		_, _ = m.Run(context.Background(), "site-info", "a.test")
		_, _ = m.Run(context.Background(), "fails")
		_, _ = m.Run(context.Background(), "other")
	}
	_, _ = m.Run(context.Background(), "site-info", "b.test")
	if c.n["site-info"] != 2 || c.n["fails"] != 3 || c.n["other"] != 3 {
		t.Fatalf("%v", c.n)
	}
}

func TestResolveLooksInTheOtherBinDirectory(t *testing.T) {
	if _, ok := resolve("/usr/bin/definitely-not-here-x1"); ok {
		t.Fatal("missing program found")
	}
	if p, ok := resolve("/usr/sbin/env"); !ok || p != "/usr/bin/env" {
		t.Fatalf("%q %v", p, ok)
	}
	if _, ok := resolve("/opt/x/env"); ok {
		t.Fatal("other directories must not be searched")
	}
}
