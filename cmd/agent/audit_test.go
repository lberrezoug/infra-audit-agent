package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"agent/internal/collect"
	"agent/internal/inventory"
	"agent/internal/report"
	"agent/internal/runner"
)

type fakeCollector struct{ name string }

func (f fakeCollector) Name() string             { return f.name }
func (f fakeCollector) Applies(collect.Env) bool { return true }
func (f fakeCollector) Collect(context.Context, collect.Deps) (map[string]any, error) {
	return map[string]any{"ok": true}, nil
}

func testEnv() auditEnv {
	return auditEnv{
		Run:        runner.NewFake(nil),
		FS:         fstest.MapFS{},
		Collectors: []collect.Collector{fakeCollector{"one"}, fakeCollector{"two"}},
	}
}

func TestAuditWritesFileMode0600(t *testing.T) {
	out := filepath.Join(t.TempDir(), "audit.json")
	var so, se bytes.Buffer
	if code := audit([]string{"--out", out}, &so, &se, testEnv()); code != 0 {
		t.Fatalf("exit %d: %s", code, se.String())
	}
	st, err := os.Stat(out)
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v err %v", st, err)
	}
	var doc map[string]any
	b, _ := os.ReadFile(out)
	if err := json.Unmarshal(b, &doc); err != nil || doc["schema_version"] != report.SchemaVersion {
		t.Fatalf("bad document: %s", b)
	}
}

func TestAuditRefusesExistingFile(t *testing.T) {
	out := filepath.Join(t.TempDir(), "audit.json")
	_ = os.WriteFile(out, []byte("keep"), 0o600)
	var so, se bytes.Buffer
	if code := audit([]string{"--out", out}, &so, &se, testEnv()); code == 0 {
		t.Fatal("must refuse an existing file")
	}
	if b, _ := os.ReadFile(out); string(b) != "keep" {
		t.Fatal("existing file was changed")
	}
}

func TestAuditRequiresOut(t *testing.T) {
	var so, se bytes.Buffer
	if code := audit(nil, &so, &se, testEnv()); code != 2 {
		t.Fatalf("exit %d", code)
	}
}

func TestAuditOnlyRunsSelectedCollectors(t *testing.T) {
	out := filepath.Join(t.TempDir(), "audit.json")
	var so, se bytes.Buffer
	audit([]string{"--out", out, "--only", "two"}, &so, &se, testEnv())
	var doc struct{ Sections map[string]any }
	b, _ := os.ReadFile(out)
	_ = json.Unmarshal(b, &doc)
	if _, ok := doc.Sections["one"]; ok || doc.Sections["two"] == nil {
		t.Fatalf("got %v", doc.Sections)
	}
}

type leakyCollector struct{}

func (leakyCollector) Name() string             { return "leaky" }
func (leakyCollector) Applies(collect.Env) bool { return true }
func (leakyCollector) Collect(context.Context, collect.Deps) (map[string]any, error) {
	return map[string]any{"owner": "someone@example.com"}, nil
}

// One value chosen by a hosted site never costs the audit of the server.
func TestAuditHidesARefusedValueAndKeepsTheRest(t *testing.T) {
	out := filepath.Join(t.TempDir(), "audit.json")
	env := testEnv()
	env.Collectors = append(env.Collectors, leakyCollector{})
	var so, se bytes.Buffer
	if code := audit([]string{"--out", out}, &so, &se, env); code != 0 {
		t.Fatalf("exit %d: %s", code, se.String())
	}
	b, _ := os.ReadFile(out)
	var doc report.Document
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	if s := doc.Sections["leaky"]; s.Facts["owner"] != "(hidden)" || len(s.Notes) != 1 || doc.Sections["one"].Facts["ok"] != true {
		t.Errorf("sections: %+v", doc.Sections)
	}
	if bytes.Contains(b, []byte("someone@")) {
		t.Error("the value was written")
	}
	if !bytes.Contains(se.Bytes(), []byte("sections.leaky.facts.owner")) || bytes.Contains(se.Bytes(), []byte("someone@")) {
		t.Errorf("stderr must name the path but not the value: %s", se.String())
	}
}

// What cannot be hidden is still refused.
func TestAuditRefusesToWriteTrappedDocument(t *testing.T) {
	out := filepath.Join(t.TempDir(), "audit.json")
	env := testEnv()
	env.FS = fstest.MapFS{"etc/os-release": {Data: []byte("ID=debian\nPRETTY_NAME=\"someone@example.com\"\n")}}
	env.Modules = []collect.Module{{Name: "system", Collectors: env.Collectors, Applies: func(inventory.Inventory) (bool, string) { return true, "" }}}
	var so, se bytes.Buffer
	if code := audit([]string{"--out", out}, &so, &se, env); code != 3 {
		t.Fatalf("exit %d: %s", code, se.String())
	}
	if _, err := os.Stat(out); !os.IsNotExist(err) {
		t.Fatal("output file must not exist")
	}
	if bytes.Contains(se.Bytes(), []byte("someone@")) {
		t.Fatalf("stderr must not hold the value: %s", se.String())
	}
}

type hugeCollector struct{}

func (hugeCollector) Name() string             { return "huge" }
func (hugeCollector) Applies(collect.Env) bool { return true }
func (hugeCollector) Collect(context.Context, collect.Deps) (map[string]any, error) {
	return map[string]any{"names": strings.Repeat("a", report.MaxBytes)}, nil
}

func TestAuditTooLargeKeepsTheOtherSections(t *testing.T) {
	out := filepath.Join(t.TempDir(), "audit.json")
	env := testEnv()
	env.Collectors = append(env.Collectors, hugeCollector{})
	var so, se bytes.Buffer
	if code := audit([]string{"--out", out}, &so, &se, env); code != 0 {
		t.Fatalf("exit %d: %s", code, se.String())
	}
	var doc report.Document
	b, _ := os.ReadFile(out)
	if err := json.Unmarshal(b, &doc); err != nil || len(b) > report.MaxBytes {
		t.Fatalf("%d bytes, %v", len(b), err)
	}
	if doc.Sections["huge"].Status != report.StatusUnknown || doc.Sections["one"].Status != report.StatusOK {
		t.Errorf("%+v", doc.Sections)
	}
}

type stuckCollector struct{ release chan struct{} }

func (stuckCollector) Name() string             { return "stuck" }
func (stuckCollector) Applies(collect.Env) bool { return true }
func (s stuckCollector) Collect(context.Context, collect.Deps) (map[string]any, error) {
	<-s.release // ignores its context, like a read blocked in the kernel
	return nil, nil
}

func TestAuditWatchdogStopsAHungAuditWithoutOutput(t *testing.T) {
	out := filepath.Join(t.TempDir(), "audit.json")
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	exited := make(chan int, 1)
	env := testEnv()
	env.Collectors = []collect.Collector{stuckCollector{release}}
	env.Watchdog = 50 * time.Millisecond
	env.Exit = func(code int) { exited <- code }
	var so, se bytes.Buffer
	go audit([]string{"--out", out}, &so, &se, env)
	select {
	case code := <-exited:
		if code != 4 {
			t.Errorf("exit %d, want 4", code)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("watchdog did not fire")
	}
	if _, err := os.Stat(out); !os.IsNotExist(err) {
		t.Error("output file must be removed")
	}
	if !bytes.Contains(se.Bytes(), []byte("time limit")) {
		t.Errorf("stderr: %s", se.String())
	}
}

func TestAuditOnlyWithUnknownNamesFails(t *testing.T) {
	out := filepath.Join(t.TempDir(), "audit.json")
	var so, se bytes.Buffer
	if code := audit([]string{"--out", out, "--only", "nope,other"}, &so, &se, testEnv()); code != 2 {
		t.Fatalf("exit %d", code)
	}
	if _, err := os.Stat(out); !os.IsNotExist(err) {
		t.Error("no file must be created")
	}
	if !bytes.Contains(se.Bytes(), []byte("unknown collector")) {
		t.Errorf("stderr: %s", se.String())
	}
}

type addressNameCollector struct{}

func (addressNameCollector) Name() string             { return "names" }
func (addressNameCollector) Applies(collect.Env) bool { return true }
func (addressNameCollector) Collect(context.Context, collect.Deps) (map[string]any, error) {
	return map[string]any{"domain": "site.41-223-236-18.plesk.page"}, nil
}

func TestAuditMasksAnAddressInsideASiteName(t *testing.T) {
	out := filepath.Join(t.TempDir(), "audit.json")
	env := testEnv()
	env.Collectors = append(env.Collectors, addressNameCollector{})
	var so, se bytes.Buffer
	if code := audit([]string{"--out", out}, &so, &se, env); code != 0 {
		t.Fatalf("exit %d: %s", code, se.String())
	}
	b, _ := os.ReadFile(out)
	if !bytes.Contains(b, []byte("site.x-x-x-x.plesk.page")) || bytes.Contains(b, []byte("41-223-236-18")) {
		t.Fatalf("output: %s", b)
	}
}
