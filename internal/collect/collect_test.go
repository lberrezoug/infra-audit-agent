package collect

import (
	"context"
	"errors"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"agent/internal/inventory"
	"agent/internal/report"
	"agent/internal/runner"
)

type stub struct {
	name    string
	applies bool
	facts   map[string]any
	err     error
	panics  bool
}

func (s stub) Name() string     { return s.name }
func (s stub) Applies(Env) bool { return s.applies }
func (s stub) Collect(context.Context, Deps) (map[string]any, error) {
	if s.panics {
		panic("boom")
	}
	return s.facts, s.err
}

func run(cs ...Collector) report.Document {
	return Run(context.Background(), Deps{Run: runner.NewFake(nil), FS: fstest.MapFS{}}, cs, Env{})
}

func TestOkSectionKeepsFacts(t *testing.T) {
	d := run(stub{name: "a", applies: true, facts: map[string]any{"x": 1}})
	if s := d.Sections["a"]; s.Status != report.StatusOK || s.Facts["x"] != 1 {
		t.Fatalf("got %+v", s)
	}
}

func TestPanicBecomesUnknown(t *testing.T) {
	d := run(stub{name: "a", applies: true, panics: true}, stub{name: "b", applies: true, facts: map[string]any{}})
	if d.Sections["a"].Status != report.StatusUnknown || len(d.Sections["a"].Notes) == 0 {
		t.Fatalf("got %+v", d.Sections["a"])
	}
	if d.Sections["b"].Status != report.StatusOK {
		t.Fatal("a panic must not stop the other collectors")
	}
}

func TestErrorBecomesUnknown(t *testing.T) {
	d := run(stub{name: "a", applies: true, err: errors.New("unexpected output")})
	if s := d.Sections["a"]; s.Status != report.StatusUnknown || s.Notes[0] != "unexpected output" {
		t.Fatalf("got %+v", s)
	}
}

func TestNotApplicable(t *testing.T) {
	d := run(stub{name: "a", applies: false})
	if d.Sections["a"].Status != report.StatusNotApplicable {
		t.Fatalf("got %+v", d.Sections["a"])
	}
}

func TestDocumentHeader(t *testing.T) {
	d := run()
	if d.SchemaVersion != report.SchemaVersion || d.Mode != "audit" || d.GeneratedAt.IsZero() {
		t.Fatalf("got %+v", d)
	}
}

func TestDetectFromFiles(t *testing.T) {
	fs := fstest.MapFS{"usr/sbin/plesk": {}, "etc/debian_version": {}, "usr/sbin/postfix": {}}
	env := Detect(fs)
	if !env.HasPlesk || !env.IsDebianLike || !env.HasPostfix || env.HasMariaDB {
		t.Fatalf("got %+v", env)
	}
}

func TestPartialSectionStaysOKWithNotes(t *testing.T) {
	d := run(stub{name: "a", applies: true, facts: map[string]any{"x": 1}, err: Partial("y could not be read", "z could not be read")})
	s := d.Sections["a"]
	if s.Status != report.StatusOK || s.Facts["x"] != 1 || len(s.Notes) != 2 || s.Notes[0] != "y could not be read" {
		t.Fatalf("got %+v", s)
	}
}

func TestPartialWithoutNotesIsNil(t *testing.T) {
	if err := Partial(); err != nil {
		t.Fatalf("got %v", err)
	}
}

func TestRunModulesRecordsInventoryAndSkipsModules(t *testing.T) {
	inv := inventory.Inventory{Managers: []string{}, Services: []string{"postfix"}, OS: inventory.OS{Family: inventory.FamilyRHEL}}
	always := func(inventory.Inventory) (bool, string) { return true, "" }
	needsPlesk := func(i inventory.Inventory) (bool, string) {
		return i.Has("plesk"), "read through Plesk, which is not installed"
	}
	mods := []Module{
		{Name: "system", Collectors: []Collector{stub{name: "system", applies: true, facts: map[string]any{"a": 1}}}, Applies: always},
		{Name: "plesk", Collectors: []Collector{stub{name: "plesk", applies: true, facts: map[string]any{"b": 2}}}, Applies: needsPlesk},
	}
	doc := RunModules(context.Background(), Deps{}, mods, inv)

	if doc.Inventory == nil || doc.Inventory.OS.Family != inventory.FamilyRHEL {
		t.Fatalf("inventory = %+v", doc.Inventory)
	}
	if doc.Sections["system"].Status != report.StatusOK || doc.Sections["plesk"].Status != report.StatusNotApplicable || len(doc.Sections["plesk"].Facts) != 0 {
		t.Errorf("sections = %+v", doc.Sections)
	}
	if len(doc.Modules) != 2 || doc.Modules[1].Status != report.StatusNotApplicable || doc.Modules[1].Reason == "" || doc.Modules[1].Sections[0] != "plesk" || doc.Modules[0].Reason != "" {
		t.Errorf("modules = %+v", doc.Modules)
	}
	if env := EnvFrom(inventory.Inventory{Managers: []string{"plesk"}, Services: []string{"mariadb"}, OS: inventory.OS{Family: inventory.FamilyDebian}}); env != (Env{HasPlesk: true, HasMariaDB: true, IsDebianLike: true}) {
		t.Errorf("env = %+v", env)
	}
}

type lateStub struct{ stub }

func (lateStub) Late() bool { return true }

func TestLateCollectorsRunLast(t *testing.T) {
	var order []string
	d := Deps{Run: runner.NewFake(nil), FS: fstest.MapFS{}, Progress: func(_, _ int, name string, done bool, _ report.Status, _ time.Duration) {
		if !done {
			order = append(order, name)
		}
	}}
	Run(context.Background(), d, []Collector{lateStub{stub{name: "integrity", applies: true}}, stub{name: "web", applies: true}, stub{name: "exposure", applies: true}}, Env{})
	if got := strings.Join(order, ","); got != "web,exposure,integrity" {
		t.Fatalf("order %s", got)
	}
}

// stuck ignores its context, like a read blocked in the kernel.
type stuck struct {
	stub
	until chan struct{}
}

func (s stuck) Collect(context.Context, Deps) (map[string]any, error) {
	<-s.until
	return map[string]any{"late": true}, nil
}

func TestACollectorThatNeverEndsCostsOnlyItsSection(t *testing.T) {
	defer func(a, b time.Duration) { collectorTimeout, stopGrace = a, b }(collectorTimeout, stopGrace)
	collectorTimeout, stopGrace = 20*time.Millisecond, 20*time.Millisecond
	s := stuck{stub{name: "a", applies: true}, make(chan struct{})}
	defer close(s.until)
	d := run(s, stub{name: "b", applies: true, facts: map[string]any{"x": 1}})
	if a := d.Sections["a"]; a.Status != report.StatusUnknown || len(a.Notes) != 1 || len(a.Facts) != 0 {
		t.Errorf("a = %+v", a)
	}
	if d.Sections["b"].Status != report.StatusOK {
		t.Errorf("b = %+v", d.Sections["b"])
	}
}

func TestAStuckCollectorDoesNotTakeTheDayOfADeepAudit(t *testing.T) {
	defer func(a, b time.Duration) { collectorTimeout, stopGrace = a, b }(collectorTimeout, stopGrace)
	collectorTimeout, stopGrace = 20*time.Millisecond, 20*time.Millisecond
	s := stuck{stub{name: "a", applies: true}, make(chan struct{})}
	defer close(s.until)
	slow := lateSlow{stub{name: "integrity", applies: true}}
	d := Run(context.Background(), Deps{Deep: true, Run: runner.NewFake(nil), FS: fstest.MapFS{}}, []Collector{s, slow}, Env{})
	if d.Sections["a"].Status != report.StatusUnknown || d.Sections["integrity"].Status != report.StatusOK {
		t.Fatalf("%+v", d.Sections)
	}
}

// lateSlow needs more than the time of an ordinary collector.
type lateSlow struct{ stub }

func (lateSlow) Late() bool { return true }

func (lateSlow) Collect(ctx context.Context, _ Deps) (map[string]any, error) {
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-time.After(100 * time.Millisecond):
		return map[string]any{}, nil
	}
}

func TestTheEndOfTheAuditIsBoundedForAllTogether(t *testing.T) {
	defer func(a time.Duration) { lastGrace = a }(lastGrace)
	lastGrace = 50 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	until := make(chan struct{})
	defer close(until)
	var cs []Collector
	for _, n := range []string{"a", "b", "c"} {
		cs = append(cs, stuck{stub{name: n, applies: true}, until})
	}
	start := time.Now()
	d := Run(ctx, Deps{Run: runner.NewFake(nil), FS: fstest.MapFS{}}, cs, Env{})
	if len(d.Sections) != 3 || time.Since(start) > 5*time.Second {
		t.Fatalf("%d sections in %s", len(d.Sections), time.Since(start))
	}
}
