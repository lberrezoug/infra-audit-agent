package collect

import (
	"context"
	"errors"
	"testing"
	"testing/fstest"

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
