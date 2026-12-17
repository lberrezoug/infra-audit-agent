// Package collect runs the collectors and assembles the audit document.
package collect

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"time"

	"agent/internal/buildinfo"
	"agent/internal/probe"
	"agent/internal/procmem"
	"agent/internal/report"
	"agent/internal/runner"
)

// GlobalTimeout bounds a whole audit.
const GlobalTimeout = 15 * time.Minute

// Env describes what is installed on the server.
type Env struct {
	HasPlesk, HasMariaDB, HasPostfix, IsDebianLike bool
}

// Deps gives collectors their only ways to look at the server.
type Deps struct {
	Run   runner.Runner
	FS    fs.FS // rooted at "/"
	Probe probe.Prober
	Deep  bool
	// Procs observes /proc during the whole audit (nil: one observation).
	Procs *procmem.Background
	// Progress is told when each collector starts and ends (nil: silent).
	Progress func(step, total int, name string, done bool, status report.Status, took time.Duration)
}

// Collector gathers one family of facts.
type Collector interface {
	Name() string
	Applies(Env) bool
	Collect(ctx context.Context, d Deps) (map[string]any, error)
}

// PartialError is returned by a collector whose facts are valid but
// incomplete: the facts that could not be read are left out (unknown, never
// a false, a zero or an empty list), the section stays "ok" and the notes
// say what is missing. Notes are fixed texts: never data read on the server.
type PartialError struct{ Notes []string }

func (e *PartialError) Error() string { return "partial: " + fmt.Sprint(e.Notes) }

// Partial returns a PartialError with the notes, or nil when there is none.
func Partial(notes ...string) error {
	if len(notes) == 0 {
		return nil
	}
	return &PartialError{Notes: notes}
}

// Detect looks for the main components through the file system.
func Detect(fsys fs.FS) Env {
	has := func(paths ...string) bool {
		for _, p := range paths {
			if _, err := fs.Stat(fsys, p); err == nil {
				return true
			}
		}
		return false
	}
	return Env{
		HasPlesk:     has("usr/sbin/plesk"),
		HasMariaDB:   has("usr/sbin/mariadbd", "usr/sbin/mysqld"),
		HasPostfix:   has("usr/sbin/postfix"),
		IsDebianLike: has("etc/debian_version"),
	}
}

// Run executes every collector; none can stop the others.
func Run(ctx context.Context, d Deps, cs []Collector, env Env) report.Document {
	ctx, cancel := context.WithTimeout(ctx, GlobalTimeout)
	defer cancel()
	doc := report.Document{
		SchemaVersion: report.SchemaVersion,
		AgentVersion:  buildinfo.Version,
		GeneratedAt:   time.Now().UTC().Truncate(time.Second),
		Mode:          "audit",
		Sections:      map[string]report.Section{},
	}
	for i, c := range cs {
		start := time.Now()
		if d.Progress != nil {
			d.Progress(i+1, len(cs), c.Name(), false, "", 0)
		}
		doc.Sections[c.Name()] = runOne(ctx, d, c, env)
		if d.Progress != nil {
			d.Progress(i+1, len(cs), c.Name(), true, doc.Sections[c.Name()].Status, time.Since(start))
		}
	}
	return doc
}

func runOne(ctx context.Context, d Deps, c Collector, env Env) (sec report.Section) {
	if !c.Applies(env) {
		return report.Section{Status: report.StatusNotApplicable, Facts: map[string]any{}}
	}
	start := time.Now()
	defer func() {
		if r := recover(); r != nil {
			sec = report.Section{Status: report.StatusUnknown, Facts: map[string]any{}, Notes: []string{fmt.Sprintf("collector failed: %v", r)}}
		}
		sec.DurationMs = time.Since(start).Milliseconds()
	}()
	facts, err := c.Collect(ctx, d)
	if facts == nil {
		facts = map[string]any{}
	}
	var partial *PartialError
	if errors.As(err, &partial) {
		return report.Section{Status: report.StatusOK, Facts: facts, Notes: partial.Notes}
	}
	if err != nil {
		return report.Section{Status: report.StatusUnknown, Facts: facts, Notes: []string{err.Error()}}
	}
	return report.Section{Status: report.StatusOK, Facts: facts}
}
