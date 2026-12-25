// Package collect runs the collectors and assembles the audit document.
package collect

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"sync/atomic"
	"time"

	"agent/internal/buildinfo"
	"agent/internal/inventory"
	"agent/internal/probe"
	"agent/internal/procmem"
	"agent/internal/report"
	"agent/internal/runner"
)

// GlobalTimeout bounds a whole audit. An audit with the deep checks reads
// every file of every website, however long it takes: DeepTimeout only
// ends an agent stuck for a day, it never cuts a scan that progresses.
const (
	GlobalTimeout = 15 * time.Minute
	DeepTimeout   = 24 * time.Hour
)

// Timeout is the bound of an audit with or without the deep checks.
func Timeout(deep bool) time.Duration {
	if deep {
		return DeepTimeout
	}
	return GlobalTimeout
}

// Env describes what is installed on the server.
type Env struct {
	HasPlesk, HasMariaDB, HasPostfix, IsDebianLike bool
	// HasWeb: nginx or Apache. OtherPanel: a control panel other than Plesk,
	// which writes the settings itself (EXP-19).
	HasWeb, OtherPanel bool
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
	// Detail prints a line of progress inside a long step (nil: silent).
	// Fixed texts and counts only: never data read on the server.
	Detail func(string)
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

// Module groups the collectors of one part of the audit. Applies decides
// from the inventory; reason is a fixed text saying why it does not run.
type Module struct {
	Name       string
	Collectors []Collector
	Applies    func(inventory.Inventory) (ok bool, reason string)
}

// EnvFrom gives the collectors what the inventory found.
func EnvFrom(inv inventory.Inventory) Env {
	return Env{
		HasPlesk:     inv.Has("plesk"),
		HasMariaDB:   inv.Has("mariadb"),
		HasPostfix:   inv.Has("postfix"),
		IsDebianLike: inv.OS.Family == inventory.FamilyDebian,
		HasWeb:       inv.Has("nginx") || inv.Has("apache"),
		OtherPanel:   inv.OtherPanel(),
	}
}

// RunModules runs the modules that apply to the inventory, then records the
// inventory and the modules in the document. A module that does not apply
// still writes its sections as "not_applicable", so that the platform sees
// every section it knows.
func RunModules(ctx context.Context, d Deps, mods []Module, inv inventory.Inventory) report.Document {
	var cs []Collector
	var runs []report.Module
	for _, m := range mods {
		ok, reason := m.Applies(inv)
		r := report.Module{Name: m.Name, Status: report.StatusOK, Sections: []string{}}
		if !ok {
			r.Status, r.Reason = report.StatusNotApplicable, reason
		}
		for _, c := range m.Collectors {
			r.Sections = append(r.Sections, c.Name())
			if ok {
				cs = append(cs, c)
			} else {
				cs = append(cs, skipped{c.Name()})
			}
		}
		runs = append(runs, r)
	}
	doc := Run(ctx, d, cs, EnvFrom(inv))
	doc.Inventory, doc.Modules = &inv, runs
	return doc
}

// skipped stands for a collector of a module that does not apply.
type skipped struct{ name string }

func (s skipped) Name() string   { return s.name }
func (skipped) Applies(Env) bool { return false }
func (skipped) Collect(context.Context, Deps) (map[string]any, error) {
	return nil, nil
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
		HasMariaDB:   has("usr/sbin/mariadbd", "usr/sbin/mysqld", "usr/libexec/mariadbd", "usr/libexec/mysqld"),
		HasPostfix:   has("usr/sbin/postfix"),
		IsDebianLike: has("etc/debian_version"),
		HasWeb:       has("usr/sbin/nginx", "usr/sbin/apache2", "usr/sbin/httpd"),
	}
}

// A collector blocked in a system call ignores its context: it is left behind
// and its section is unknown, so that the audit of the server is still written.
var (
	// collectorTimeout keeps one part of an ordinary audit from taking the time
	// of all the others; the deep checks are only bounded by DeepTimeout.
	collectorTimeout = 10 * time.Minute
	// stopGrace is what a collector has to give back what it found.
	stopGrace = 10 * time.Second
	// lastGrace is the same for all the collectors together, once the time of
	// the audit is over: it ends before the watchdog of the process.
	lastGrace = time.Minute
)

const lateNote = "not enough time: this part of the audit was stopped"

// Run executes every collector; none can stop the others.
func Run(ctx context.Context, d Deps, cs []Collector, env Env) report.Document {
	ctx, cancel := context.WithTimeout(ctx, Timeout(d.Deep))
	defer cancel()
	doc := report.Document{
		SchemaVersion: report.SchemaVersion,
		AgentVersion:  buildinfo.Version,
		GeneratedAt:   time.Now().UTC().Truncate(time.Second),
		Mode:          "audit",
		Sections:      map[string]report.Section{},
	}
	// Collectors that may use all the time left (the scan of website files)
	// run last, so they never take the time of the quick ones.
	ordered := make([]Collector, 0, len(cs))
	var late []Collector
	for _, c := range cs {
		if isLate(c) {
			late = append(late, c)
			continue
		}
		ordered = append(ordered, c)
	}
	cs = append(ordered, late...)
	var over time.Time // when the last collectors are no longer waited for
	for i, c := range cs {
		start := time.Now()
		if d.Progress != nil {
			d.Progress(i+1, len(cs), c.Name(), false, "", 0)
		}
		if ctx.Err() != nil && over.IsZero() {
			over = start.Add(lastGrace)
		}
		doc.Sections[c.Name()] = runBounded(ctx, d, c, env, over)
		if d.Progress != nil {
			d.Progress(i+1, len(cs), c.Name(), true, doc.Sections[c.Name()].Status, time.Since(start))
		}
	}
	return doc
}

func isLate(c Collector) bool {
	l, ok := c.(interface{ Late() bool })
	return ok && l.Late()
}

// runBounded gives a collector its time, then leaves it behind. over is the end
// of the whole audit once its context is done (zero before).
func runBounded(ctx context.Context, d Deps, c Collector, env Env, over time.Time) report.Section {
	start := time.Now()
	stopped := report.Section{Status: report.StatusUnknown, Facts: map[string]any{}, Notes: []string{lateNote}}
	if !c.Applies(env) {
		return runOne(ctx, d, c, env)
	}
	if !over.IsZero() && !start.Before(over) {
		return stopped
	}
	limit := collectorTimeout
	if d.Deep && isLate(c) { // the scan of the files; the others do the same work in both audits
		limit = DeepTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	done := make(chan report.Section, 1) // buffered: a collector left behind can still end
	var left atomic.Bool                 // a collector left behind says nothing more
	if show := d.Detail; show != nil {
		d.Detail = func(s string) {
			if !left.Load() {
				show(s)
			}
		}
	}
	go func() { done <- runOne(ctx, d, c, env) }()
	select {
	case sec := <-done:
		return sec
	case <-ctx.Done():
	}
	wait := stopGrace
	if !over.IsZero() {
		wait = min(wait, time.Until(over))
	}
	t := time.NewTimer(wait)
	defer t.Stop()
	select {
	case sec := <-done:
		return sec
	case <-t.C:
		left.Store(true)
		stopped.DurationMs = time.Since(start).Milliseconds()
		return stopped
	}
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
