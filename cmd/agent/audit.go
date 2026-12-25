package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"

	"agent/internal/buildinfo"
	"agent/internal/collect"
	"agent/internal/inventory"
	"agent/internal/privacy"
	"agent/internal/probe"
	"agent/internal/procmem"
	"agent/internal/report"
	"agent/internal/runner"
)

// auditEnv carries what the audit command needs, so tests can replace it.
type auditEnv struct {
	Ctx        context.Context // nil: never cancelled
	Run        runner.Runner
	FS         fs.FS
	Collectors []collect.Collector // used when Modules is nil (tests)
	Modules    []collect.Module
	Probe      probe.Prober
	// Watchdog bounds the whole audit (0: collect.Timeout plus
	// watchdogMargin); Exit ends the process when it fires (nil: os.Exit).
	Watchdog time.Duration
	Exit     func(int)
}

// watchdogMargin is the time left to collectors to stop after the global
// timeout before the process is ended.
const watchdogMargin = 2 * time.Minute

// exitTimeout is the exit code when the watchdog ends a hung audit.
const exitTimeout = 4

func (e auditEnv) context() context.Context {
	if e.Ctx == nil {
		return context.Background()
	}
	return e.Ctx
}

func audit(args []string, stdout, stderr io.Writer, env auditEnv) int {
	fl := flag.NewFlagSet("audit", flag.ContinueOnError)
	fl.SetOutput(stderr)
	out := fl.String("out", "", "file to write (must not exist)")
	only := fl.String("only", "", "comma-separated collector names")
	deep := fl.Bool("deep", false, "also run slower integrity checks")
	if err := fl.Parse(args); err != nil || *out == "" {
		fmt.Fprint(stderr, usage)
		return 2
	}
	want := map[string]bool{}
	if *only != "" {
		for _, n := range strings.Split(*only, ",") {
			want[strings.TrimSpace(n)] = true
		}
	}
	cs, mods := env.Collectors, env.Modules
	if mods != nil {
		cs = nil
		for _, m := range mods {
			cs = append(cs, m.Collectors...)
		}
	}
	if len(want) > 0 {
		keep := map[string]bool{}
		var sel []collect.Collector
		for _, c := range cs {
			if want[c.Name()] {
				sel = append(sel, c)
				keep[c.Name()] = true
				delete(want, c.Name())
			}
		}
		if len(want) > 0 {
			var unknown []string
			for n := range want {
				unknown = append(unknown, n)
			}
			sort.Strings(unknown)
			fmt.Fprintf(stderr, "unknown collector: %s\n", strings.Join(unknown, ", "))
		}
		if len(sel) == 0 {
			fmt.Fprint(stderr, usage)
			return 2
		}
		cs, mods = sel, onlyCollectors(mods, keep)
	}
	// Create the file first: an existing file is never touched.
	f, err := os.OpenFile(*out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		fmt.Fprintf(stderr, "cannot create output file: %v\n", err)
		return 1
	}
	finished := startWatchdog(env, *out, *deep, stderr)
	deps := collect.Deps{Run: runner.Memo(env.Run, "domains", "site-info"), FS: env.FS, Probe: env.Probe, Deep: *deep}
	steps := progress(stdout)
	deps.Progress, deps.Detail = steps.Step, steps.Detail
	for _, c := range cs {
		if c.Name() == "web" {
			// PHP workers of quiet sites live a few seconds: watch them during the whole audit.
			deps.Procs = procmem.Start(env.FS, 5*time.Second)
			defer deps.Procs.Stop()
		}
	}
	var doc report.Document
	if mods != nil {
		inv := inventory.Take(env.context(), env.FS, env.Run)
		announce(stdout, inv, mods, buildinfo.Version)
		doc = collect.RunModules(env.context(), deps, mods, inv)
	} else {
		detected := collect.Detect(env.FS)
		announceEnv(stdout, env.FS, detected, buildinfo.Version)
		doc = collect.Run(env.context(), deps, cs, detected)
	}
	if !finished() {
		select {} // the watchdog is removing the file and ending the process
	}
	if env.context().Err() != nil {
		discard(f, *out, stderr)
		fmt.Fprintln(stderr, "audit stopped before its end; no output written")
		return 1
	}
	doc, err = privacy.MaskHosts(doc)
	var hidden []string
	if err == nil {
		doc, hidden, err = privacy.Redact(doc)
	}
	if err != nil {
		discard(f, *out, stderr)
		fmt.Fprintln(stderr, "cannot write output file: the document cannot be encoded")
		return 1
	}
	fmt.Fprint(stdout, "Checking that no personal data nor secret is in the audit ... ")
	if bad := privacy.Check(doc); len(bad) > 0 {
		fmt.Fprintln(stdout, "found")
		discard(f, *out, stderr)
		fmt.Fprintf(stderr, "refusing to write: personal data or secrets found at %s\n", printable(strings.Join(bad, ", ")))
		return 3
	}
	fmt.Fprintln(stdout, "ok")
	if len(hidden) > 0 {
		fmt.Fprintf(stderr, "%d values hidden, they looked like personal data or secrets: %s\n", len(hidden), printable(strings.Join(hidden[:min(len(hidden), 20)], ", ")))
	}
	b, cut, err := report.Fit(doc, report.MaxBytes, report.MaxContainers)
	if err != nil {
		discard(f, *out, stderr)
		fmt.Fprintln(stderr, "cannot write output file: the document cannot be encoded")
		return 1
	}
	if len(cut) > 0 {
		fmt.Fprintf(stderr, "the audit was too large, left out: %s\n", strings.Join(cut[:min(len(cut), 20)], ", "))
	}
	if _, err := f.Write(b); err != nil {
		discard(f, *out, stderr)
		fmt.Fprintf(stderr, "cannot write output file: %v\n", err)
		return 1
	}
	if err := f.Close(); err != nil {
		// A failed close can leave a truncated report: never keep it.
		if rmErr := os.Remove(*out); rmErr != nil {
			fmt.Fprintf(stderr, "cannot remove incomplete output file: %v\n", rmErr)
		}
		fmt.Fprintf(stderr, "cannot write output file: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "audit written to %s (%d sections)\n", *out, len(doc.Sections))
	return 0
}

// printable keeps the terminal safe from the names read on the server.
func printable(s string) string {
	return strings.Map(func(r rune) rune {
		if !unicode.IsPrint(r) {
			return '?'
		}
		return r
	}, s)
}

// discard closes and deletes an output file that must not be kept.
func discard(f *os.File, path string, stderr io.Writer) {
	_ = f.Close() // the file is deleted next; a close error changes nothing
	if err := os.Remove(path); err != nil {
		fmt.Fprintf(stderr, "cannot remove incomplete output file: %v\n", err)
	}
}

// startWatchdog ends the process when the audit outlives the global timeout
// by watchdogMargin (a collector blocked in a system call ignores its
// context): the output file is removed and the exit code is exitTimeout.
// The returned function stops the watchdog; it is false when the watchdog
// already fired.
func startWatchdog(env auditEnv, out string, deep bool, stderr io.Writer) func() bool {
	limit, exit := env.Watchdog, env.Exit
	if limit <= 0 {
		limit = collect.Timeout(deep) + watchdogMargin
	}
	if exit == nil {
		exit = os.Exit
	}
	var mu sync.Mutex
	done, fired := false, false
	t := time.AfterFunc(limit, func() {
		mu.Lock()
		defer mu.Unlock()
		if done {
			return
		}
		fired = true
		if err := os.Remove(out); err != nil {
			fmt.Fprintf(stderr, "cannot remove incomplete output file: %v\n", err)
		}
		fmt.Fprintf(stderr, "audit stopped: it exceeded its time limit of %s; no output written\n", limit)
		exit(exitTimeout)
	})
	return func() bool {
		t.Stop()
		mu.Lock()
		defer mu.Unlock()
		done = true
		return !fired
	}
}

// onlyCollectors keeps, in each module, the collectors named in keep, and
// drops the modules left empty.
func onlyCollectors(mods []collect.Module, keep map[string]bool) []collect.Module {
	if mods == nil {
		return nil
	}
	out := []collect.Module{}
	for _, m := range mods {
		var cs []collect.Collector
		for _, c := range m.Collectors {
			if keep[c.Name()] {
				cs = append(cs, c)
			}
		}
		if cs != nil {
			m.Collectors = cs
			out = append(out, m)
		}
	}
	return out
}
