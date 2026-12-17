package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"agent/internal/buildinfo"
	"agent/internal/collect"
	"agent/internal/privacy"
	"agent/internal/probe"
	"agent/internal/procmem"
	"agent/internal/runner"
)

// auditEnv carries what the audit command needs, so tests can replace it.
type auditEnv struct {
	Run        runner.Runner
	FS         fs.FS
	Collectors []collect.Collector
	Probe      probe.Prober
	// Watchdog bounds the whole audit (0: collect.GlobalTimeout plus
	// watchdogMargin); Exit ends the process when it fires (nil: os.Exit).
	Watchdog time.Duration
	Exit     func(int)
}

// watchdogMargin is the time left to collectors to stop after the global
// timeout before the process is ended.
const watchdogMargin = 2 * time.Minute

// exitTimeout is the exit code when the watchdog ends a hung audit.
const exitTimeout = 4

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
	cs := env.Collectors
	if *only != "" {
		want := map[string]bool{}
		for _, n := range strings.Split(*only, ",") {
			want[strings.TrimSpace(n)] = true
		}
		var sel []collect.Collector
		for _, c := range cs {
			if want[c.Name()] {
				sel = append(sel, c)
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
		cs = sel
	}
	// Create the file first: an existing file is never touched.
	f, err := os.OpenFile(*out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		fmt.Fprintf(stderr, "cannot create output file: %v\n", err)
		return 1
	}
	finished := startWatchdog(env, *out, stderr)
	detected := collect.Detect(env.FS)
	announce(stdout, env.FS, detected, buildinfo.Version)
	deps := collect.Deps{Run: env.Run, FS: env.FS, Probe: env.Probe, Deep: *deep, Progress: progress(stdout)}
	for _, c := range cs {
		if c.Name() == "web" {
			// PHP workers of quiet sites live a few seconds: watch them during the whole audit.
			deps.Procs = procmem.Start(env.FS, 5*time.Second)
			defer deps.Procs.Stop()
		}
	}
	doc := collect.Run(context.Background(), deps, cs, detected)
	if !finished() {
		select {} // the watchdog is removing the file and ending the process
	}
	doc, err = privacy.MaskHosts(doc)
	if err != nil {
		discard(f, *out, stderr)
		fmt.Fprintln(stderr, "cannot write output file: the document cannot be encoded")
		return 1
	}
	fmt.Fprint(stdout, "Checking that no personal data nor secret is in the audit ... ")
	if bad := privacy.Check(doc); len(bad) > 0 {
		fmt.Fprintln(stdout, "found")
		discard(f, *out, stderr)
		fmt.Fprintf(stderr, "refusing to write: personal data or secrets found at %s\n", strings.Join(bad, ", "))
		return 3
	}
	fmt.Fprintln(stdout, "ok")
	enc := json.NewEncoder(f)
	enc.SetIndent("", "  ")
	if err := enc.Encode(doc); err != nil {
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
func startWatchdog(env auditEnv, out string, stderr io.Writer) func() bool {
	limit, exit := env.Watchdog, env.Exit
	if limit <= 0 {
		limit = collect.GlobalTimeout + watchdogMargin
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
