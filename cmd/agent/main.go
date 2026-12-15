// Command agent collects read-only facts about a server for an audit.
package main

import (
	"fmt"
	"io"
	"os"
	"syscall"

	"agent/internal/buildinfo"
	"agent/internal/collectors"
	"agent/internal/probe"
	"agent/internal/runner"
	"agent/internal/safefs"
)

const usage = `usage:
  agent version
  agent audit --out FILE [--only a,b] [--deep]
`

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	switch args[0] {
	case "audit":
		// Run at low priority like the commands it starts; failing is harmless.
		_ = syscall.Setpriority(syscall.PRIO_PROCESS, 0, 10)
		return audit(args[1:], stdout, stderr, auditEnv{Run: runner.New(runner.Allowlist()), FS: safefs.NewRoot("/"), Collectors: collectors.All(), Probe: probe.NewLocal()})
	case "version":
		fmt.Fprintln(stdout, buildinfo.String())
		return 0
	default:
		fmt.Fprint(stderr, usage)
		return 2
	}
}
