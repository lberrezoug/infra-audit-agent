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
	"agent/internal/upload"
)

const usage = `usage:
  agent version
  agent audit --out FILE [--only a,b] [--deep]
  REPERIO_CODE=CODE agent run --platform https://HOST [--keep]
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
		return audit(args[1:], stdout, stderr, auditEnv{Run: runner.New(runner.Allowlist()), FS: safefs.NewRoot("/"), Modules: collectors.Modules(), Probe: probe.NewLocal()})
	case "run":
		_ = syscall.Setpriority(syscall.PRIO_PROCESS, 0, 10)
		self, _ := os.Executable() // empty path: nothing is removed
		audit := func(a []string, o, e io.Writer) int {
			return audit(a, o, e, auditEnv{Run: runner.New(runner.Allowlist()), FS: safefs.NewRoot("/"), Modules: collectors.Modules(), Probe: probe.NewLocal()})
		}
		return remote(args[1:], stdout, stderr, remoteEnv{Audit: audit, Self: self, Fallback: "/root/reperio-audit.json", TempDir: "/root", Client: upload.New, Getenv: os.Getenv})
	case "version":
		fmt.Fprintln(stdout, buildinfo.String())
		return 0
	default:
		fmt.Fprint(stderr, usage)
		return 2
	}
}
