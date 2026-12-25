// Command agent collects read-only facts about a server for an audit.
package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"runtime/debug"
	"syscall"
	"time"

	"agent/internal/buildinfo"
	"agent/internal/collectors"
	"agent/internal/permanent"
	"agent/internal/probe"
	"agent/internal/runner"
	"agent/internal/safefs"
	"agent/internal/selfupdate"
	"agent/internal/upload"
)

const usage = `usage:
  agent version
  agent audit --out FILE [--only a,b] [--deep]
  AUDIT_CODE=CODE agent run --platform https://HOST [--keep] [--foreground]
  agent tick        (permanent agent, started by its systemd timer)
  agent uninstall   (removes the permanent agent, even offline)
`

// memoryGoal is where the collector of the language works harder: under the limit
// of the service (MemoryMax), so that a peak slows the audit instead of ending it.
const memoryGoal = 700 << 20

func main() {
	debug.SetMemoryLimit(memoryGoal)
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func hostPerm() permEnv {
	return permEnv{
		Paths: permanent.Paths{Root: "/"}, System: permanent.HostSystem{}, Client: upload.New, Now: time.Now,
		Update: func(ctx context.Context, version, current, dest string) error {
			return selfupdate.Update(ctx, selfupdate.HTTPGet, version, current, dest)
		},
		Audit: func(ctx context.Context, a []string, o, e io.Writer) int {
			return audit(a, o, e, auditEnv{Ctx: ctx, Run: runner.New(runner.Allowlist()), FS: safefs.NewRoot("/"), Modules: collectors.Modules(), Probe: probe.NewLocal()})
		},
	}
}

// hasFlag reports whether a flag without value is among the arguments.
func hasFlag(args []string, name string) bool {
	for _, a := range args {
		if a == "--"+name || a == "-"+name || a == "--"+name+"=true" || a == "-"+name+"=true" {
			return true
		}
	}
	return false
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
		env := remoteEnv{Audit: audit, Self: self, Fallback: "/root/infra-audit.json", TempDir: "/root", Client: upload.New, Getenv: os.Getenv,
			Perm: hostPerm(), IsRoot: func() bool { return os.Geteuid() == 0 },
			LogPath: "/root/infra-audit.log", LockPath: "/root/.infra-audit.lock"}
		// In the background by default: a closed SSH session stops nothing.
		if os.Getenv(detachedEnv) == "" && !hasFlag(args[1:], "foreground") {
			env.Detach = detachSelf(self, args)
		}
		return remote(args[1:], stdout, stderr, env)
	case "tick":
		_ = syscall.Setpriority(syscall.PRIO_PROCESS, 0, 10)
		return tick(stdout, stderr, hostPerm())
	case "uninstall":
		if os.Geteuid() != 0 {
			fmt.Fprintln(stderr, "run it as root")
			return 2
		}
		return uninstall(stdout, stderr, hostPerm())
	case "version":
		fmt.Fprintln(stdout, buildinfo.String())
		return 0
	default:
		fmt.Fprint(stderr, usage)
		return 2
	}
}
