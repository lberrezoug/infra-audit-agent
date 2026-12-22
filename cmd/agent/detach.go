package main

import (
	"errors"
	"os"
	"os/exec"
	"syscall"
)

// detachedEnv marks the child started in the background.
const detachedEnv = "INFRA_AUDIT_DETACHED"

// detachSelf starts this binary again with the same arguments in a new
// session (no terminal: a closed SSH session sends it no hang-up), its
// output in logPath (truncated, mode 0600, never through a link).
func detachSelf(self string, args []string) func(string) (<-chan int, error) {
	return func(logPath string) (<-chan int, error) {
		if self == "" {
			return nil, errors.New("path of the agent unknown")
		}
		_ = os.Remove(logPath)                                                                      // a link left in its place is removed, not followed
		f, err := os.OpenFile(logPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600) // #nosec G304 -- fixed path set by main
		if err != nil {
			return nil, err
		}
		defer f.Close()
		cmd := exec.Command(self, args...) // #nosec G204 G702 -- this binary (os.Executable), with the arguments it was given
		cmd.Env = append(os.Environ(), detachedEnv+"=1")
		cmd.Stdout, cmd.Stderr = f, f
		cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
		if err := cmd.Start(); err != nil {
			return nil, err
		}
		exited := make(chan int, 1)
		go func() {
			err := cmd.Wait()
			code := 0
			var ee *exec.ExitError
			if errors.As(err, &ee) {
				code = ee.ExitCode()
			} else if err != nil {
				code = 1
			}
			exited <- code
		}()
		return exited, nil
	}
}

// lockRun takes a lock held while the process lives (released on exit,
// even if killed): one audit at a time on a server.
func lockRun(path string) (release func(), ok bool) {
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|syscall.O_NOFOLLOW, 0o600) // #nosec G304 -- fixed path set by main
	if err != nil {
		return func() {}, true // no lock file possible: the audit still runs
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = f.Close()
		return nil, false
	}
	// The file stays: removing it would let a third audit lock a new file
	// while a second one waits on the old.
	return func() { _ = f.Close() }, true
}
