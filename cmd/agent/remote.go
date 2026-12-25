package main

import (
	"context"
	"crypto/ed25519"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"agent/internal/buildinfo"
	"agent/internal/permanent"
	"agent/internal/upload"
)

// remoteEnv carries what the run command needs, so tests can replace it.
type remoteEnv struct {
	Audit func(args []string, stdout, stderr io.Writer) int
	// Self is the path of this binary, removed at the end (empty: keep it).
	Self string
	// Fallback is where the audit is kept when it cannot be sent.
	Fallback string
	TempDir  string
	Client   func(platform string) (*upload.Client, error)
	Getenv   func(string) string
	// Perm installs a permanent agent when the code asks for one.
	Perm   permEnv
	IsRoot func() bool
	// Detach starts this command again in the background, out of the SSH
	// session, writing to LogPath; nil runs in the foreground (tests, child).
	Detach  func(logPath string) (exited <-chan int, err error)
	LogPath string
	// LockPath stops a second audit while one runs (empty: no lock).
	LockPath string
	Now      func() time.Time
}

// enrolledMark is the line the parent waits for in the log of the child.
const enrolledMark = "Enrolled as "

var codePattern = regexp.MustCompile(`^[0-9A-Z]{4}(-[0-9A-Z]{4}){3,5}$`)

// remote enrolls with a one-time code, runs the audit, sends it signed, and
// removes itself. The key exists only in memory. If the audit cannot be sent
// it is kept in env.Fallback (mode 0600) for an import by hand.
func remote(args []string, stdout, stderr io.Writer, env remoteEnv) int {
	fl := flag.NewFlagSet("run", flag.ContinueOnError)
	fl.SetOutput(stderr)
	platform := fl.String("platform", "", "https:// address of the platform")
	code := fl.String("code", "", "one-time install code (default: $AUDIT_CODE)")
	keep := fl.Bool("keep", false, "do not remove the agent binary at the end")
	_ = fl.Bool("foreground", false, "stay attached to the terminal (default: the audit goes on in the background)")
	err := fl.Parse(args)
	if err == nil && *code == "" {
		*code = env.Getenv("AUDIT_CODE")
	}
	if err != nil || *platform == "" || *code == "" {
		fmt.Fprint(stderr, usage)
		return 2
	}
	if *keep {
		env.Self = ""
	}
	foreground := env.Detach == nil
	c := strings.ToUpper(strings.TrimSpace(*code))
	if !codePattern.MatchString(c) {
		fmt.Fprintln(stderr, "invalid code: copy the command again from the platform")
		return 2
	}
	// Checked before the code is spent: a permanent agent needs root.
	if env.IsRoot != nil && !env.IsRoot() {
		fmt.Fprintln(stderr, "run it as root")
		return 2
	}
	if env.LockPath != "" {
		// Checked before the log is replaced and before the binary is removed:
		// both belong to the audit running.
		release, ok := lockRun(env.LockPath)
		if !ok {
			fmt.Fprintln(stderr, "another audit is running on this server: wait for its end (see "+env.LogPath+")")
			return 7
		}
		if !foreground {
			release() // the child takes it again
		} else {
			defer release()
		}
	}
	if !foreground {
		// The child removes the binary at its end; the parent leaves it.
		return detach(stdout, stderr, env)
	}
	defer removeSelf(env.Self, stderr)
	now := time.Now
	if env.Now != nil {
		now = env.Now
	}
	started := now()
	fmt.Fprintf(stdout, "Audit started: %s (server time)\n", started.Format("2006-01-02 15:04:05"))
	defer func() {
		end := now()
		fmt.Fprintf(stdout, "Audit ended: %s (server time), took %s\n", end.Format("2006-01-02 15:04:05"), end.Sub(started).Round(time.Second))
	}()
	client, err := env.Client(*platform)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	pub, priv, err := client.NewKey()
	if err != nil {
		fmt.Fprintf(stderr, "cannot make the key of this server: %v\n", err)
		return 1
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	enr, err := client.Enroll(ctx, c, pub, buildinfo.Version)
	cancel()
	if err != nil {
		fmt.Fprintf(stderr, "enrollment failed: %v\n", err)
		return 5
	}
	fmt.Fprintf(stdout, "%s%s (%s).\n", enrolledMark, enr.Server, enr.Client)
	if enr.Mode == "permanent" {
		return installPermanent(stdout, stderr, env, *platform, enr, priv)
	}

	dir, err := os.MkdirTemp(env.TempDir, "infra-audit-")
	if err != nil {
		fmt.Fprintf(stderr, "cannot create a temporary directory: %v\n", err)
		return 1
	}
	defer os.RemoveAll(dir)
	out := filepath.Join(dir, "audit.json")
	auditArgs := []string{"--out", out}
	if enr.Deep {
		auditArgs = append(auditArgs, "--deep")
	}
	if code := env.Audit(auditArgs, stdout, stderr); code != 0 {
		return code
	}
	doc, err := os.ReadFile(out) // #nosec G304 -- file this process created in its own private directory
	if err != nil {
		fmt.Fprintf(stderr, "cannot read the audit: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "Sending the audit to the platform (%d KB, signed) ... ", len(doc)/1024+1)
	var run int
	for attempt := 1; ; attempt++ {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
		run, err = client.Send(ctx, doc, enr.KeyID, priv)
		cancel()
		if err == nil || errors.Is(err, upload.ErrRefused) || upload.Definitive(err) || attempt == 3 {
			break
		}
		time.Sleep(time.Duration(attempt) * 10 * time.Second)
	}
	if err != nil {
		fmt.Fprintln(stdout, "failed")
		fmt.Fprintf(stderr, "sending failed: %v\n", err)
		keepAudit(doc, env.Fallback, stderr)
		return 6
	}
	left := "Nothing is left on this server."
	if env.LogPath != "" {
		left = "Only this log is left: " + env.LogPath + " (delete it when you like)."
	}
	fmt.Fprintf(stdout, "ok (audit %d)\nRemoving the agent and its temporary files ... done. %s\n", run, left)
	return 0
}

// detach starts the audit in the background and follows its log until the
// enrollment is done (or failed): closing the SSH session then stops nothing.
func detach(stdout, stderr io.Writer, env remoteEnv) int {
	exited, err := env.Detach(env.LogPath)
	if err != nil {
		fmt.Fprintf(stderr, "cannot start the audit in the background: %v\n", err)
		return 1
	}
	shown := 0
	show := func() string {
		b, _ := os.ReadFile(env.LogPath) // #nosec G304 -- fixed path set by main
		if len(b) > shown {
			_, _ = stdout.Write(b[shown:])
			shown = len(b)
		}
		return string(b)
	}
	deadline := time.After(3 * time.Minute)
	tick := time.NewTicker(300 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case code := <-exited:
			show()
			return code
		case <-deadline:
			show()
			fmt.Fprintf(stdout, "\nThe audit goes on in the background. Follow it with: tail -f %s\n", env.LogPath)
			return 0
		case <-tick.C:
			if strings.Contains(show(), enrolledMark) {
				fmt.Fprintf(stdout, "\nThe audit runs in the background: you can close this session, it goes on.\n"+
					"Follow its progress with: tail -f %s\n(start and end time, and how long it took, are written in it)\n", env.LogPath)
				return 0
			}
		}
	}
}

// installPermanent installs the agent for good, runs the first audit into
// the outbox and sends it. A failed sending is retried by the timer.
func installPermanent(stdout, stderr io.Writer, env remoteEnv, platform string, enr upload.Enrollment, priv ed25519.PrivateKey) int {
	schedule := permanent.DefaultSchedule
	if len(enr.Schedule) > 0 {
		s, ok := parseSchedule(enr.Schedule)
		if !ok {
			fmt.Fprintln(stderr, "the platform sent an unknown rhythm: create a new code")
			return 5
		}
		schedule = s
	}
	cfg := permanent.Config{Platform: strings.TrimRight(platform, "/"), KeyID: enr.KeyID, Server: enr.Server, Schedule: schedule}
	fmt.Fprint(stdout, "Installing the permanent agent (systemd timer, read-only audits) ... ")
	// One pass at a time: an earlier agent of this server finishes its pass first.
	release, err := env.Perm.Paths.Lock()
	if err != nil {
		fmt.Fprintln(stdout, "failed")
		fmt.Fprintf(stderr, "cannot take the lock of the agent: %v\n", err)
		return 1
	}
	defer release()
	if err := permanent.Install(env.Perm.Paths, env.Self, cfg, priv, env.Perm.System); err != nil {
		fmt.Fprintln(stdout, "failed")
		fmt.Fprintf(stderr, "installation failed, nothing kept: %v\n", err)
		return 1
	}
	fmt.Fprintln(stdout, "done")
	now := env.Perm.Now()
	st := env.Perm.Paths.LoadState()
	box := env.Perm.Paths.Outbox()
	st.LastFull, st.LastBeat = now, now
	st.DeepFailed = enr.Deep
	saveState(env.Perm, st, stderr)
	// Before the audit: if it is killed, the timer goes on. Until it ends, the lock
	// held here makes every pass of the timer leave at once.
	if err := permanent.Start(env.Perm.System); err != nil {
		fmt.Fprintf(stderr, "the timer did not start (%v): run systemctl start %s\n", err, permanent.TimerName)
	}
	client, err := env.Client(cfg.Platform)
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	during := func() mail { return mail{} }
	if err == nil && enr.Deep { // it can last for hours
		during = listen(ctx, stop, client, cfg, priv, st, box, env.Perm, stderr)
	}
	auditErr := auditToOutbox(ctx, stdout, stderr, env.Perm, box, now, enr.Deep)
	stop()
	got := during()
	switch {
	case got.revoked != nil:
		return removeRevoked(stdout, stderr, env.Perm, got.revoked)
	case got.uninstall:
		fmt.Fprintln(stdout, "The platform asked to remove the agent.")
		return uninstallHere(stdout, stderr, env.Perm, client, cfg, priv, false)
	case !got.last.IsZero():
		st.LastBeat, st.Pending, st.PendingDeep = got.last, got.audit, got.deep
	}
	if auditErr != nil {
		fmt.Fprintf(stderr, "first audit failed (%v): the next one runs at the planned time\n", auditErr)
	} else if enr.Deep {
		st.LastDeep, st.DeepFailed = now, false
	}
	saveState(env.Perm, st, stderr)
	if err == nil {
		err = flush(stdout, stderr, client, cfg, priv, box)
	}
	if err != nil {
		fmt.Fprintln(stderr, err)
	}
	next := schedule.NextFull(now, st.LastFull, st.Frac)
	fmt.Fprintf(stdout, "The agent stays installed. Next audit: %s (server time).\nTo remove it: infra-audit-agent uninstall\n", next.Format("2006-01-02 15:04"))
	return 0
}

// keepAudit writes the audit where an administrator can import it by hand.
func keepAudit(doc []byte, path string, stderr io.Writer) {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) // #nosec G304 -- fixed path set by main, never from input; O_EXCL never overwrites
	if err == nil {
		_, err = f.Write(doc)
		if cerr := f.Close(); err == nil {
			err = cerr
		}
	}
	if err != nil {
		fmt.Fprintf(stderr, "the audit could not be kept either (%v)\n", err)
		return
	}
	fmt.Fprintf(stderr, "the audit is kept in %s (mode 0600): import it on the platform, then delete it\n", path)
}

// removeSelf deletes the agent binary; a running binary can be removed on Linux.
func removeSelf(path string, stderr io.Writer) {
	if path == "" {
		return
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		fmt.Fprintf(stderr, "cannot remove %s: %v (delete it by hand)\n", path, err)
	}
}
