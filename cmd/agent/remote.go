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
}

var codePattern = regexp.MustCompile(`^[0-9A-Z]{4}(-[0-9A-Z]{4}){3,5}$`)

// remote enrolls with a one-time code, runs the audit, sends it signed, and
// removes itself. The key exists only in memory. If the audit cannot be sent
// it is kept in env.Fallback (mode 0600) for an import by hand.
func remote(args []string, stdout, stderr io.Writer, env remoteEnv) int {
	fl := flag.NewFlagSet("run", flag.ContinueOnError)
	fl.SetOutput(stderr)
	platform := fl.String("platform", "", "https:// address of the platform")
	code := fl.String("code", "", "one-time install code (default: $REPERIO_CODE)")
	keep := fl.Bool("keep", false, "do not remove the agent binary at the end")
	err := fl.Parse(args)
	if err == nil && *code == "" {
		*code = env.Getenv("REPERIO_CODE")
	}
	if err != nil || *platform == "" || *code == "" {
		fmt.Fprint(stderr, usage)
		return 2
	}
	if *keep {
		env.Self = ""
	}
	defer removeSelf(env.Self, stderr)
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
	fmt.Fprintf(stdout, "Enrolled as %s (%s). The audit takes a few minutes.\n", enr.Server, enr.Client)
	if enr.Mode == "permanent" {
		return installPermanent(stdout, stderr, env, *platform, enr, priv)
	}

	dir, err := os.MkdirTemp(env.TempDir, "reperio-")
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
		if err == nil || errors.Is(err, upload.ErrRefused) || attempt == 3 {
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
	fmt.Fprintf(stdout, "ok (audit %d)\nRemoving the agent and its temporary files ... done. Nothing is left on this server.\n", run)
	return 0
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
	saveState(env.Perm, st, stderr)
	if err := auditToOutbox(stdout, stderr, env.Perm, box, now, enr.Deep); err != nil {
		fmt.Fprintf(stderr, "first audit failed (%v): the next one runs at the planned time\n", err)
	} else if enr.Deep {
		st.LastDeep = now
		saveState(env.Perm, st, stderr)
	}
	client, err := env.Client(cfg.Platform)
	if err == nil {
		err = flush(stdout, stderr, client, cfg, priv, box)
	}
	if err != nil {
		fmt.Fprintln(stderr, err)
	}
	if err := permanent.Start(env.Perm.System); err != nil {
		fmt.Fprintf(stderr, "the timer did not start (%v): run systemctl start %s\n", err, permanent.TimerName)
	}
	next := schedule.NextFull(now, st.LastFull, st.Frac)
	fmt.Fprintf(stdout, "The agent stays installed. Next audit: %s (server time).\nTo remove it: reperio-agent uninstall\n", next.Format("2006-01-02 15:04"))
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
