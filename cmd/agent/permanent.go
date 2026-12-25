package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"agent/internal/buildinfo"
	"agent/internal/permanent"
	"agent/internal/selfupdate"
	"agent/internal/upload"
)

// permEnv carries what a permanent agent needs, so tests can replace it.
type permEnv struct {
	Paths  permanent.Paths
	System permanent.System
	Audit  func(ctx context.Context, args []string, stdout, stderr io.Writer) int
	// BeatEvery is the time between two heartbeats during a long audit (0: the rhythm of the agent).
	BeatEvery time.Duration
	Client    func(platform string) (*upload.Client, error)
	Now       func() time.Time
	// Update replaces the binary with a newer signed release (selfupdate.Update).
	Update func(ctx context.Context, version, current, dest string) error
}

// beat is the heartbeat: the state of the agent, nothing about the server.
type beat struct {
	Version  string `json:"version"`
	Time     string `json:"time"`
	Outbox   int    `json:"outbox"`
	LastFull string `json:"last_full,omitempty"`
	LastDeep string `json:"last_deep,omitempty"`
	NextFull string `json:"next_full,omitempty"`
	NextDeep string `json:"next_deep,omitempty"`
}

func stamp(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

// tick is one pass of the timer: heartbeat and orders when due, the full
// audit when due, then sending what waits in the outbox.
func tick(stdout, stderr io.Writer, env permEnv) int {
	cfg, priv, err := env.Paths.LoadConfig()
	if err != nil {
		fmt.Fprintf(stderr, "no permanent agent here, or its settings are unreadable: %v\n", err)
		return 2
	}
	client, err := env.Client(cfg.Platform)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	release, ok, err := env.Paths.TryLock()
	if err != nil {
		fmt.Fprintf(stderr, "cannot take the lock: %v\n", err)
		return 1
	}
	if !ok {
		fmt.Fprintln(stdout, "Another pass of the agent is running; nothing to do.")
		return 0
	}
	defer release()
	removeLeftovers(env.Paths)
	st := env.Paths.LoadState()
	now := env.Now()
	st.ForgetFuture(now)
	box := env.Paths.Outbox()
	if n, err := box.Prune(now); err != nil {
		fmt.Fprintln(stderr, err)
	} else if n > 0 {
		fmt.Fprintf(stderr, "%d audit(s) older than 48 hours or over the limit removed from the outbox\n", n)
	}

	reached := false
	update := ""
	if now.Sub(st.LastBeat) >= time.Duration(cfg.Schedule.Beat)*time.Minute-time.Minute || now.Before(st.LastBeat) {
		answer, err := heartbeat(client, cfg, priv, st, box, now)
		switch {
		case errors.Is(err, upload.ErrRevoked):
			return removeRevoked(stdout, stderr, env, err)
		case err != nil:
			fmt.Fprintf(stderr, "heartbeat failed: %v\n", err)
		default:
			// Only a heartbeat that got through counts: a failed one is tried again at the next pass.
			st.LastBeat = now
			reached = true
			if answer.Orders.Uninstall {
				fmt.Fprintln(stdout, "The platform asked to remove the agent.")
				return uninstallHere(stdout, stderr, env, client, cfg, priv, true)
			}
			if s, ok := parseSchedule(answer.Schedule); ok && s != cfg.Schedule {
				cfg.Schedule = s
				if err := env.Paths.SaveConfig(cfg); err != nil {
					fmt.Fprintf(stderr, "cannot save the new rhythm: %v\n", err)
				} else {
					fmt.Fprintln(stdout, "New rhythm received from the platform.")
				}
			}
			update = answer.Update
			if answer.Orders.Audit {
				st.Pending = true
				st.PendingDeep = st.PendingDeep || answer.Orders.Deep
			}
		}
		saveState(env, st, stderr)
	}

	ran := false
	if st.Pending || cfg.Schedule.FullDue(now, st.LastFull, st.Frac) {
		// A deep audit that did not reach its end leaves the next turn to an ordinary
		// one: the server is not left without any audit.
		deep := st.PendingDeep || cfg.Schedule.DeepDue(now, st.LastDeep) && !st.DeepFailed
		// Saved before the audit: an audit killed (memory, time limit) is not
		// started again at every pass; the next one runs at the next slot.
		st.LastFull, st.Pending, st.PendingDeep, st.DeepFailed = now, false, false, deep
		saveState(env, st, stderr)
		ctx, stop := context.WithCancel(context.Background())
		during := func() mail { return mail{} }
		if deep { // it can last for hours
			during = listen(ctx, stop, client, cfg, priv, st, box, env, stderr)
		}
		err := auditToOutbox(ctx, stdout, stderr, env, box, now, deep)
		stop()
		got := during()
		switch {
		case got.revoked != nil:
			return removeRevoked(stdout, stderr, env, got.revoked)
		case got.uninstall:
			fmt.Fprintln(stdout, "The platform asked to remove the agent.")
			return uninstallHere(stdout, stderr, env, client, cfg, priv, true)
		}
		if !got.last.IsZero() {
			st.LastBeat, reached = got.last, true
			st.Pending, st.PendingDeep = got.audit, got.deep // an audit asked meanwhile runs at the next pass
			saveState(env, st, stderr)
		}
		if err != nil {
			fmt.Fprintf(stderr, "audit failed, the next one runs at the planned time: %v\n", err)
		} else if deep {
			st.LastDeep, st.DeepFailed = now, false
			saveState(env, st, stderr)
		}
		ran = true
	}

	if reached || ran {
		if err := flush(stdout, stderr, client, cfg, priv, box); errors.Is(err, upload.ErrRevoked) {
			return removeRevoked(stdout, stderr, env, err)
		}
	}
	if update != "" && selfupdate.Newer(update, buildinfo.Version) && env.Update != nil &&
		(st.UpdateVersion != update || !now.Before(st.UpdateNext)) {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
		err := env.Update(ctx, update, buildinfo.Version, env.Paths.Binary())
		cancel()
		if err != nil {
			// Tried again after 1 hour, 6 hours, then once a day: no download at every heartbeat.
			if st.UpdateVersion != update {
				st.UpdateVersion, st.UpdateFails = update, 0
			}
			st.UpdateFails++
			wait := map[int]time.Duration{1: time.Hour, 2: 6 * time.Hour}[st.UpdateFails]
			if wait == 0 {
				wait = 24 * time.Hour
			}
			st.UpdateNext = now.Add(wait)
			fmt.Fprintf(stderr, "update to %s refused or failed, version %s kept, next try after %s: %v\n", update, buildinfo.Version, wait, err)
		} else {
			st.UpdateVersion, st.UpdateFails, st.UpdateNext = "", 0, time.Time{}
			fmt.Fprintf(stdout, "Updated to %s (signed release); used from the next pass.\n", update)
		}
		saveState(env, st, stderr)
	}
	return 0
}

// mail is what the platform answered to the heartbeats sent during an audit.
type mail struct {
	last                   time.Time
	uninstall, audit, deep bool
	revoked                error
}

// listen sends the heartbeats while a long audit runs, so that the platform does
// not take the agent for a silent one, and stops the audit when the agent must
// leave the server. A new rhythm or version waits for the next pass. The function
// returned waits for the end and gives what was received.
func listen(ctx context.Context, stop context.CancelFunc, client *upload.Client, cfg permanent.Config, priv []byte, st permanent.State, box permanent.Outbox, env permEnv, stderr io.Writer) func() mail {
	every := env.BeatEvery
	if every == 0 {
		every = time.Duration(cfg.Schedule.Beat) * time.Minute
	}
	done := make(chan mail, 1)
	go func() {
		var got mail
		defer func() { done <- got }()
		t := time.NewTicker(every)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
			now := env.Now()
			answer, err := heartbeat(client, cfg, priv, st, box, now)
			switch {
			case errors.Is(err, upload.ErrRevoked):
				got.revoked = err
				stop()
				return
			case err != nil:
				continue // tried again at the next turn
			}
			got.last = now
			got.audit = got.audit || answer.Orders.Audit
			got.deep = got.deep || answer.Orders.Audit && answer.Orders.Deep
			if answer.Orders.Uninstall {
				got.uninstall = true
				stop()
				return
			}
		}
	}()
	return func() mail { return <-done }
}

func saveState(env permEnv, st permanent.State, stderr io.Writer) {
	if err := env.Paths.SaveState(st); err != nil {
		fmt.Fprintf(stderr, "cannot save the state: %v\n", err)
	}
}

func heartbeat(client *upload.Client, cfg permanent.Config, priv []byte, st permanent.State, box permanent.Outbox, now time.Time) (upload.Answer, error) {
	items, _ := box.List() // an unreadable outbox is reported as empty
	b := beat{
		Version: buildinfo.Version, Time: stamp(now), Outbox: len(items),
		LastFull: stamp(st.LastFull), LastDeep: stamp(st.LastDeep),
		NextFull: stamp(cfg.Schedule.NextFull(now, st.LastFull, st.Frac)),
		NextDeep: stamp(cfg.Schedule.NextDeep(now, st.LastFull, st.LastDeep, st.Frac)),
	}
	if st.Pending {
		b.NextFull = stamp(now)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	return client.Heartbeat(ctx, b, cfg.KeyID, priv)
}

// parseSchedule accepts only a complete and valid rhythm.
func parseSchedule(raw json.RawMessage) (permanent.Schedule, bool) {
	var s permanent.Schedule
	if len(raw) == 0 {
		return s, false
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if dec.Decode(&s) != nil || s.Validate() != nil {
		return s, false
	}
	return s, true
}

// auditToOutbox runs the audit into the state directory, then puts it in the outbox.
func auditToOutbox(ctx context.Context, stdout, stderr io.Writer, env permEnv, box permanent.Outbox, now time.Time, deep bool) error {
	dir, err := os.MkdirTemp(env.Paths.StateDir(), "audit-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	out := filepath.Join(dir, "audit.json")
	args := []string{"--out", out}
	if deep {
		args = append(args, "--deep")
	}
	if code := env.Audit(ctx, args, stdout, stderr); code != 0 {
		return fmt.Errorf("exit %d", code)
	}
	doc, err := os.ReadFile(out) // #nosec G304 -- file this process created in its own private directory
	if err != nil {
		return err
	}
	_, err = box.Put(doc, now, deep)
	return err
}

// flush sends the audits waiting, oldest first. An audit the platform
// refuses is removed (it would be refused again); a network error stops
// and the rest waits for the next pass.
func flush(stdout, stderr io.Writer, client *upload.Client, cfg permanent.Config, priv []byte, box permanent.Outbox) error {
	items, err := box.List()
	if err != nil {
		fmt.Fprintln(stderr, err)
		return nil
	}
	for _, it := range items {
		doc, err := os.ReadFile(it.Path) // #nosec G304 -- file listed in the private outbox
		if err != nil {
			fmt.Fprintln(stderr, err)
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
		run, err := client.Send(ctx, doc, cfg.KeyID, priv)
		cancel()
		switch {
		case errors.Is(err, upload.ErrRevoked):
			return err
		case upload.Definitive(err):
			fmt.Fprintf(stderr, "audit of %s cannot be accepted by the platform, removed: %v\n", stamp(it.Created), err)
		case err != nil:
			fmt.Fprintf(stderr, "sending failed, kept for the next pass: %v\n", err)
			return nil
		default:
			fmt.Fprintf(stdout, "Audit of %s sent (audit %d).\n", stamp(it.Created), run)
		}
		if err := os.Remove(it.Path); err != nil && !errors.Is(err, os.ErrNotExist) {
			fmt.Fprintln(stderr, err)
		}
	}
	return nil
}

func removeRevoked(stdout, stderr io.Writer, env permEnv, why error) int {
	fmt.Fprintf(stderr, "%v: removing the agent\n", why)
	if err := permanent.Uninstall(env.Paths, env.System, true, stderr); err != nil {
		fmt.Fprintf(stderr, "removal incomplete: %v\n", err)
		return 1
	}
	fmt.Fprintln(stdout, "Agent removed.")
	return 0
}

// uninstall is the command run by hand on the server. It works without
// network; the platform is told when it answers.
func uninstall(stdout, stderr io.Writer, env permEnv) int {
	if !env.Paths.Installed() {
		// Remove what a broken installation may have left.
		if err := permanent.Uninstall(env.Paths, env.System, false, io.Discard); err != nil {
			fmt.Fprintf(stderr, "removal incomplete: %v\n", err)
			return 1
		}
		fmt.Fprintln(stdout, "No permanent agent configured; leftovers, if any, removed.")
		return 0
	}
	cfg, priv, err := env.Paths.LoadConfig()
	if err != nil {
		fmt.Fprintf(stderr, "settings unreadable (%v): removing without telling the platform\n", err)
		return uninstallHere(stdout, stderr, env, nil, cfg, nil, false)
	}
	client, err := env.Client(cfg.Platform)
	if err != nil {
		client = nil
	}
	return uninstallHere(stdout, stderr, env, client, cfg, priv, false)
}

func uninstallHere(stdout, stderr io.Writer, env permEnv, client *upload.Client, cfg permanent.Config, priv []byte, inService bool) int {
	if client != nil && priv != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		if err := client.Goodbye(ctx, cfg.KeyID, priv); err != nil {
			fmt.Fprintf(stderr, "the platform could not be told (%v): it will see the agent silent\n", err)
		}
		cancel()
	}
	if err := permanent.Uninstall(env.Paths, env.System, inService, stderr); err != nil {
		fmt.Fprintf(stderr, "removal incomplete: %v\n", err)
		return 1
	}
	fmt.Fprintln(stdout, "Agent removed: binary, key, settings, outbox and systemd units deleted.")
	return 0
}

// removeLeftovers deletes the working folders of an audit that was stopped
// (time limit, restart). Called under the lock: no audit is running.
func removeLeftovers(p permanent.Paths) {
	dirs, _ := filepath.Glob(filepath.Join(p.StateDir(), "audit-*"))
	tmps, _ := filepath.Glob(filepath.Join(p.StateDir(), ".tmp-*"))
	boxTmps, _ := filepath.Glob(filepath.Join(p.Outbox().Dir, ".tmp-*"))
	libTmps, _ := filepath.Glob(filepath.Join(p.LibDir(), ".tmp-*")) // an update stopped half-way
	for _, d := range append(append(append(dirs, tmps...), boxTmps...), libTmps...) {
		_ = os.RemoveAll(d)
	}
}
