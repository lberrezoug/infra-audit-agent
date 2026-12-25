package permanent

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

// Paths of an installed agent. Root is "/" on a server, a temporary
// directory in tests.
type Paths struct {
	Root string
}

func (p Paths) join(parts ...string) string {
	return filepath.Join(append([]string{p.Root}, parts...)...)
}

func (p Paths) ConfDir() string  { return p.join("etc", "infra-audit") }
func (p Paths) Config() string   { return p.join("etc", "infra-audit", "agent.json") }
func (p Paths) Key() string      { return p.join("etc", "infra-audit", "agent.key") }
func (p Paths) StateDir() string { return p.join("var", "lib", "infra-audit") }
func (p Paths) State() string    { return p.join("var", "lib", "infra-audit", "state.json") }
func (p Paths) Outbox() Outbox   { return Outbox{Dir: p.join("var", "lib", "infra-audit", "outbox")} }
func (p Paths) LockFile() string { return p.join("var", "lib", "infra-audit", "lock") }
func (p Paths) LibDir() string   { return p.join("usr", "local", "lib", "infra-audit") }
func (p Paths) Binary() string {
	return p.join("usr", "local", "lib", "infra-audit", "infra-audit-agent")
}
func (p Paths) Link() string { return p.join("usr", "local", "sbin", "infra-audit-agent") }
func (p Paths) Unit(name string) string {
	return p.join("etc", "systemd", "system", name)
}

// Config is written at installation; the schedule changes when the platform
// sends a new one. The platform address never changes.
type Config struct {
	Platform string   `json:"platform"`
	KeyID    string   `json:"key_id"`
	Server   string   `json:"server"`
	Schedule Schedule `json:"schedule"`
}

// State is what the agent remembers between two runs of the timer.
type State struct {
	Frac     float64   `json:"frac"`
	LastBeat time.Time `json:"last_beat"`
	LastFull time.Time `json:"last_full"`
	LastDeep time.Time `json:"last_deep"`
	// Pending is an audit asked from the platform and not run yet.
	Pending     bool `json:"pending,omitempty"`
	PendingDeep bool `json:"pending_deep,omitempty"`
	// DeepFailed: the last audit was a deep one and it did not reach its end.
	DeepFailed bool `json:"deep_failed,omitempty"`
	// A failed update of this version is tried again only after UpdateNext.
	UpdateVersion string    `json:"update_version,omitempty"`
	UpdateFails   int       `json:"update_fails,omitempty"`
	UpdateNext    time.Time `json:"update_next,omitempty"`
}

// Installed says whether this server has a permanent agent.
func (p Paths) Installed() bool {
	_, err := os.Stat(p.Config())
	return err == nil
}

// LoadConfig reads the settings; a key readable by others is refused.
func (p Paths) LoadConfig() (Config, ed25519.PrivateKey, error) {
	var c Config
	raw, err := readPrivate(p.Config(), 64<<10)
	if err != nil {
		return c, nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return c, nil, fmt.Errorf("%s: %w", p.Config(), err)
	}
	if err := c.Schedule.Validate(); err != nil {
		return c, nil, fmt.Errorf("%s: %w", p.Config(), err)
	}
	keyText, err := readPrivate(p.Key(), 1024)
	if err != nil {
		return c, nil, err
	}
	seed, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(keyText)))
	if err != nil || len(seed) != ed25519.SeedSize {
		return c, nil, fmt.Errorf("%s: not a key", p.Key())
	}
	return c, ed25519.NewKeyFromSeed(seed), nil
}

// SaveConfig writes the settings (mode 0600).
func (p Paths) SaveConfig(c Config) error {
	raw, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	return writeAtomic(p.Config(), append(raw, '\n'), 0o600)
}

// SaveKey writes the private key of this server (mode 0600). It never leaves the server.
func (p Paths) SaveKey(priv ed25519.PrivateKey) error {
	return writeAtomic(p.Key(), []byte(base64.StdEncoding.EncodeToString(priv.Seed())+"\n"), 0o600)
}

// LoadState reads the state; a missing or broken file starts afresh.
func (p Paths) LoadState() State {
	var s State
	raw, err := readPrivate(p.State(), 64<<10)
	if err == nil {
		_ = json.Unmarshal(raw, &s) // a broken state only means audits run again
	}
	if s.Frac < 0 || s.Frac >= 1 {
		s.Frac = 0
	}
	return s
}

// clockStep is a correction of the clock that changes nothing: a server sets its
// clock back by a few seconds now and then.
const clockStep = time.Hour

// MaxUpdateWait is the longest wait before a failed update is tried again.
const MaxUpdateWait = 24 * time.Hour

// ForgetFuture drops the dates well after now: the clock was wrong when they were
// written, and no audit would run until then.
func (s *State) ForgetFuture(now time.Time) {
	for _, t := range []*time.Time{&s.LastFull, &s.LastDeep} {
		if t.After(now.Add(clockStep)) {
			*t = time.Time{}
		}
	}
	if s.UpdateNext.After(now.Add(MaxUpdateWait + clockStep)) {
		s.UpdateNext = time.Time{}
	}
}

// SaveState writes the state (mode 0600).
func (p Paths) SaveState(s State) error {
	raw, err := json.Marshal(s)
	if err != nil {
		return err
	}
	return writeAtomic(p.State(), raw, 0o600)
}

// readPrivate reads a small file that must be a regular file not readable
// or writable by group and others.
func readPrivate(path string, max int64) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s: not a regular file", path)
	}
	if st, ok := info.Sys().(*syscall.Stat_t); ok && int(st.Uid) != os.Geteuid() {
		return nil, fmt.Errorf("%s: not owned by this user", path)
	}
	if info.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("%s: readable by others (mode %o): run chmod 600", path, info.Mode().Perm())
	}
	if info.Size() > max {
		return nil, errors.New(path + ": too large")
	}
	return os.ReadFile(path) // #nosec G304 -- fixed path under the agent directories
}

// Lock waits for the lock of the agent (creating its state directory).
func (p Paths) Lock() (release func(), err error) {
	if err := os.MkdirAll(p.StateDir(), 0o700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(p.LockFile(), os.O_RDWR|os.O_CREATE, 0o600) // #nosec G304 -- fixed path under the agent directories
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		_ = f.Close()
		return nil, err
	}
	return func() { _ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN); _ = f.Close() }, nil
}

// TryLock takes the lock of the agent: one pass at a time (timer, command typed
// by hand, installation). It is released when the process ends.
func (p Paths) TryLock() (release func(), ok bool, err error) {
	f, err := os.OpenFile(p.LockFile(), os.O_RDWR|os.O_CREATE, 0o600) // #nosec G304 -- fixed path under the agent directories
	if err != nil {
		return nil, false, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, false, nil
		}
		return nil, false, err
	}
	return func() { _ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN); _ = f.Close() }, true, nil
}
