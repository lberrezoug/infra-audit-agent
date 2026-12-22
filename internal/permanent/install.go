package permanent

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"time"
)

// Unit names and the fixed path of the installed binary.
const (
	ServiceName = "infra-audit-agent.service"
	TimerName   = "infra-audit-agent.timer"
	binaryPath  = "/usr/local/lib/infra-audit/infra-audit-agent"
)

// The service runs one pass of the agent ("tick") at low priority, with a
// ceiling on memory, processor and duration. No private /tmp: the audit
// looks at the real one.
const serviceUnit = `[Unit]
Description=BERREZOUG Infrastructure Audit Agent (read-only)
Documentation=https://github.com/lberrezoug/infra-audit-agent
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
ExecStart=` + binaryPath + ` tick
Nice=10
IOSchedulingClass=idle
CPUSchedulingPolicy=batch
CPUQuota=50%
MemoryMax=1G
TimeoutStartSec=25h
NoNewPrivileges=yes
`

// The timer wakes the agent every 5 minutes; the agent itself decides
// whether a heartbeat or an audit is due, so a new rhythm needs no change here.
const timerUnit = `[Unit]
Description=BERREZOUG Infrastructure Audit Agent timer

[Timer]
OnBootSec=2min
OnUnitActiveSec=5min
RandomizedDelaySec=60
AccuracySec=30s

[Install]
WantedBy=timers.target
`

// System runs systemctl; tests replace it.
type System interface {
	Systemctl(args ...string) error
	// HasSystemd says whether systemd manages this server.
	HasSystemd() bool
}

// HostSystem is the real systemd of the server.
type HostSystem struct{}

func (HostSystem) Systemctl(args ...string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "systemctl", args...).CombinedOutput() // #nosec G204 -- fixed program, arguments set by this package
	if err != nil {
		return fmt.Errorf("systemctl %v: %v: %s", args, err, trim(out))
	}
	return nil
}

func (HostSystem) HasSystemd() bool {
	info, err := os.Stat("/run/systemd/system")
	return err == nil && info.IsDir()
}

func trim(b []byte) string {
	if len(b) > 300 {
		b = b[:300]
	}
	return string(b)
}

// Install copies this binary, writes the key, the settings and the systemd
// units, then starts the timer. A failure removes what was written.
func Install(p Paths, self string, cfg Config, priv ed25519.PrivateKey, sys System) (err error) {
	if !sys.HasSystemd() {
		return errors.New("systemd is not running on this server: the permanent agent needs it")
	}
	if err := cfg.Schedule.Validate(); err != nil {
		return err
	}
	// A failure removes what was written, but never an earlier working installation.
	fresh := !p.Installed()
	defer func() {
		if err != nil && fresh {
			_ = Uninstall(p, sys, false, io.Discard)
		}
	}()
	for _, d := range []string{p.ConfDir(), p.StateDir(), p.Outbox().Dir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return err
		}
		if err := os.Chmod(d, 0o700); err != nil { // #nosec G302 -- a directory: 0700 is owner-only
			return err
		}
	}
	if err := os.MkdirAll(p.LibDir(), 0o755); err != nil { // #nosec G301 -- system directory, world-readable like its parent
		return err
	}
	if err := copyBinary(self, p.Binary()); err != nil {
		return fmt.Errorf("cannot install the binary: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(p.Link()), 0o755); err != nil { // #nosec G301 -- system directory, world-readable like its parent
		return err
	}
	_ = os.Remove(p.Link())
	if err := os.Symlink(p.Binary(), p.Link()); err != nil {
		return err
	}
	if err := p.SaveKey(priv); err != nil {
		return err
	}
	if err := p.SaveConfig(cfg); err != nil {
		return err
	}
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return err
	}
	frac := float64(binary.BigEndian.Uint64(b[:])>>11) / float64(1<<53)
	if err := p.SaveState(State{Frac: frac}); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(p.Unit(ServiceName)), 0o755); err != nil { // #nosec G301 -- system directory, world-readable like its parent
		return err
	}
	if err := writeAtomic(p.Unit(ServiceName), []byte(serviceUnit), 0o644); err != nil {
		return err
	}
	if err := writeAtomic(p.Unit(TimerName), []byte(timerUnit), 0o644); err != nil {
		return err
	}
	if err := sys.Systemctl("daemon-reload"); err != nil {
		return err
	}
	// Enabled only: the caller starts it once the first audit is done, so the
	// first pass of the timer does not run a second audit at the same time.
	return sys.Systemctl("enable", TimerName)
}

// Start starts the timer after the first audit.
func Start(sys System) error {
	return sys.Systemctl("start", TimerName)
}

// Uninstall stops the timer and removes the binary, the key, the settings,
// the outbox and the units. It needs no network. Called from the service
// itself (inService), it does not stop the running service.
func Uninstall(p Paths, sys System, inService bool, log io.Writer) error {
	var errs []error
	if sys.HasSystemd() {
		if err := sys.Systemctl("disable", "--now", TimerName); err != nil {
			fmt.Fprintln(log, err) // the timer may never have been enabled
		}
		if !inService {
			_ = sys.Systemctl("stop", ServiceName)
		}
	}
	for _, path := range []string{p.Unit(TimerName), p.Unit(ServiceName), p.Link()} {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			errs = append(errs, err)
		}
	}
	for _, dir := range []string{p.ConfDir(), p.StateDir(), p.LibDir()} {
		if err := os.RemoveAll(dir); err != nil {
			errs = append(errs, err)
		}
	}
	if sys.HasSystemd() {
		if err := sys.Systemctl("daemon-reload"); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// copyBinary copies the running binary to its fixed place (mode 0755).
func copyBinary(src, dst string) error {
	in, err := os.Open(src) // #nosec G304 -- path of this very binary
	if err != nil {
		return err
	}
	defer in.Close()
	f, err := os.CreateTemp(filepath.Dir(dst), ".tmp-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if _, err := io.Copy(f, in); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Chmod(0o755); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if filepath.Clean(src) == filepath.Clean(dst) {
		return nil
	}
	return os.Rename(tmp, dst)
}
