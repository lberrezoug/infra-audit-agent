// Package runner executes commands from a closed allowlist, without a shell.
package runner

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"time"
)

// MaxOutput is the largest standard output kept for one command.
const MaxOutput = 8 << 20

// DefaultTimeout applies when a Spec sets none.
const DefaultTimeout = 30 * time.Second

var (
	ErrNotAllowed = errors.New("command not allowed")
	ErrTimeout    = errors.New("command timed out")
	ErrNotFound   = errors.New("command not found")
)

// Spec describes one allowed command. Extra arguments are refused unless
// ExtraPattern is set; each one must then match it entirely and must not
// start with a dash. When Args holds "{}" placeholders, the extra arguments
// fill them in order and their count must match; otherwise they are appended.
type Spec struct {
	ID           string
	Path         string
	Args         []string
	Timeout      time.Duration
	ExtraPattern *regexp.Regexp
	// Stdin is sent unchanged to the command.
	Stdin []byte
}

// Result is what a command produced.
type Result struct {
	Stdout    []byte
	ExitCode  int
	Duration  time.Duration
	Truncated bool
}

// Runner runs allowlisted commands by ID.
type Runner interface {
	Run(ctx context.Context, id string, extra ...string) (Result, error)
}

type execRunner struct{ specs map[string]Spec }

// New returns a Runner limited to the given specs.
func New(specs []Spec) Runner {
	m := make(map[string]Spec, len(specs))
	for _, s := range specs {
		m[s.ID] = s
	}
	return &execRunner{specs: m}
}

func (r *execRunner) Run(ctx context.Context, id string, extra ...string) (Result, error) {
	spec, ok := r.specs[id]
	if !ok {
		return Result{}, ErrNotAllowed
	}
	for _, a := range extra {
		// A leading dash would be read as an option by the called program.
		if spec.ExtraPattern == nil || strings.HasPrefix(a, "-") || !spec.ExtraPattern.MatchString(a) {
			return Result{}, ErrNotAllowed
		}
	}
	path, ok := resolve(spec.Path)
	if !ok {
		return Result{}, ErrNotFound
	}
	timeout := spec.Timeout
	if timeout == 0 {
		timeout = DefaultTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	args, ok := buildArgs(spec.Args, extra)
	if !ok {
		return Result{}, ErrNotAllowed
	}
	// Path and arguments come from the closed list of specs; extra arguments
	// were checked against the spec's pattern above and cannot start with a dash.
	cmd := exec.CommandContext(ctx, path, args...) // #nosec G204 -- closed command list (path resolved below /usr/bin or /usr/sbin only)
	cmd.Env = []string{"LC_ALL=C", "PATH=/usr/sbin:/usr/bin:/sbin:/bin"}
	cmd.Dir = "/"
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	cmd.WaitDelay = time.Second
	out := &capped{limit: MaxOutput, stop: cancel}
	cmd.Stdout = out
	if spec.Stdin != nil {
		cmd.Stdin = bytes.NewReader(spec.Stdin)
	}

	start := time.Now()
	if err := cmd.Start(); err != nil {
		return Result{}, ErrNotFound
	}
	_ = syscall.Setpriority(syscall.PRIO_PROCESS, cmd.Process.Pid, 10)
	err := cmd.Wait()
	res := Result{Stdout: out.buf.Bytes(), Duration: time.Since(start), Truncated: out.truncated()}
	if cmd.ProcessState != nil {
		res.ExitCode = cmd.ProcessState.ExitCode()
	}
	switch {
	case res.Truncated:
		return res, nil
	case errors.Is(ctx.Err(), context.DeadlineExceeded):
		return res, ErrTimeout
	case err != nil:
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			return res, nil
		}
		return res, err
	}
	return res, nil
}

func buildArgs(base, extra []string) ([]string, bool) {
	// A hole is an argument holding "{}": alone, or inside an option
	// (--setopt=cachedir={}); each takes the next checked extra argument.
	holes := 0
	for _, a := range base {
		if strings.Contains(a, "{}") {
			holes++
		}
	}
	if holes == 0 {
		return append(append([]string{}, base...), extra...), true
	}
	if holes != len(extra) {
		return nil, false
	}
	out, i := make([]string, 0, len(base)), 0
	for _, a := range base {
		if strings.Contains(a, "{}") {
			a, i = strings.Replace(a, "{}", extra[i], 1), i+1
		}
		out = append(out, a)
	}
	return out, true
}

// capped keeps at most limit bytes and stops the command beyond that.
type capped struct {
	mu    sync.Mutex
	buf   bytes.Buffer
	limit int
	over  bool
	stop  context.CancelFunc
}

func (c *capped) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if room := c.limit - c.buf.Len(); len(p) > room {
		c.buf.Write(p[:room])
		if !c.over {
			c.over = true
			c.stop()
		}
		return len(p), nil
	}
	return c.buf.Write(p)
}

func (c *capped) truncated() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.over
}

type fakeRunner struct{ outputs map[string]Result }

// NewFake returns a Runner that replays recorded results. The key is the ID
// followed by the extra arguments, separated by single spaces.
func NewFake(outputs map[string]Result) Runner { return &fakeRunner{outputs: outputs} }

func (f *fakeRunner) Run(_ context.Context, id string, extra ...string) (Result, error) {
	key := strings.Join(append([]string{id}, extra...), " ")
	res, ok := f.outputs[key]
	if !ok {
		return Result{}, ErrNotFound
	}
	return res, nil
}

// resolve finds the program at its path, else at the same name in the other
// of /usr/bin and /usr/sbin: Red Hat keeps some tools (ss, ip) in /usr/sbin
// where Debian has them in /usr/bin.
func resolve(p string) (string, bool) {
	if _, err := os.Stat(p); err == nil {
		return p, true
	}
	var alt string
	switch {
	case strings.HasPrefix(p, "/usr/bin/"):
		alt = "/usr/sbin/" + strings.TrimPrefix(p, "/usr/bin/")
	case strings.HasPrefix(p, "/usr/sbin/"):
		alt = "/usr/bin/" + strings.TrimPrefix(p, "/usr/sbin/")
	default:
		return "", false
	}
	if _, err := os.Stat(alt); err == nil {
		return alt, true
	}
	return "", false
}

// Memo keeps the successful answers of read-only commands that several
// collectors ask for the same arguments (the list of domains, the details of
// each domain), so a large server is not asked the same thing twice.
func Memo(r Runner, ids ...string) Runner {
	m := &memo{next: r, ids: map[string]bool{}, done: map[string]Result{}}
	for _, id := range ids {
		m.ids[id] = true
	}
	return m
}

type memo struct {
	next Runner
	ids  map[string]bool
	mu   sync.Mutex
	done map[string]Result
}

func (m *memo) Run(ctx context.Context, id string, extra ...string) (Result, error) {
	if !m.ids[id] {
		return m.next.Run(ctx, id, extra...)
	}
	key := id + "\x00" + strings.Join(extra, "\x00")
	m.mu.Lock()
	res, ok := m.done[key]
	m.mu.Unlock()
	if ok {
		res.Stdout = bytes.Clone(res.Stdout) // callers may change what they get
		return res, nil
	}
	res, err := m.next.Run(ctx, id, extra...)
	if err == nil && res.ExitCode == 0 && !res.Truncated {
		m.mu.Lock()
		m.done[key] = res
		m.mu.Unlock()
	}
	return res, err
}
