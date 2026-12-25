// Package procmem measures the memory really used by PHP-FPM workers and the
// database server, from /proc (proc_pid_status(5)).
//
// Only numbers leave this package. A command line is read solely to recognise
// "php-fpm: pool <name>", and a pool name is reported only when it belongs to
// the list of pools known from the PHP-FPM configuration. See Scan for the
// checks that keep a customer process from skewing the figures.
package procmem

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"io/fs"
	"math"
	"path"
	"strconv"
	"strings"
	"sync"
	"time"
)

// maxProcesses bounds the walk of /proc; a variable so tests can lower it.
var maxProcesses = 65536

const maxCmdline = 4096

// Pool is the measured memory of one PHP-FPM pool's workers.
type Pool struct {
	Workers      int     `json:"workers"`      // running at the last observation
	WorkersSeen  int     `json:"workers_seen"` // distinct workers observed during the audit
	PrivateMBAvg float64 `json:"private_mb_avg"`
	PrivateMBMax float64 `json:"private_mb_max"`
}

// Snapshot is the memory of the processes that matter for peak load.
type Snapshot struct {
	Status             string          `json:"status"` // ok, partial, unreadable, too_large
	Pools              map[string]Pool `json:"pools"`
	FPMMastersMB       int             `json:"fpm_masters_mb"`
	DBRSSMB            int             `json:"db_rss_mb"`
	UnknownPoolWorkers int             `json:"unknown_pool_workers"`
	MemUsedMB          int             `json:"mem_used_mb"` // MemTotal - MemAvailable at the last observation, -1 if unknown
	Samples            int             `json:"samples"`
	FailedSamples      int             `json:"failed_samples"` // observations that could not read /proc
	Seconds            int             `json:"seconds"`
}

type mem struct {
	name        string
	rssKB, anon int
	uid, ppid   int
}

type proc struct {
	pid int
	mem
	cmd   string
	start uint64 // start time in clock ticks, to tell a reused pid apart
	exeOK bool   // the program file is PHP-FPM
}

// NoUID marks an account that could not be resolved: nothing is counted for it.
const NoUID = -1

// workerKey identifies one worker process across observations.
type workerKey struct {
	pid, uid int
	start    uint64
	pool     string
}

// maxWorkersTracked and maxPoolName bound the memory of a long observation.
const (
	maxWorkersTracked = 100000
	maxPoolName       = 253
)

// Scan observes fsys/proc once. knownPools maps the pool names from the PHP-FPM
// configuration to the uid of their user; dbUID is the uid of the database
// account. A process is counted only when it can be trusted:
//   - a PHP-FPM master runs as root under the php-fpm program;
//   - a worker runs under the php-fpm program, as its pool's user, and is a
//     direct child of such a master (checked in the same observation);
//   - the database runs as dbUID.
//
// Anything else is ignored; workers of unknown pools or users are counted only.
func Scan(fsys fs.FS, knownPools map[string]int, dbUID int) Snapshot {
	o := NewObserver(fsys)
	o.observe()
	return o.result(knownPools, dbUID)
}

// Observer accumulates several observations of /proc, so that a site whose
// PHP workers only live a few seconds (pm = ondemand) can still be measured
// if it works at any moment of the audit. Safe for one goroutine at a time.
type Observer struct {
	fsys    fs.FS
	start   time.Time
	last    time.Time
	samples int
	failed  int
	partial bool              // a size was missing on a live process (old kernel)
	lastBad string            // status of the last failed observation
	workers map[workerKey]int // highest private memory seen, in KB
	current map[workerKey]bool
	unknown int
	masters int // KB, last observation
	db      map[int]int
	memUsed int
}

// NewObserver prepares an observer of fsys/proc.
func NewObserver(fsys fs.FS) *Observer {
	return &Observer{fsys: fsys, workers: map[workerKey]int{}, memUsed: -1}
}

// observe takes one picture of /proc.
func (o *Observer) observe() {
	now := time.Now()
	if o.samples == 0 {
		o.start = now
	}
	o.last = now
	o.samples++
	procs, status := walk(o.fsys)
	if status == "unreadable" || status == "too_large" {
		// Skipped: the other observations still count; the last good one stays "now".
		o.failed++
		o.lastBad = status
		return
	}
	if status == "partial" {
		o.partial = true
	}
	masters := map[int]bool{}
	mastersKB := 0
	db := map[int]int{}
	for _, p := range procs {
		switch {
		case isDB(p.name):
			db[p.uid] += p.rssKB
		case p.uid == 0 && p.exeOK && strings.HasPrefix(p.cmd, "php-fpm: master process"):
			masters[p.pid] = true
			mastersKB += p.rssKB
		}
	}
	current := map[workerKey]bool{}
	unknown := 0
	for _, p := range procs {
		if !isFPM(p.name) || !strings.HasPrefix(p.cmd, "php-fpm: pool ") {
			continue
		}
		if !masters[p.ppid] {
			unknown++
			continue
		}
		// Clone: the key must not keep the whole command line alive.
		pool := strings.Clone(strings.TrimSpace(strings.TrimPrefix(p.cmd, "php-fpm: pool ")))
		if len(pool) > maxPoolName { // longer than any domain name: not a hosted site
			unknown++
			continue
		}
		k := workerKey{pid: p.pid, uid: p.uid, start: p.start, pool: pool}
		current[k] = true
		if _, seen := o.workers[k]; !seen && len(o.workers) >= maxWorkersTracked {
			continue // enough workers seen to know their size
		}
		o.workers[k] = max(o.workers[k], p.anon)
	}
	o.current, o.unknown, o.masters, o.db = current, unknown, mastersKB, db
	if m, err := fs.ReadFile(o.fsys, "proc/meminfo"); err == nil {
		o.memUsed = memUsedMB(m)
	}
}

// Run observes every interval until ctx ends; the first observation is immediate.
func (o *Observer) Run(ctx context.Context, interval time.Duration) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		o.observe()
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// result checks the observed workers against the known pools.
func (o *Observer) result(knownPools map[string]int, dbUID int) Snapshot {
	s := Snapshot{Status: "ok", Pools: map[string]Pool{}, MemUsedMB: o.memUsed, Samples: o.samples, FailedSamples: o.failed}
	if o.samples > 1 {
		s.Seconds = int(o.last.Sub(o.start).Seconds())
	}
	switch {
	case o.samples == o.failed:
		s.Status = o.lastBad
		if s.Status == "" {
			s.Status = "unreadable" // never observed
		}
		return s
	case o.partial:
		s.Status = "partial"
	}
	trusted := func(k workerKey) bool {
		uid, ok := knownPools[k.pool]
		return ok && uid != NoUID && uid == k.uid
	}
	sum, maxKB, seen, now := map[string]int{}, map[string]int{}, map[string]int{}, map[string]int{}
	for k, kb := range o.workers {
		if !trusted(k) {
			continue
		}
		sum[k.pool] += kb
		seen[k.pool]++
		maxKB[k.pool] = max(maxKB[k.pool], kb)
	}
	s.UnknownPoolWorkers = o.unknown
	for k := range o.current {
		if trusted(k) {
			now[k.pool]++
		} else {
			s.UnknownPoolWorkers++
		}
	}
	for name, n := range seen {
		s.Pools[name] = Pool{
			Workers:      now[name],
			WorkersSeen:  n,
			PrivateMBAvg: mb1(float64(sum[name]) / float64(n)),
			PrivateMBMax: mb1(float64(maxKB[name])),
		}
	}
	s.FPMMastersMB = int(math.Round(float64(o.masters) / 1024))
	if dbUID != NoUID {
		s.DBRSSMB = int(math.Round(float64(o.db[dbUID]) / 1024))
	}
	return s
}

// Result stops nothing: call it once Run has returned.
func (o *Observer) Result(knownPools map[string]int, dbUID int) Snapshot {
	return o.result(knownPools, dbUID)
}

func memUsedMB(b []byte) int {
	vals := map[string]int{}
	for _, l := range strings.Split(string(b), "\n") {
		f := strings.Fields(l)
		if len(f) >= 2 {
			if n, err := strconv.Atoi(f[1]); err == nil {
				vals[strings.TrimSuffix(f[0], ":")] = n
			}
		}
	}
	t, ok1 := vals["MemTotal"]
	a, ok2 := vals["MemAvailable"]
	if !ok1 || !ok2 || a > t {
		return -1
	}
	return (t - a) / 1024
}

// walk reads the relevant processes of one observation.
func walk(fsys fs.FS) ([]proc, string) {
	entries, err := fs.ReadDir(fsys, "proc")
	if err != nil {
		return nil, "unreadable"
	}
	var pids []int
	for _, e := range entries {
		if n, err := strconv.Atoi(e.Name()); err == nil && n > 0 {
			pids = append(pids, n)
		}
	}
	if len(pids) == 0 {
		return nil, "unreadable"
	}
	if len(pids) > maxProcesses {
		return nil, "too_large"
	}
	status := "ok"
	var procs []proc
	for _, pid := range pids {
		dir := "proc/" + strconv.Itoa(pid)
		m, found, state := readStatus(fsys, dir+"/status")
		if !found {
			continue // exited during the walk or unreadable
		}
		relevant := isFPM(m.name) || isDB(m.name)
		if state != "ok" {
			if relevant && state == "incomplete" {
				status = "partial" // live process without RssAnon (old kernel): figures would be too low
			}
			continue // "exiting": a zombie or a process ending has no memory left
		}
		if !relevant {
			continue
		}
		p := proc{pid: pid, mem: m}
		if isFPM(m.name) {
			p.cmd = readCmdline(fsys, dir+"/cmdline")
			p.start = startTime(fsys, dir+"/stat")
			p.exeOK = fpmProgram(fsys, dir+"/exe")
		}
		procs = append(procs, p)
	}
	return procs, status
}

// fpmProgram checks the program behind a process: its name comes from the path
// it was started by, which can be a link with any name to another program of root.
func fpmProgram(fsys fs.FS, exe string) bool {
	target, err := fs.ReadLink(fsys, exe)
	if err != nil {
		return false
	}
	return isFPM(path.Base(strings.TrimSuffix(target, " (deleted)"))) // replaced by an update while it runs
}

// isFPM is true for the name of the PHP-FPM program, as the process gives it.
func isFPM(name string) bool { return strings.HasPrefix(name, "php-fpm") }

func isDB(name string) bool { return name == "mariadbd" || name == "mysqld" }

// mb1 converts kilobytes to megabytes with one decimal.
func mb1(kb float64) float64 { return math.Round(kb/1024*10) / 10 }

// readStatus returns Name, Uid, PPid, VmRSS and RssAnon. found is false when
// the file cannot be read. state is "ok", "exiting" (no VmRSS: zombie, ending
// process or kernel thread) or "incomplete" (VmRSS without RssAnon or Uid).
func readStatus(fsys fs.FS, name string) (m mem, found bool, state string) {
	f, err := fsys.Open(name)
	if err != nil {
		return mem{}, false, ""
	}
	defer f.Close()
	m = mem{uid: -2, ppid: -1}
	gotRSS, gotAnon := false, false
	sc := bufio.NewScanner(io.LimitReader(f, 64<<10))
	for sc.Scan() {
		k, v, ok := strings.Cut(sc.Text(), ":")
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		switch k {
		case "Name":
			m.name = v
		case "VmRSS":
			m.rssKB, gotRSS = kb(v)
		case "RssAnon":
			m.anon, gotAnon = kb(v)
		case "PPid":
			if n, err := strconv.Atoi(v); err == nil && n >= 0 {
				m.ppid = n
			}
		case "Uid":
			if f := strings.Fields(v); len(f) > 0 {
				if n, err := strconv.Atoi(f[0]); err == nil && n >= 0 {
					m.uid = n
				}
			}
		}
	}
	switch {
	case !gotRSS:
		return m, true, "exiting"
	case !gotAnon || m.uid < 0:
		return m, true, "incomplete"
	}
	return m, true, "ok"
}

// startTime reads field 22 of /proc/<pid>/stat (proc_pid_stat(5)), after the
// command name in parentheses, which may itself contain spaces.
func startTime(fsys fs.FS, name string) uint64 {
	f, err := fsys.Open(name)
	if err != nil {
		return 0
	}
	defer f.Close()
	b, _ := io.ReadAll(io.LimitReader(f, 4096))
	i := bytes.LastIndexByte(b, ')')
	if i < 0 {
		return 0
	}
	fields := strings.Fields(string(b[i+1:]))
	if len(fields) < 20 { // field 3 (state) is fields[0], field 22 is fields[19]
		return 0
	}
	n, _ := strconv.ParseUint(fields[19], 10, 64)
	return n
}

func kb(v string) (int, bool) {
	n, err := strconv.Atoi(strings.TrimSpace(strings.TrimSuffix(v, "kB")))
	return n, err == nil && n >= 0
}

// readCmdline returns the first argument (PHP-FPM rewrites it into its
// process title), cut at maxCmdline bytes.
func readCmdline(fsys fs.FS, name string) string {
	f, err := fsys.Open(name)
	if err != nil {
		return ""
	}
	defer f.Close()
	b, _ := io.ReadAll(io.LimitReader(f, maxCmdline+1))
	if len(b) > maxCmdline {
		return "" // too long to be a PHP-FPM title
	}
	if i := bytes.IndexByte(b, 0); i >= 0 {
		b = b[:i]
	}
	return string(b)
}

// Background observes /proc in a goroutine for the length of an audit.
type Background struct {
	o      *Observer
	cancel context.CancelFunc
	done   chan struct{}
	once   sync.Once
	wait   time.Duration // longest wait in Stop
}

// Start observes fsys/proc every interval until Stop.
func Start(fsys fs.FS, interval time.Duration) *Background {
	ctx, cancel := context.WithCancel(context.Background())
	b := &Background{o: NewObserver(fsys), cancel: cancel, done: make(chan struct{}), wait: stopWait}
	go func(o *Observer) {
		defer close(b.done)
		o.Run(ctx, interval)
		o.observe() // a last picture right now
	}(b.o)
	return b
}

// stopWait is far longer than one observation takes.
const stopWait = 20 * time.Second

// Stop ends the observation (once) and returns the observer, safe to read.
// When a read of /proc is stuck, the measure is given up ("unreadable")
// rather than the whole audit: the goroutine keeps its own observer.
func (b *Background) Stop() *Observer {
	b.once.Do(func() {
		b.cancel()
		select {
		case <-b.done:
		case <-time.After(b.wait):
			b.o = NewObserver(b.o.fsys)
		}
	})
	return b.o
}
