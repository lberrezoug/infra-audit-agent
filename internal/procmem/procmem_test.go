package procmem

import (
	"context"
	"encoding/json"
	"io/fs"
	"strconv"
	"strings"
	"testing"
	"testing/fstest"
	"time"
)

const dbUID = 110

// uids of the pool users in the tests.
var labPools = map[string]int{"lab-wp.test": 10001, "laravel.lab-php.test": 10002, "idle.test": 10003}

func status(name string, uid, ppid, rssKB, anonKB int) []byte {
	u := strconv.Itoa(uid)
	return []byte("Name:\t" + name + "\nUmask:\t0022\nPPid:\t" + strconv.Itoa(ppid) + "\nUid:\t" + u + "\t" + u + "\t" + u + "\t" + u +
		"\nVmRSS:\t" + strconv.Itoa(rssKB) + " kB\nRssAnon:\t" + strconv.Itoa(anonKB) + " kB\nRssFile:\t100 kB\n")
}

func addProc(m fstest.MapFS, pid, name string, uid, ppid int, cmdline string, rssKB, anonKB int) {
	m["proc/"+pid+"/status"] = &fstest.MapFile{Data: status(name, uid, ppid, rssKB, anonKB)}
	m["proc/"+pid+"/cmdline"] = &fstest.MapFile{Data: []byte(cmdline)}
	m["proc/"+pid+"/exe"] = &fstest.MapFile{Mode: fs.ModeSymlink, Data: []byte("/usr/sbin/" + name)}
}

func labProc() fstest.MapFS {
	m := fstest.MapFS{"proc/meminfo": &fstest.MapFile{Data: []byte("MemTotal: 1 kB\n")}}
	addProc(m, "100", "php-fpm8.4", 0, 1, "php-fpm: master process (/opt/plesk/php/8.4/etc/php-fpm.conf)\x00", 45220, 9000)
	addProc(m, "101", "php-fpm7.4", 0, 1, "php-fpm: master process (/opt/plesk/php/7.4/etc/php-fpm.conf)", 40388, 8000)
	addProc(m, "200", "php-fpm8.4", 10001, 100, "php-fpm: pool lab-wp.test", 50668, 14060)
	addProc(m, "201", "php-fpm8.4", 10001, 100, "php-fpm: pool lab-wp.test", 50376, 15084)
	addProc(m, "202", "php-fpm8.4", 10002, 100, "php-fpm: pool laravel.lab-php.test", 60000, 20480)
	addProc(m, "300", "mariadbd", dbUID, 1, "/usr/sbin/mariadbd\x00", 207472, 180208)
	addProc(m, "400", "apache2", 0, 1, "/usr/sbin/apache2 -k start", 120000, 30000)
	// A pool that Plesk does not know about must not be named in the output.
	addProc(m, "500", "php-fpm8.4", 10005, 100, "php-fpm: pool secret-customer@mail.example", 30000, 10000)
	return m
}

func TestScanLab(t *testing.T) {
	s := Scan(labProc(), labPools, dbUID)
	if s.Status != "ok" {
		t.Fatalf("status = %s", s.Status)
	}
	wp := s.Pools["lab-wp.test"]
	if wp.Workers != 2 || wp.PrivateMBAvg != 14.2 || wp.PrivateMBMax != 14.7 {
		t.Errorf("wp = %+v", wp)
	}
	if lv := s.Pools["laravel.lab-php.test"]; lv.Workers != 1 || lv.PrivateMBMax != 20 {
		t.Errorf("laravel = %+v", lv)
	}
	if _, ok := s.Pools["idle.test"]; ok {
		t.Error("a pool without workers must be absent")
	}
	if s.FPMMastersMB != 84 { // (45220 + 40388) KB
		t.Errorf("masters = %d", s.FPMMastersMB)
	}
	if s.DBRSSMB != 203 {
		t.Errorf("db = %d", s.DBRSSMB)
	}
	if s.UnknownPoolWorkers != 1 {
		t.Errorf("unknown pool workers = %d", s.UnknownPoolWorkers)
	}
	b, _ := json.Marshal(s)
	if strings.Contains(string(b), "secret") || strings.Contains(string(b), "mail.example") {
		t.Errorf("unknown pool name leaked: %s", b)
	}
}

func TestVanishedProcessIsSkipped(t *testing.T) {
	m := labProc()
	m["proc/600/cmdline"] = &fstest.MapFile{Data: []byte("php-fpm: pool lab-wp.test")} // no status: exited
	m["proc/601/status"] = &fstest.MapFile{Data: []byte("Name:\tapache2\nVmRSS: garbage\n")}
	s := Scan(m, labPools, dbUID)
	if s.Pools["lab-wp.test"].Workers != 2 || s.Status != "ok" {
		t.Errorf("s = %+v", s)
	}
}

func TestMissingSizeOfRelevantProcessIsPartial(t *testing.T) {
	m := labProc()
	m["proc/602/status"] = &fstest.MapFile{Data: []byte("Name:\tphp-fpm8.4\nUid:\t10001\t10001\t10001\t10001\nPPid:\t100\nVmRSS:\t5000 kB\n")}
	m["proc/602/cmdline"] = &fstest.MapFile{Data: []byte("php-fpm: pool lab-wp.test")}
	if s := Scan(m, labPools, dbUID); s.Status != "partial" {
		t.Errorf("status = %s", s.Status)
	}
}

func TestKernelThreadsWithoutRSS(t *testing.T) {
	m := labProc()
	m["proc/2/status"] = &fstest.MapFile{Data: []byte("Name:\tkthreadd\nUmask:\t0000\n")}
	m["proc/2/cmdline"] = &fstest.MapFile{Data: []byte("")}
	if s := Scan(m, nil, dbUID); s.Status != "ok" {
		t.Errorf("status = %s", s.Status)
	}
}

func TestNoProcIsUnknown(t *testing.T) {
	if s := Scan(fstest.MapFS{"etc/hostname": &fstest.MapFile{}}, nil, dbUID); s.Status != "unreadable" {
		t.Errorf("status = %s", s.Status)
	}
}

func TestProcessBound(t *testing.T) {
	m := labProc()
	old := maxProcesses
	maxProcesses = 3
	defer func() { maxProcesses = old }()
	if s := Scan(m, labPools, dbUID); s.Status != "too_large" || len(s.Pools) != 0 {
		t.Errorf("s = %+v", s)
	}
}

func TestLongCmdlineIsIgnored(t *testing.T) {
	m := labProc()
	addProc(m, "700", "php-fpm8.4", 10001, 100, "php-fpm: pool "+strings.Repeat("a", 10000), 1000, 1000)
	addProc(m, "701", "php-fpm8.4", 10001, 100, "php-fpm: pool "+strings.Repeat("a", 300), 1000, 1000)
	s := Scan(m, labPools, dbUID)
	if s.UnknownPoolWorkers != 2 || s.Pools["lab-wp.test"].Workers != 2 {
		t.Errorf("s = %+v", s)
	}
}

// Customer processes that pretend to be PHP-FPM or the database.
func TestSpoofedProcessesAreNotCounted(t *testing.T) {
	m := labProc()
	// Right name and user, but started by the customer (not a child of a master).
	addProc(m, "800", "php-fpm8.4", 10001, 4242, "php-fpm: pool lab-wp.test", 900000, 900000)
	// Another site's user naming itself after lab-wp.test.
	addProc(m, "801", "php-fpm8.4", 10002, 100, "php-fpm: pool lab-wp.test", 1000, 100)
	// Command line rewritten with exec -a: the program name stays "php".
	addProc(m, "802", "php", 10001, 100, "php-fpm: pool lab-wp.test", 900000, 900000)
	// Fake masters: not root, or not the php-fpm program.
	addProc(m, "803", "php-fpm8.4", 10001, 1, "php-fpm: master process (x)", 900000, 900000)
	addProc(m, "804", "php", 0, 1, "php-fpm: master process (x)", 900000, 900000)
	// A binary renamed mariadbd running as a customer.
	addProc(m, "805", "mariadbd", 10001, 1, "mariadbd", 900000, 900000)
	s := Scan(m, labPools, dbUID)
	if wp := s.Pools["lab-wp.test"]; wp.Workers != 2 || wp.PrivateMBMax != 14.7 {
		t.Errorf("wp = %+v", wp)
	}
	if s.FPMMastersMB != 84 || s.DBRSSMB != 203 {
		t.Errorf("masters = %d db = %d", s.FPMMastersMB, s.DBRSSMB)
	}
}

func TestUnresolvedUsersCountNothing(t *testing.T) {
	s := Scan(labProc(), map[string]int{"lab-wp.test": NoUID}, NoUID)
	if len(s.Pools) != 0 || s.DBRSSMB != 0 || s.UnknownPoolWorkers != 4 {
		t.Errorf("s = %+v", s)
	}
}

func TestObserverKeepsShortLivedWorkers(t *testing.T) {
	m := labProc()
	o := NewObserver(m)
	o.observe() // lab-wp: 2 workers, laravel: 1
	// The workers exit (ondemand idle timeout); a new lab-wp worker appears, bigger.
	delete(m, "proc/200/status")
	delete(m, "proc/201/status")
	delete(m, "proc/202/status")
	addProc(m, "210", "php-fpm8.4", 10001, 100, "php-fpm: pool lab-wp.test", 60000, 30720)
	o.observe()
	delete(m, "proc/210/status")
	o.observe()
	s := o.Result(labPools, dbUID)
	wp := s.Pools["lab-wp.test"]
	if wp.Workers != 0 || wp.WorkersSeen != 3 || wp.PrivateMBMax != 30 || wp.PrivateMBAvg != 19.5 {
		t.Errorf("wp = %+v", wp)
	}
	if lv := s.Pools["laravel.lab-php.test"]; lv.WorkersSeen != 1 || lv.Workers != 0 {
		t.Errorf("laravel = %+v", lv)
	}
	if s.Samples != 3 || s.Status != "ok" {
		t.Errorf("s = %+v", s)
	}
}

func TestObserverKeepsTheHighestMemoryOfAWorker(t *testing.T) {
	m := labProc()
	o := NewObserver(m)
	o.observe()
	addProc(m, "200", "php-fpm8.4", 10001, 100, "php-fpm: pool lab-wp.test", 90000, 40960)
	o.observe()
	if wp := o.Result(labPools, dbUID).Pools["lab-wp.test"]; wp.WorkersSeen != 2 || wp.PrivateMBMax != 40 {
		t.Errorf("wp = %+v", wp)
	}
}

func TestObserverMemUsedFromLastObservation(t *testing.T) {
	m := labProc()
	m["proc/meminfo"] = &fstest.MapFile{Data: []byte("MemTotal: 8000000 kB\nMemAvailable: 6000000 kB\n")}
	if s := Scan(m, labPools, dbUID); s.MemUsedMB != 1953 {
		t.Errorf("mem used = %d", s.MemUsedMB)
	}
	m["proc/meminfo"] = &fstest.MapFile{Data: []byte("MemTotal: 8000000 kB\n")}
	if s := Scan(m, labPools, dbUID); s.MemUsedMB != -1 {
		t.Errorf("mem used = %d", s.MemUsedMB)
	}
}

func TestObserverRunsUntilCancelled(t *testing.T) {
	o := NewObserver(labProc())
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { o.Run(ctx, time.Millisecond); close(done) }()
	time.Sleep(20 * time.Millisecond)
	cancel()
	<-done
	if s := o.Result(labPools, dbUID); s.Samples < 2 || s.Pools["lab-wp.test"].WorkersSeen != 2 {
		t.Errorf("s = %+v", s)
	}
}

func TestOneUnreadableObservationIsSkipped(t *testing.T) {
	m := labProc()
	o := NewObserver(m)
	o.observe()
	o.fsys = fstest.MapFS{}
	o.observe()
	if s := o.Result(labPools, dbUID); s.Status != "ok" || s.FailedSamples != 1 || s.Pools["lab-wp.test"].WorkersSeen != 2 {
		t.Errorf("s = %+v", s)
	}
	if s := NewObserver(fstest.MapFS{}).Result(labPools, dbUID); s.Status != "unreadable" {
		t.Errorf("never observed = %s", s.Status)
	}
}

func TestExitingWorkerDoesNotSpoilTheMeasure(t *testing.T) {
	m := labProc()
	// A zombie or ending worker has no memory lines left.
	m["proc/603/status"] = &fstest.MapFile{Data: []byte("Name:\tphp-fpm8.4\nState:\tZ (zombie)\nPPid:\t100\nUid:\t10001\t10001\t10001\t10001\n")}
	m["proc/603/cmdline"] = &fstest.MapFile{Data: []byte("")}
	if s := Scan(m, labPools, dbUID); s.Status != "ok" || s.Pools["lab-wp.test"].Workers != 2 {
		t.Errorf("s = %+v", s)
	}
}

func TestReusedPidIsANewWorker(t *testing.T) {
	m := labProc()
	m["proc/200/stat"] = &fstest.MapFile{Data: []byte("200 (php-fpm: pool lab) S 100 " + strings.Repeat("0 ", 17) + "5000 0 0")}
	o := NewObserver(m)
	o.observe()
	m["proc/200/stat"] = &fstest.MapFile{Data: []byte("200 (php-fpm: pool lab) S 100 " + strings.Repeat("0 ", 17) + "9000 0 0")}
	o.observe()
	if wp := o.Result(labPools, dbUID).Pools["lab-wp.test"]; wp.WorkersSeen != 3 {
		t.Errorf("wp = %+v", wp)
	}
}

func TestStartTime(t *testing.T) {
	m := fstest.MapFS{"stat": &fstest.MapFile{Data: []byte("42 (a ) b) S 1 " + strings.Repeat("7 ", 17) + "123456 9 9")}}
	if got := startTime(m, "stat"); got != 123456 {
		t.Errorf("start = %d", got)
	}
	if got := startTime(fstest.MapFS{"stat": &fstest.MapFile{Data: []byte("garbage")}}, "stat"); got != 0 {
		t.Errorf("start = %d", got)
	}
}

// blockedFS never answers, like a /proc entry whose process is stuck.
type blockedFS struct{ release chan struct{} }

func (b blockedFS) Open(string) (fs.File, error) {
	<-b.release
	return nil, fs.ErrNotExist
}

func TestStopDoesNotWaitForABlockedRead(t *testing.T) {
	b := blockedFS{release: make(chan struct{})}
	defer close(b.release)
	bg := Start(b, time.Second)
	bg.wait = 50 * time.Millisecond
	got := make(chan Snapshot, 1)
	go func() { got <- bg.Stop().Result(nil, NoUID) }()
	select {
	case s := <-got:
		if s.Status != "unreadable" {
			t.Errorf("status %q, want unreadable", s.Status)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Stop is blocked")
	}
}

func TestAnotherProgramUnderTheNameOfPHPIsNotAMaster(t *testing.T) {
	m := labProc()
	before := Scan(m, labPools, dbUID).FPMMastersMB
	addProc(m, "600", "php-fpm", 0, 1, "php-fpm: master process", 500000, 500000)
	m["proc/600/exe"] = &fstest.MapFile{Mode: fs.ModeSymlink, Data: []byte("/usr/bin/sudo")}
	if got := Scan(m, labPools, dbUID).FPMMastersMB; got != before {
		t.Errorf("masters = %d MB, want %d", got, before)
	}
	m["proc/100/exe"] = &fstest.MapFile{Mode: fs.ModeSymlink, Data: []byte("/usr/sbin/php-fpm8.4 (deleted)")}
	if got := Scan(m, labPools, dbUID).FPMMastersMB; got != before {
		t.Errorf("after an update of PHP: masters = %d MB, want %d", got, before)
	}
}
