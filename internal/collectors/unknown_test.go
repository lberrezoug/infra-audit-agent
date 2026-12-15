package collectors

import (
	"context"
	"testing"
	"testing/fstest"
	"time"

	"agent/internal/collect"
	"agent/internal/exposure"
	"agent/internal/probe"
	"agent/internal/runner"
)

// failRunner replays the lab, except for the commands it makes fail with
// the given error (a nil error with a result replaces the output).
func failRunner(base runner.Runner, fail map[string]error, out map[string]runner.Result) runner.Runner {
	return runnerFunc(func(ctx context.Context, id string, args ...string) (runner.Result, error) {
		if err, ok := fail[id]; ok {
			return runner.Result{}, err
		}
		if r, ok := out[id]; ok {
			return r, nil
		}
		return base.Run(ctx, id, args...)
	})
}

func TestRunRefusesTruncatedOutput(t *testing.T) {
	d := collect.Deps{Run: runner.NewFake(map[string]runner.Result{"x": {Stdout: []byte("part"), Truncated: true}})}
	if _, err := run(context.Background(), d, "x"); err == nil {
		t.Fatal("truncated output must be an error")
	}
}

func TestSpamAssassinUnknownOrMissing(t *testing.T) {
	tests := []struct {
		name    string
		err     error
		present bool
	}{
		{"timeout is unknown", runner.ErrTimeout, false},
		{"other failure is unknown", context.Canceled, false},
		{"not installed is false", runner.ErrNotFound, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d := labDeps(t)
			d.Run = failRunner(d.Run, map[string]error{"spamassassin": tt.err}, nil)
			f, _ := Mail{Now: func() time.Time { return time.Now() }}.Collect(context.Background(), d)
			v, ok := f["spamassassin"]
			if ok != tt.present || (ok && v != false) {
				t.Errorf("spamassassin = %v (present %v)", v, ok)
			}
		})
	}
}

func TestMailQueueLineTooLongIsUnknown(t *testing.T) {
	d := labDeps(t)
	long := make([]byte, 2<<20)
	for i := range long {
		long[i] = 'a'
	}
	d.Run = failRunner(d.Run, nil, map[string]runner.Result{"mail-queue": {Stdout: append([]byte(`{"arrival_time":1}`+"\n"), long...)}})
	f, err := Mail{}.Collect(context.Background(), d)
	if _, ok := f["queue"]; ok {
		t.Errorf("queue = %v, want absent", f["queue"])
	}
	if err == nil {
		t.Error("an unread queue must be noted")
	}
}

func TestRootKeysUnreadableIsUnknown(t *testing.T) {
	tests := []struct {
		name string
		fs   fstest.MapFS
		want any
	}{
		{"missing file is zero", fstest.MapFS{}, 0},
		{"unreadable file is unknown", fstest.MapFS{"root/.ssh/authorized_keys/x": {}}, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d := labDeps(t)
			d.FS = tt.fs
			f, _ := Security{}.Collect(context.Background(), d)
			if f["root_keys_count"] != tt.want {
				t.Errorf("root_keys_count = %v, want %v", f["root_keys_count"], tt.want)
			}
		})
	}
}

func TestFail2banOnlyAClearAnswerIsInactive(t *testing.T) {
	sock := fstest.MapFS{"run/fail2ban/fail2ban.sock": {}}
	tests := []struct {
		name string
		err  error
		res  *runner.Result
		fs   fstest.MapFS
		want any // value of fail2ban.active; nil means fail2ban is absent
	}{
		{"timeout", runner.ErrTimeout, nil, fstest.MapFS{}, nil},
		{"not installed", runner.ErrNotFound, nil, fstest.MapFS{}, false},
		{"not running", nil, &runner.Result{ExitCode: 255}, fstest.MapFS{}, false},
		{"error while the socket exists", nil, &runner.Result{ExitCode: 255}, sock, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d := labDeps(t)
			d.FS = tt.fs
			fail, out := map[string]error{}, map[string]runner.Result{}
			if tt.err != nil {
				fail["f2b-status"] = tt.err
			} else {
				out["f2b-status"] = *tt.res
			}
			d.Run = failRunner(d.Run, fail, out)
			f, _ := Security{}.Collect(context.Background(), d)
			fb, ok := f["fail2ban"].(map[string]any)
			switch {
			case tt.want == nil && ok:
				t.Errorf("fail2ban = %v, want absent", fb)
			case tt.want != nil && (!ok || fb["active"] != tt.want):
				t.Errorf("fail2ban = %v, want active %v", fb, tt.want)
			}
		})
	}
}

func TestDatabaseEnginesFailureIsUnknown(t *testing.T) {
	d := labDeps(t)
	d.Run = failRunner(d.Run, map[string]error{"db-engines": runner.ErrTimeout}, nil)
	f, _ := Database{}.Collect(context.Background(), d)
	if v, ok := f["tables_by_engine"]; ok {
		t.Errorf("tables_by_engine = %v, want absent", v)
	}
}

func TestBackupsUnreadableIsNotNoBackups(t *testing.T) {
	tests := []struct {
		name string
		fail map[string]error
		out  map[string]runner.Result
		gone []string
	}{
		{"schedules fail", map[string]error{"backup-schedules": runner.ErrTimeout}, nil, []string{"schedules"}},
		{"schedules unparsable", nil, map[string]runner.Result{"backup-schedules": {Stdout: []byte("active period\nsomething else entirely\n")}}, []string{"schedules"}},
		{"dumps fail", map[string]error{"pmm-dumps": runner.ErrTimeout}, nil, []string{"dumps", "offsite_copy", "latest_dump_age_h"}},
		{"dumps unparsable", nil, map[string]runner.Result{"pmm-dumps": {Stdout: []byte("<not xml")}}, []string{"dumps", "offsite_copy"}},
		{"dumps error code", nil, map[string]runner.Result{"pmm-dumps": {Stdout: []byte("<response><errcode>1001</errcode><data/></response>")}}, []string{"dumps", "offsite_copy"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d := labDeps(t)
			d.Run = failRunner(d.Run, tt.fail, tt.out)
			f, err := Backups{}.Collect(context.Background(), d)
			for _, k := range tt.gone {
				if v, ok := f[k]; ok {
					t.Errorf("%s = %v, want absent", k, v)
				}
			}
			if err == nil {
				t.Error("the missing part must be noted")
			}
		})
	}
}

func TestBackupsWithoutSchedulesIsEmptyList(t *testing.T) {
	d := labDeps(t)
	d.Run = failRunner(d.Run, nil, map[string]runner.Result{"backup-schedules": {Stdout: []byte("  active  period  schedule  last_run  storage  incremental  full_backup  retention\n")}})
	f, _ := Backups{}.Collect(context.Background(), d)
	if s, ok := f["schedules"].([]any); !ok || len(s) != 0 {
		t.Errorf("schedules = %#v, want []", f["schedules"])
	}
}

func TestWebFailuresAreNoted(t *testing.T) {
	for _, id := range []string{"php-handlers", "domains"} {
		t.Run(id, func(t *testing.T) {
			d := webDeps(t)
			d.Run = failRunner(d.Run, map[string]error{id: runner.ErrTimeout}, nil)
			f, err := Web{}.Collect(context.Background(), d)
			if err == nil {
				t.Errorf("failure of %s must be noted", id)
			}
			if f == nil || f["fpm_pools"] == nil {
				t.Error("the facts that could be read must be kept")
			}
		})
	}
}

func TestAppsFailuresAreNoted(t *testing.T) {
	for _, id := range []string{"node-list", "domains"} {
		t.Run(id, func(t *testing.T) {
			d := appsDeps(t)
			d.Run = failRunner(d.Run, map[string]error{id: runner.ErrTimeout}, nil)
			f, err := Apps{}.Collect(context.Background(), d)
			if err == nil {
				t.Errorf("failure of %s must be noted", id)
			}
			if id == "node-list" {
				if v, ok := f["node"]; ok {
					t.Errorf("node = %v, want absent", v)
				}
			}
		})
	}
}

func TestAppsNoneFoundIsEmptyList(t *testing.T) {
	d := labDeps(t)
	d.Run = failRunner(d.Run, nil, map[string]runner.Result{"node-list": {Stdout: []byte("Domain  Status\n")}})
	f, err := Apps{}.Collect(context.Background(), d)
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"laravel", "node"} {
		if l, ok := f[k].([]any); !ok || len(l) != 0 {
			t.Errorf("%s = %#v, want []", k, f[k])
		}
	}
}

func TestExposedIsUnknownWithoutAddressOrProber(t *testing.T) {
	d := appsDeps(t)
	if got := exposed(context.Background(), d, hostedSite{ssl: true}, "laravel.lab-php.test", nil); got != nil {
		t.Errorf("no address: %v, want nil", got)
	}
	d.Probe = nil
	if got := exposed(context.Background(), d, hostedSite{ip: "192.0.2.1", ssl: true}, "laravel.lab-php.test", nil); got != nil {
		t.Errorf("no prober: %v, want nil", got)
	}
}

func TestSiteProberUsesPlainHTTPWithoutSSL(t *testing.T) {
	if p := siteProber(probe.NewLocal(), false).(*probe.Local); !p.Plain || p.Port != "80" {
		t.Errorf("non-SSL site: %+v", p)
	}
	if p := siteProber(probe.NewLocal(), true).(*probe.Local); p.Plain || p.Port != "443" {
		t.Errorf("SSL site: %+v", p)
	}
}

func TestAnExposedFileIsKeptWhenOtherProbesFail(t *testing.T) {
	d := labDeps(t)
	d.Probe = probe.Fake{Responses: map[string]probe.Response{
		"a.test/.env":    {Code: 200, Body: []byte("APP_KEY=x\nDB_PASSWORD=y\n")},
		"a.test/artisan": {Code: 503},
	}, Defaults: map[string]probe.Response{"a.test": {Code: 404}}}
	got := exposed(context.Background(), d, hostedSite{ip: "192.0.2.1", ssl: true}, "a.test", exposure.Laravel)
	if len(got) != 1 || got[0] != "/.env" {
		t.Errorf("got %v, want the file that was found", got)
	}
}
