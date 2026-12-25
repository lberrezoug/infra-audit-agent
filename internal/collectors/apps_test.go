package collectors

import (
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"net/http"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"agent/internal/collect"
	"agent/internal/privacy"
	"agent/internal/probe"
	"agent/internal/report"
	"agent/internal/runner"
)

const lockJSON = `{"packages":[{"name":"laravel/framework","version":"v12.76.0"},{"name":"other/pkg","version":"1.0.0"}]}`

func appsDeps(t *testing.T) (d collect.Deps) {
	d = labDeps(t)
	fs := d.FS.(fstest.MapFS)
	app := "var/www/vhosts/lab-php.test/laravel.lab-php.test/"
	fs[app+"artisan"] = &fstest.MapFile{Data: []byte("#!/usr/bin/env php")}
	fs[app+"composer.json"] = &fstest.MapFile{Data: []byte(`{"require":{"laravel/framework":"^12.0"}}`)}
	fs[app+"composer.lock"] = &fstest.MapFile{Data: []byte(lockJSON)}
	fs[app+".env"] = &fstest.MapFile{Data: []byte("APP_NAME=Lab\nAPP_ENV=local\nAPP_KEY=base64:secret\nAPP_DEBUG=true\nDB_PASSWORD=hunter2\n")}
	fs[app+"public/index.php"] = &fstest.MapFile{}
	node := "var/www/vhosts/lab-php.test/node.lab-php.test/"
	fs[node+"package-lock.json"] = &fstest.MapFile{Data: []byte(`{"lockfileVersion":3,"packages":{"":{"dependencies":{"lodash":"4.17.15"}},` +
		`"node_modules/lodash":{"version":"4.17.15","resolved":"https://registry.npmjs.org/lodash/-/lodash-4.17.15.tgz"}}}`)}
	body := func(s string) probe.Response {
		return probe.Response{Code: 200, Header: http.Header{}, Body: []byte(s)}
	}
	d.Probe = probe.Fake{
		Statuses: map[string]int{"laravel.lab-php.test/.env": 403},
		Responses: map[string]probe.Response{
			"laravel.lab-php.test/database/database.sqlite": body("SQLite format 3\x00..."),
			"laravel.lab-php.test/artisan":                  body("#!/usr/bin/env php\n<?php\n"),
			"laravel.lab-php.test/composer.lock":            body("<!DOCTYPE html><html>not found</html>"),
			"node.lab-php.test/app.js":                      body("const http = require('http');"),
			"node.lab-php.test/package.json":                body(`{"name":"labnode","version":"1.0.0"}`),
		},
		// The lab's Node application answers 200 to every address.
		Defaults: map[string]probe.Response{"node.lab-php.test": body("<!DOCTYPE html><html>Hello</html>")},
	}
	return d
}

func TestAppsFromLab(t *testing.T) {
	f, err := Apps{}.Collect(context.Background(), appsDeps(t))
	if err != nil {
		t.Fatal(err)
	}
	lv := f["laravel"].([]any)
	if len(lv) != 1 {
		t.Fatalf("laravel = %v", lv)
	}
	l := lv[0].(map[string]any)
	for k, v := range map[string]any{"domain": "laravel.lab-php.test", "version": "12.76.0", "app_env": "local", "app_debug": true, "public_root_ok": false} {
		if l[k] != v {
			t.Errorf("laravel %s = %v, want %v", k, l[k], v)
		}
	}
	if ex := l["exposed_files"].([]any); len(ex) != 2 {
		t.Errorf("laravel exposed = %v", ex)
	}
	nd := f["node"].([]any)[0].(map[string]any)
	for k, v := range map[string]any{"domain": "node.lab-php.test", "version": "26.14.0", "mode": "production", "doc_root_is_app_root": true} {
		if nd[k] != v {
			t.Errorf("node %s = %v, want %v", k, nd[k], v)
		}
	}
	if ex := nd["exposed_files"].([]any); len(ex) != 2 {
		t.Errorf("node exposed = %v", ex)
	}
}

func TestSymlinkedEnvIsNotRead(t *testing.T) {
	d := appsDeps(t)
	m := d.FS.(fstest.MapFS)
	m["var/www/vhosts/lab-php.test/laravel.lab-php.test/.env"] = &fstest.MapFile{Data: []byte("/dev/zero"), Mode: fs.ModeSymlink}
	f, _ := Apps{}.Collect(context.Background(), d)
	if _, ok := f["laravel"].([]any)[0].(map[string]any)["app_env"]; ok {
		t.Fatal(".env behind a symlink must not be read")
	}
}

func TestEnvReaderKeepsOnlyTwoKeys(t *testing.T) {
	got := readEnv([]byte("APP_ENV=production\nAPP_DEBUG=\"false\"\nDB_PASSWORD=x\nAPP_KEY=y\n# APP_DEBUG=true\n"))
	if len(got) != 2 || got["APP_ENV"] != "production" || got["APP_DEBUG"] != "false" {
		t.Fatalf("got %v", got)
	}
}

func TestAppsDependencies(t *testing.T) {
	f, _ := Apps{}.Collect(context.Background(), appsDeps(t))
	ld := f["laravel"].([]any)[0].(map[string]any)["deps"].(map[string]any)
	// The test lock has no packagist notification-url: both packages are private.
	if ld["status"] != "ok" || ld["ecosystem"] != "Packagist" || ld["private"] != 2 {
		t.Errorf("laravel deps %v", ld)
	}
	nd := f["node"].([]any)[0].(map[string]any)["deps"].(map[string]any)
	pk := nd["packages"].([]any)
	if nd["status"] != "ok" || len(pk) != 1 || pk[0].(map[string]any)["name"] != "lodash" {
		t.Errorf("node deps %v", nd)
	}
}

func TestNodeDepsRefusesOddRoots(t *testing.T) {
	d := appsDeps(t)
	for _, c := range [][3]string{
		{"", "/a", "/a"},
		{"var/www/vhosts/x/a", "/a", "/../../etc"},
		{"var/www/vhosts/x/a", "a", "/a"},
		{"var/www/vhosts/x/a", "/b", "/a"},
		{"etc/a", "/a", "/a"},
		{"var/www/vhosts/../../etc/a", "/a", "/a"},
	} {
		if got := nodeDeps(d, c[0], c[1], c[2]); got.Status != "unresolved" {
			t.Errorf("%v: %v", c, got)
		}
	}
}

func TestExposureSection(t *testing.T) {
	d := appsDeps(t)
	ok := func(s string, kv ...string) probe.Response {
		h := http.Header{}
		for i := 0; i+1 < len(kv); i += 2 {
			h.Add(kv[i], kv[i+1])
		}
		return probe.Response{Code: 200, Header: h, Body: []byte(s)}
	}
	d.Probe = probe.Fake{
		Responses: map[string]probe.Response{
			"lab-wp.test/":     ok("<html></html>", "Server", "nginx", "X-Powered-By", "PHP/8.4.28"),
			"lab-wp.test/.env": ok("DB_PASSWORD=hunter2\n"),
		},
		Defaults: map[string]probe.Response{"node.lab-php.test": ok("<!DOCTYPE html><html>Hello</html>")},
	}
	f, err := Exposure{}.Collect(context.Background(), d)
	if err != nil {
		t.Fatal(err)
	}
	sites := map[string]map[string]any{}
	for _, s := range f["sites"].([]any) {
		m := s.(map[string]any)
		sites[m["domain"].(string)] = m
	}
	if len(sites) != 5 {
		t.Fatalf("sites %v", sites)
	}
	wp := sites["lab-wp.test"]
	if wp["status"] != "ok" || len(wp["files"].([]any)) != 1 || !wp["headers"].(map[string]bool)["powered_by_version"] {
		t.Errorf("lab-wp.test %v", wp)
	}
	nd := sites["node.lab-php.test"]
	if nd["catch_all"] != true || len(nd["files"].([]any))+len(nd["info_pages"].([]any)) != 0 {
		t.Errorf("node %v", nd)
	}
	// The fake answers 404 to "/" of the other sites: still reachable.
	if sites["lab-mail.test"]["status"] != "ok" {
		t.Errorf("lab-mail %v", sites["lab-mail.test"])
	}
	if _, err := (Exposure{}).Collect(context.Background(), collect.Deps{Run: d.Run, FS: d.FS}); err == nil {
		t.Error("no prober must fail the section")
	}
}

func TestExposurePartialUnknownHostingAndPlainHTTP(t *testing.T) {
	d := appsDeps(t)
	run := d.Run
	d.Run = runnerFunc(func(ctx context.Context, id string, args ...string) (runner.Result, error) {
		res, err := run.Run(ctx, id, args...)
		if id == "site-info" && len(args) == 1 && args[0] == "lab-mail.test" {
			res.Stdout = []byte(strings.ReplaceAll(string(res.Stdout), "Hosting type:", "Type d'hebergement:"))
		}
		return res, err
	})
	d.Probe = probe.Fake{
		Responses: map[string]probe.Response{"lab-wp.test/": {Code: 200, Header: http.Header{}, Body: []byte("<html></html>")}},
		Fail:      map[string]bool{"lab-wp.test*": true},
	}
	f, err := Exposure{}.Collect(context.Background(), d)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, s := range f["sites"].([]any) {
		m := s.(map[string]any)
		got[m["domain"].(string)] = m["status"].(string)
	}
	if got["lab-wp.test"] != "partial" || got["lab-mail.test"] != "unknown" {
		t.Fatalf("statuses %v", got)
	}
}

type runnerFunc func(ctx context.Context, id string, args ...string) (runner.Result, error)

func (f runnerFunc) Run(ctx context.Context, id string, args ...string) (runner.Result, error) {
	return f(ctx, id, args...)
}

func TestLaravelHostileStringsDoNotBlockTheReport(t *testing.T) {
	d := appsDeps(t)
	m := d.FS.(fstest.MapFS)
	app := "var/www/vhosts/lab-php.test/10.0.0.1/"
	m[app+"artisan"] = &fstest.MapFile{}
	m[app+"composer.json"] = &fstest.MapFile{Data: []byte(`{"require":{"laravel/framework":"^12.0"}}`)}
	m[app+"composer.lock"] = &fstest.MapFile{Data: []byte(`{"packages":[{"name":"laravel/framework","version":"x10.0.0.2"}]}`)}
	m[app+".env"] = &fstest.MapFile{Data: []byte("APP_ENV=10.0.0.3\nAPP_DEBUG=false\n")}
	f, _ := Apps{}.Collect(context.Background(), d)
	var hostile map[string]any
	for _, l := range f["laravel"].([]any) {
		if l := l.(map[string]any); l["path"] == hiddenText {
			hostile = l
		}
	}
	if hostile == nil {
		t.Fatalf("hostile path must be hidden: %v", f["laravel"])
	}
	for _, k := range []string{"version", "app_env"} {
		if v, ok := hostile[k]; ok {
			t.Errorf("%s = %v, want absent", k, v)
		}
	}
	if bad := privacy.Check(report.Document{Sections: map[string]report.Section{"apps": {Facts: f}}}); len(bad) > 0 {
		t.Errorf("privacy check refuses %v", bad)
	}
}

func TestLockVersion(t *testing.T) {
	tests := []struct{ in, want string }{
		{"v12.76.0", "12.76.0"},
		{"12.0", "12.0"},
		{"11.0.0-beta1", "11.0.0-beta1"},
		{"x10.0.0.2", ""},
		{"1.2.3.4.5", ""},
		{"dev-main", ""},
		{"12.0.0-a@b.example", ""},
	}
	for _, tt := range tests {
		lock := `{"packages":[{"name":"laravel/framework","version":"` + tt.in + `"}]}`
		if got := lockVersion([]byte(lock), "laravel/framework"); got != tt.want {
			t.Errorf("lockVersion(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}

func TestEnvToken(t *testing.T) {
	tests := []struct{ in, want string }{
		{"production", "production"},
		{"local", "local"},
		{"staging_2", "staging_2"},
		{"10.0.0.1", ""},
		{"a b", ""},
		{"", ""},
		{strings.Repeat("a", 33), ""},
	}
	for _, tt := range tests {
		if got := envToken(tt.in); got != tt.want {
			t.Errorf("envToken(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}

func TestASiteTooLargeHidesNoneOfTheOthers(t *testing.T) {
	m := fstest.MapFS{}
	for i := range 50 {
		m[fmt.Sprintf("var/www/vhosts/big.test/httpdocs/f%d", i)] = &fstest.MapFile{}
	}
	m["var/www/vhosts/z.test/app/artisan"] = &fstest.MapFile{}
	m["var/www/vhosts/z.test/app/composer.json"] = &fstest.MapFile{Data: []byte(`{"require":{"laravel/framework":"^12.0"}}`)}
	d := appsDeps(t)
	d.FS = m
	defer func(n int) { laravelWalkLimit = n }(laravelWalkLimit)
	laravelWalkLimit = 20
	f, err := Apps{}.Collect(context.Background(), d)
	list, _ := f["laravel"].([]any)
	if err == nil || len(list) != 2 {
		t.Fatalf("laravel = %v, err %v", f["laravel"], err)
	}
	found, cut := list[0].(map[string]any), list[1].(map[string]any)
	if found["path"] != "var/www/vhosts/z.test/app" || cut["domain"] != "big.test" || cut["not_searched"] != true {
		t.Errorf("laravel = %v", list)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, _, ok := findLaravel(ctx, m); ok {
		t.Error("a search stopped by the time limit must be unknown")
	}
}

// slowProbe never answers for one site.
type slowProbe struct {
	probe.Fake
	slow string
}

func (p slowProbe) Get(ctx context.Context, ip, host, path string) (probe.Response, error) {
	if host == p.slow {
		<-ctx.Done()
		return probe.Response{}, ctx.Err()
	}
	return p.Fake.Get(ctx, ip, host, path)
}

func TestManySlowApplicationsDoNotUseTheTimeOfTheOthers(t *testing.T) {
	defer func(d time.Duration) { appSiteBudget = d }(appSiteBudget)
	appSiteBudget = 50 * time.Millisecond
	d := appsDeps(t)
	m := d.FS.(fstest.MapFS)
	for i := range 40 {
		app := fmt.Sprintf("var/www/vhosts/lab-php.test/laravel.lab-php.test/a%d/", i)
		m[app+"artisan"] = &fstest.MapFile{}
		m[app+"composer.json"] = &fstest.MapFile{Data: []byte(`{"require":{"laravel/framework":"^12.0"}}`)}
	}
	d.Probe = slowProbe{d.Probe.(probe.Fake), "laravel.lab-php.test"}
	start := time.Now()
	f, err := Apps{}.Collect(context.Background(), d)
	if took := time.Since(start); took > time.Second {
		t.Errorf("took %s", took)
	}
	if err == nil || !strings.Contains(err.Error(), "not enough time") {
		t.Errorf("the limit must be said: %v", err)
	}
	for _, l := range f["laravel"].([]any) {
		if ex, _ := l.(map[string]any)["exposed_files"].([]any); ex != nil {
			t.Errorf("not probed must stay unknown: %v", ex)
		}
	}
	if ex := f["node"].([]any)[0].(map[string]any)["exposed_files"].([]any); len(ex) != 2 {
		t.Errorf("the other site was not probed: %v", ex)
	}
}

func TestAppsBudgetEndsTheSection(t *testing.T) {
	defer func(d time.Duration) { appsBudget = d }(appsBudget)
	appsBudget = 0
	f, err := Apps{}.Collect(context.Background(), appsDeps(t))
	if err == nil || f["node"].([]any)[0].(map[string]any)["exposed_files"].([]any) != nil {
		t.Errorf("%v %v", f["node"], err)
	}
}

func TestExposedFilesHideTheFolderNameOfACustomer(t *testing.T) {
	d := appsDeps(t)
	m := d.FS.(fstest.MapFS)
	app := "var/www/vhosts/lab-php.test/laravel.lab-php.test/a@b.co/"
	m[app+"artisan"] = &fstest.MapFile{}
	m[app+"composer.json"] = &fstest.MapFile{Data: []byte(`{"require":{"laravel/framework":"^12.0"}}`)}
	d.Probe.(probe.Fake).Responses["laravel.lab-php.test/a@b.co/artisan"] = probe.Response{Code: 200, Header: http.Header{}, Body: []byte("#!/usr/bin/env php\n<?php\n")}
	f, _ := Apps{}.Collect(context.Background(), d)
	if bad := privacy.Check(report.Document{Sections: map[string]report.Section{"apps": {Facts: f}}}); len(bad) > 0 {
		t.Errorf("refused: %v", bad)
	}
	if b, _ := json.Marshal(f); !strings.Contains(string(b), `"(hidden)/artisan"`) {
		t.Errorf("the finding is lost: %s", b)
	}
}
