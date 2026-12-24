package collectors

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"agent/internal/collect"
	"agent/internal/probe"
	"agent/internal/procmem"
)

func webDeps(t *testing.T) (d collect.Deps) {
	d = labDeps(t)
	d.Probe = probe.Fake{Certs: map[string]probe.Cert{
		"lab-mail.test": {NotAfter: time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC), Issuer: "lab-mail.test", SelfSigned: true},
	}}
	return d
}

func TestWebFromLab(t *testing.T) {
	f, err := Web{Now: func() time.Time { return time.Date(2026, 12, 8, 0, 0, 0, 0, time.UTC) }}.Collect(context.Background(), webDeps(t))
	if err != nil {
		t.Fatal(err)
	}
	if f["nginx_worker_processes"] != "auto" || f["http3_enabled"] != false {
		t.Errorf("nginx=%v http3=%v", f["nginx_worker_processes"], f["http3_enabled"])
	}
	sites := map[string]map[string]any{}
	for _, s := range f["sites"].([]any) {
		m := s.(map[string]any)
		sites[m["domain"].(string)] = m
	}
	if len(sites) != 5 {
		t.Fatalf("sites = %v", sites)
	}
	if s := sites["lab-php.test"]; s["php_handler"] != "plesk-php74-fpm" || s["php_version"] != "7.4" {
		t.Errorf("lab-php = %v", s)
	}
	if s := sites["lab-wp.test"]; s["nginx_cache"] != true || s["https_redirect"] != true || s["ssl"] != true {
		t.Errorf("lab-wp = %v", s)
	}
	cert := sites["lab-mail.test"]["certificate"].(map[string]any)
	if cert["self_signed"] != true || cert["days_left"] != -310 {
		t.Errorf("cert = %v", cert)
	}
	if _, ok := sites["lab-wp.test"]["owner"]; ok {
		t.Error("owner must not be exported")
	}
	var v74 map[string]any
	for _, h := range f["php_handlers"].([]any) {
		if m := h.(map[string]any); m["id"] == "plesk-php74-fpm" {
			v74 = m
		}
	}
	if v74 == nil || v74["version"] != "7.4.33" || v74["enabled"] != true {
		t.Errorf("php74 = %v", v74)
	}
	pools := f["fpm_pools"].([]any)
	if len(pools) != 5 || pools[0].(map[string]any)["max_children"] == nil {
		t.Errorf("pools = %v", pools)
	}
	if ini := f["php_ini"].([]any); len(ini) != 3 || ini[0].(map[string]any)["expose_php"] != true {
		t.Errorf("php_ini = %v", ini)
	}
	pb := f["perf_booster"].([]any)
	if len(pb) == 0 {
		t.Errorf("perf_booster empty")
	}
}

func TestWebCapacityFromLab(t *testing.T) {
	f, err := Web{}.Collect(context.Background(), webDeps(t))
	if err != nil {
		t.Fatal(err)
	}
	m := f["fpm_measure"].(map[string]any)
	if m["status"] != "ok" || m["masters_mb"] != 127 || m["unknown_pool_workers"] != 0 {
		t.Errorf("measure = %v", m)
	}
	pools := map[string]map[string]any{}
	for _, p := range f["fpm_pools"].([]any) {
		pools[p.(map[string]any)["domain"].(string)] = p.(map[string]any)
	}
	wp := pools["lab-wp.test"]
	if wp["workers"] != 3 || wp["worker_mb_avg"] != 13.7 || wp["worker_mb_max"] != 13.7 || wp["memory_limit_mb"] != 128 {
		t.Errorf("lab-wp = %v", wp)
	}
	if idle := pools["lab-php.test"]; idle["workers"] != 0 || idle["worker_mb_avg"] != nil {
		t.Errorf("idle pool = %v", idle)
	}
	if a := f["apache"].(map[string]any); a["mpm"] != "event" || a["max_request_workers"] != 150 {
		t.Errorf("apache = %v", a)
	}
	if f["nginx_gzip"] != false {
		t.Errorf("gzip = %v", f["nginx_gzip"])
	}
}

func TestParseMemoryLimit(t *testing.T) {
	for in, want := range map[string]int{"128M": 128, "1G": 1024, "524288K": 512, "268435456": 256, "-1": -1, "256m": 256} {
		if got, ok := parseMemoryLimit(in); !ok || got != want {
			t.Errorf("%q = %d %v", in, got, ok)
		}
	}
	for _, in := range []string{"", "abc", "0", "-5M", "99999999999G"} {
		if _, ok := parseMemoryLimit(in); ok {
			t.Errorf("%q accepted", in)
		}
	}
}

func TestPoolMemoryLimitOverride(t *testing.T) {
	d := webDeps(t)
	fsys := d.FS.(fstest.MapFS)
	fsys["opt/plesk/php/8.4/etc/php-fpm.d/lab-wp.test.conf"] = &fstest.MapFile{Data: []byte("[lab-wp.test]\npm = static\npm.max_children = 4\nphp_value[memory_limit] = 512M\n")}
	fsys["var/www/vhosts/system/laravel.lab-php.test/etc/php.ini"] = &fstest.MapFile{Data: []byte("memory_limit = 1G\n")}
	pools, _ := fpmPools(fsys)
	got := map[string]any{}
	for _, p := range pools {
		got[p["domain"].(string)] = p["memory_limit_mb"]
	}
	if got["lab-wp.test"] != 512 || got["laravel.lab-php.test"] != 1024 || got["lab-php.test"] != 128 {
		t.Errorf("limits = %v", got)
	}
}

func TestPoolWithUnreadableMaxChildren(t *testing.T) {
	fsys := fstest.MapFS{
		"opt/plesk/php/8.4/etc/php-fpm.d/a.example.conf": &fstest.MapFile{Data: []byte("[a.example]\npm.max_children = 20 ; comment\n")},
		"var/www/vhosts/system/a.example/etc/php.ini":    &fstest.MapFile{Data: []byte("memory_limit = 128M\nmemory_limit = 256M\n")},
	}
	pools, _ := fpmPools(fsys)
	p := pools[0]
	if _, ok := p["max_children"]; ok || p["memory_limit_mb"] != 256 {
		t.Errorf("pool = %v", p)
	}
}

func TestPoolUserIsNotExported(t *testing.T) {
	f, _ := Web{}.Collect(context.Background(), webDeps(t))
	for _, p := range f["fpm_pools"].([]any) {
		if _, ok := p.(map[string]any)["user"]; ok {
			t.Errorf("user exported: %v", p)
		}
	}
}

func TestWebUsesTheAuditLongObservation(t *testing.T) {
	d := webDeps(t)
	d.Procs = procmem.Start(d.FS, time.Millisecond)
	time.Sleep(10 * time.Millisecond)
	f, _ := Web{}.Collect(context.Background(), d)
	m := f["fpm_measure"].(map[string]any)
	if m["status"] != "ok" || m["samples"].(int) < 2 || m["mem_used_mb"] != 1295 {
		t.Errorf("measure = %v", m)
	}
	for _, p := range f["fpm_pools"].([]any) {
		if p := p.(map[string]any); p["domain"] == "lab-wp.test" && (p["workers_seen"] != 3 || p["workers"] != 3) {
			t.Errorf("lab-wp = %v", p)
		}
	}
	d.Procs.Stop() // a second Stop is harmless
}

func TestPoolWithoutDomainDoesNotExportUser(t *testing.T) {
	d := webDeps(t)
	d.FS.(fstest.MapFS)["opt/plesk/php/8.4/etc/php-fpm.d/zz-noheader.conf"] = &fstest.MapFile{Data: []byte("user = jdoe\npm = ondemand\n")}
	f, _ := Web{}.Collect(context.Background(), d)
	b, _ := json.Marshal(f["fpm_pools"])
	if strings.Contains(string(b), "jdoe") || strings.Contains(string(b), `"user"`) {
		t.Errorf("user exported: %s", b)
	}
}

func TestCertificateIssuerChosenByASiteIsHidden(t *testing.T) {
	for issuer, want := range map[string]string{"admin@example.com": hiddenText, "192.0.2.10": hiddenText, "Let's Encrypt": "Let's Encrypt"} {
		d := collect.Deps{Probe: probe.Fake{Certs: map[string]probe.Cert{"a.test": {Issuer: issuer}}}}
		if got := certificate(context.Background(), d, "127.0.0.1", "a.test", time.Now())["issuer"]; got != want {
			t.Errorf("%s: %v", issuer, got)
		}
	}
}
