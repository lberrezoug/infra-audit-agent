package collectors

import (
	"context"
	"encoding/json"
	"strings"
	"syscall"
	"testing"
	"testing/fstest"
	"time"

	"agent/internal/runner"
)

func TestSiteLog(t *testing.T) {
	for path, want := range map[string]bool{
		"/var/www/vhosts/shop.example/logs/access_log.processed":             true,
		"/var/www/vhosts/shop.example/logs/blog.shop.example/error_log":      true,
		"/var/www/vhosts/system/shop.example/logs/proxy_access_ssl_log.1.gz": true,
		"/var/www/vhosts/shop.example/logs/access_log.php":                   false,
		"/var/www/vhosts/shop.example/logs/access_log.processed.php":         false,
		"/var/www/vhosts/shop.example/logs/shell.php":                        false,
		"/var/www/vhosts/shop.example/httpdocs/logs/access_log":              false,
		"/var/www/vhosts/shop.example/httpdocs/error_log":                    false,
	} {
		if siteLogRe.MatchString(path) != want {
			t.Errorf("%s: want %v", path, want)
		}
	}
}

func TestMalwareDetails(t *testing.T) {
	items, logs := malwareDetails(fstest.MapFS{"var/www/vhosts/shop.example/logs/access_log.processed": {Mode: 0o644, Sys: &syscall.Stat_t{}}}, []byte(`{"items": [
		{"status": "found", "file": "/var/www/vhosts/shop.example/logs/access_log.processed", "type": "SMW-INJ-18355-php.bkdr.upldr-8"},
		{"status": "found", "file": "/var/www/vhosts/shop.example/httpdocs/x.php", "type": "bad signature <b>"},
		{"status": "found", "file": "/tmp/x", "type": "SMW-1"},
		{"status": "found", "file": "/var/www/vhosts/shop.example/logs/../error_log", "type": "SMW-3"},
		{"status": "cleanup_done", "file": "/var/www/vhosts/old.example/httpdocs/y.php", "type": "SMW-2"}]}`))
	b, _ := json.Marshal(items)
	want := `[{"domain":"shop.example","place":"log","signature":"SMW-INJ-18355-php.bkdr.upldr-8"},{"domain":"shop.example","place":"site"},{"place":"other","signature":"SMW-1"},{"domain":"shop.example","place":"site","signature":"SMW-3"}]`
	if string(b) != want || logs != 1 {
		t.Errorf("got %s, %d logs", b, logs)
	}
	if strings.Contains(string(b), "x.php") {
		t.Error("the path must stay on the server")
	}
}

func TestLastFullScan(t *testing.T) {
	now := time.Unix(1797900000, 0)
	scan := func(path, kind, completed, err string, files string) string {
		return `{"path": "` + path + `", "scan_type": "` + kind + `", "completed": ` + completed + `, "error": ` + err + `, "total_resources": ` + files + `, "resource_type": "file", "scan_status": "stopped"}`
	}
	all := scan("/var/www/vhosts/*", "on-demand", "1796207264", "null", "114288")
	a := scan("/var/www/vhosts/a.example", "background", "1796174432", "null", "39")
	b := scan("/var/www/vhosts/b.example", "background", "1796174399", "null", "51")
	old := scan("/var/www/vhosts/b.example", "background", "1793582399", "null", "900")
	for _, c := range []struct{ name, in, want string }{
		{"every site at once", all + "," + a + "," + b, `{"age_days":19,"done":true,"files":114288,"last_at":"2026-12-02T10:27:44Z","read":true}`},
		{"scheduled, site by site", a + "," + b + "," + old, `{"age_days":19,"done":true,"files":90,"last_at":"2026-12-02T01:20:32Z","read":true}`},
		{"never", "", `{"done":false,"read":true}`},
		{"one folder by hand", scan("/var/www/vhosts/a.example", "on-demand", "1796207264", "null", "3"), `{"done":false,"read":true}`},
		{"another folder", scan("/tmp/*", "on-demand", "1796207264", "null", "3"), `{"done":false,"read":true}`},
		{"still running", scan("/var/www/vhosts/*", "on-demand", "null", "null", "3"), `{"done":false,"read":true}`},
		{"failed", scan("/var/www/vhosts/*", "on-demand", "1796207264", `"timeout"`, "3"), `{"done":false,"read":true}`},
	} {
		got, ok := lastFullScan([]byte(`{"items": [`+c.in+`]}`), now)
		if j, _ := json.Marshal(got); !ok || string(j) != c.want {
			t.Errorf("%s: got %s", c.name, j)
		}
	}
	for _, in := range []string{"", "{}", "EULA not accepted"} {
		if _, ok := lastFullScan([]byte(in), now); ok {
			t.Errorf("%q must stay unread", in)
		}
	}
}

func TestScanSchedule(t *testing.T) {
	for in, want := range map[string]string{
		`{"items": {"MALWARE_SCAN_SCHEDULE": {"interval": "month"}}}`:              "month",
		`{"items": {"MALWARE_SCAN_SCHEDULE": {"interval": "none"}}}`:               "none",
		`{"items": {"MALWARE_SCAN_SCHEDULE": {"interval": "admin@shop.example"}}}`: "",
		`not json`: "",
	} {
		if got := scanSchedule([]byte(in)); got != want {
			t.Errorf("%s: got %q", in, got)
		}
	}
}

func TestAntivirusScanFacts(t *testing.T) {
	f, _ := Security{}.Collect(context.Background(), labDeps(t))
	if j, _ := json.Marshal(f["antivirus_scan"]); string(j) != `{"done":false,"read":true,"schedule":"month"}` {
		t.Errorf("lab never scanned: %s", j)
	}
	d := labDeps(t)
	lab := d.Run
	d.Run = runnerFunc(func(ctx context.Context, id string, args ...string) (runner.Result, error) {
		if id == "imunify-version" || id == "imunify-scans" || id == "imunify-config" {
			return runner.Result{}, context.DeadlineExceeded
		}
		return lab.Run(ctx, id, args...)
	})
	f, _ = Security{}.Collect(context.Background(), d)
	if j, _ := json.Marshal(f["antivirus_scan"]); string(j) != `{"read":false}` {
		t.Errorf("unreadable: %s", j)
	}
	if f["imunify_version"] != "8.12.1" {
		t.Errorf("version from the list: %v", f["imunify_version"])
	}
}
