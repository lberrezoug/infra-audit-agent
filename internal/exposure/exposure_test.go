package exposure

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"agent/internal/probe"
)

func resp(code int, body string, kv ...string) probe.Response {
	h := http.Header{}
	for i := 0; i+1 < len(kv); i += 2 {
		h.Add(kv[i], kv[i+1])
	}
	return probe.Response{Code: code, Header: h, Body: []byte(body)}
}

const secretEnv = "APP_NAME=Lab\nAPP_KEY=base64:topsecret\nDB_PASSWORD=hunter2\n"

func TestCatchAllApplicationRaisesNothing(t *testing.T) {
	page := "<!DOCTYPE html><html><body>Hello from node</body></html>"
	p := probe.Fake{Defaults: map[string]probe.Response{"node.lab-php.test": resp(200, page, "X-Powered-By", "Phusion Passenger(R) 6.2.0")}}
	s := Look(context.Background(), p, "192.0.2.1", "node.lab-php.test", append(Common, Node("app.js")...))
	if !s.Reachable || !s.CatchAll {
		t.Fatalf("reachable %v catch-all %v", s.Reachable, s.CatchAll)
	}
	if len(s.Files) != 0 || len(s.InfoPages) != 0 {
		t.Fatalf("false alarm: files %v info %v", s.Files, s.InfoPages)
	}
	if !s.Headers["powered_by_version"] || s.Headers["hsts"] {
		t.Errorf("headers %v", s.Headers)
	}
}

func TestCatchAllJSONAnswerIsNotAFile(t *testing.T) {
	// An API that answers every address with the same JSON must not make
	// package.json look exposed, even if the JSON has "name" and "version".
	body := `{"name":"api","version":"1.0.0","status":"ok"}`
	p := probe.Fake{Defaults: map[string]probe.Response{"api.test": resp(200, body)}}
	s := Look(context.Background(), p, "192.0.2.1", "api.test", Node(""))
	if len(s.Files) != 0 {
		t.Fatalf("files %v", s.Files)
	}
}

func TestRecognisedFilesAndPages(t *testing.T) {
	p := probe.Fake{Responses: map[string]probe.Response{
		"a.test/":                         resp(200, "<html>home</html>", "Server", "Apache/2.4.58 (Ubuntu)", "Strict-Transport-Security", "max-age=63072000; includeSubDomains", "X-Content-Type-Options", "nosniff", "Content-Security-Policy", "frame-ancestors 'none'"),
		"a.test/.env":                     resp(200, secretEnv),
		"a.test/.git/HEAD":                resp(200, "ref: refs/heads/main\n"),
		"a.test/backup.sql":               resp(200, "-- MariaDB dump 10.19\n--\nCREATE TABLE `users` (\n"),
		"a.test/wp-config.php~":           resp(200, "<?php\ndefine( 'DB_NAME', 'wp' );\ndefine( 'DB_PASSWORD', 'x' );"),
		"a.test/info.php":                 resp(200, "<!DOCTYPE html><html><head><title>PHP 8.4.28 - phpinfo()</title>"),
		"a.test/server-status":            resp(200, "<!DOCTYPE HTML><html><head><title>Apache Status</title></head><body><h1>Apache Server Status for a.test</h1>"),
		"a.test/database/database.sqlite": resp(200, "SQLite format 3\x00\x10\x00"),
		"a.test/dump.sql":                 resp(200, "<html><body>Not found, but we answer 200</body></html> INSERT INTO"),
	}}
	checks := append(append([]Check{}, Common...), Laravel...)
	s := Look(context.Background(), p, "192.0.2.1", "a.test", checks)
	if s.CatchAll {
		t.Fatal("not a catch-all site")
	}
	got := strings.Join(s.Files, ",")
	if got != "git,env,wp_config_backup,sql_dump,/.env,/database/database.sqlite" {
		t.Errorf("files = %s", got)
	}
	if strings.Join(s.InfoPages, ",") != "phpinfo,server_status" {
		t.Errorf("info = %v", s.InfoPages)
	}
	for k, want := range map[string]bool{"hsts": true, "nosniff": true, "frame_protection": true, "csp": true, "server_version": true, "powered_by_version": false} {
		if s.Headers[k] != want {
			t.Errorf("%s = %v", k, s.Headers[k])
		}
	}
	b, _ := json.Marshal(s)
	for _, leak := range []string{"hunter2", "topsecret", "users", "refs/heads"} {
		if strings.Contains(string(b), leak) {
			t.Errorf("content leaked: %s", leak)
		}
	}
}

func TestForbiddenAndErrorPagesAreNotExposed(t *testing.T) {
	p := probe.Fake{Responses: map[string]probe.Response{
		"lab.test/":     resp(200, "<html></html>", "Server", "nginx", "X-Powered-By", "PleskLin"),
		"lab.test/.env": resp(403, "<html>403 Forbidden</html>"),
	}}
	s := Look(context.Background(), p, "192.0.2.1", "lab.test", Common)
	if len(s.Files)+len(s.InfoPages) != 0 {
		t.Fatalf("%v %v", s.Files, s.InfoPages)
	}
	if s.Headers["server_version"] || s.Headers["powered_by_version"] {
		t.Errorf("no version in 'nginx' or 'PleskLin': %v", s.Headers)
	}
}

func TestUnreachableSite(t *testing.T) {
	s := Look(context.Background(), probe.Fake{}, "", "x.test", Common)
	if s.Reachable || s.Files == nil {
		t.Fatalf("%+v", s)
	}
}

func TestNodeStartupFileName(t *testing.T) {
	if len(Node("../etc/passwd")) != 3 || len(Node("app.js")) != 4 {
		t.Fatal("startup file with a path must be ignored")
	}
	p := probe.Fake{Responses: map[string]probe.Response{
		"n.test/app.js": resp(200, "const http = require('http');\nhttp.createServer()"),
	}}
	files, _, _ := Files(context.Background(), p, "192.0.2.1", "n.test", Node("app.js"), nil)
	if strings.Join(files, ",") != "/app.js" {
		t.Fatalf("files %v", files)
	}
}

func TestProbeErrorsMakeThePartResultVisible(t *testing.T) {
	p := probe.Fake{
		Responses: map[string]probe.Response{"slow.test/": resp(200, "<html></html>")},
		Fail:      map[string]bool{"slow.test*": true},
	}
	s := Look(context.Background(), p, "192.0.2.1", "slow.test", Common)
	if !s.Reachable || s.Errors != len(Common)+1 {
		t.Fatalf("errors %d (canary + every check expected)", s.Errors)
	}
}

func TestFileServedAsWebPageIsNotAFile(t *testing.T) {
	p := probe.Fake{Responses: map[string]probe.Response{
		"a.test/.env":     resp(200, "APP_ENV=production\n", "Content-Type", "text/html; charset=UTF-8"),
		"a.test/info.php": resp(200, "<!DOCTYPE html><title>PHP 8.4 - phpinfo()</title>", "Content-Type", "text/html"),
		"a.test/dump.sql": resp(200, "\xef\xbb\xbf<!-- page -->\nINSERT INTO x"),
	}}
	files, info, _ := Files(context.Background(), p, "192.0.2.1", "a.test", Common, nil)
	if len(files) != 0 || strings.Join(info, ",") != "phpinfo" {
		t.Fatalf("files %v info %v", files, info)
	}
}

func TestStartupFileNameMustBePlain(t *testing.T) {
	for _, bad := range []string{"..", "a b.js", "app.js?x", "app.js#", ""} {
		if len(Node(bad)) != 3 {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestRefusedForNowIsNotProofOfAbsence(t *testing.T) {
	// 429 and 502-504 say nothing about the file; 403, 404 and 500 (the
	// application failed on that address) are what an attacker gets too.
	for _, tt := range []struct {
		code, errors int
	}{{403, 0}, {404, 0}, {410, 0}, {421, 1}, {429, 1}, {500, 0}, {503, 1}} {
		p := probe.Fake{Responses: map[string]probe.Response{
			"a.test/":     resp(200, "<html></html>"),
			"a.test/.env": resp(tt.code, ""),
		}, Defaults: map[string]probe.Response{"a.test": resp(404, "")}}
		s := Look(context.Background(), p, "192.0.2.1", "a.test", []Check{{ID: "env", Path: "/.env", Sig: Env}})
		if s.Errors != tt.errors || len(s.Files) != 0 {
			t.Errorf("%d: errors %d, want %d", tt.code, s.Errors, tt.errors)
		}
	}
}

func TestRootAndCanaryRefusedForNowArePartial(t *testing.T) {
	// The home page in maintenance (503) but other pages refused for now (429):
	// not the same answer everywhere, so the result stays partial.
	p := probe.Fake{Responses: map[string]probe.Response{"a.test/": resp(503, "")},
		Defaults: map[string]probe.Response{"a.test": resp(429, "")}}
	if s := Look(context.Background(), p, "192.0.2.1", "a.test", nil); !s.Reachable || s.Errors != 1 || s.Maintenance != 0 {
		t.Errorf("reachable %v errors %d maintenance %d, want 1 error (canary)", s.Reachable, s.Errors, s.Maintenance)
	}
}

func TestFailedProbesSayWhy(t *testing.T) {
	p := probe.Fake{Responses: map[string]probe.Response{
		"a.test/":     resp(200, "<html></html>"),
		"a.test/.env": resp(503, ""),
	}, Defaults: map[string]probe.Response{"a.test": resp(404, "")}}
	s := Look(context.Background(), p, "192.0.2.1", "a.test", []Check{{ID: "/.env", Path: "/.env", Sig: Env}})
	if len(s.Failed) != 1 || s.Failed[0] != "/.env: HTTP 503" {
		t.Fatalf("%v", s.Failed)
	}
}

func TestASiteInMaintenanceIsChecked(t *testing.T) {
	p := probe.Fake{Defaults: map[string]probe.Response{"a.test": resp(503, "<html>maintenance</html>")}}
	s := Look(context.Background(), p, "192.0.2.1", "a.test", []Check{{ID: "/.env", Path: "/.env", Sig: Env}})
	if s.Errors != 0 || s.Maintenance != 503 || len(s.Files) != 0 {
		t.Fatalf("%+v", s)
	}
}
