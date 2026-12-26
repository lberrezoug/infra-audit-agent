package collectors

import (
	"context"
	"encoding/json"
	"io/fs"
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

func asJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestSoftwareReadsDpkgBySource(t *testing.T) {
	fsys := fstest.MapFS{
		"var/lib/dpkg/status": file(`Package: openssh-server
Status: install ok installed
Source: openssh
Version: 1:10.0p1-7+deb13u1
Description: server
 Version: 9 is not a field here

Package: libssl3t64
Status: install ok installed
Source: openssl (3.5.1-1)
Version: 3.5.1-1+b1

Package: linux-image-6.12.41+deb13-amd64
Status: install ok installed
Source: linux-signed-amd64 (6.12.41+1)
Version: 6.12.41-1

Package: linux-image-6.8.0-60-generic
Status: install ok installed
Source: linux-signed-hwe-6.8
Version: 6.8.0-60.63~22.04.1

Package: oldthing
Status: deinstall ok config-files
Version: 1.0

Package: addr
Status: hold ok installed
Version: 1:9.2.0.4-1
`),
		"var/lib/docker/containers/abc/config.json": file("{}"),
	}
	f, err := Software{}.Collect(context.Background(), collect.Deps{FS: fsys, Run: runner.NewFake(nil)})
	if err != nil {
		t.Fatal(err)
	}
	got := asJSON(t, f["packages"])
	want := `[{"name":"addr","pkg_version":"1:9.2.0.4-1"},{"name":"linux","pkg_version":"6.12.41-1"},{"name":"linux-hwe-6.8","pkg_version":"6.8.0-60.63~22.04.1"},{"name":"openssh","pkg_version":"1:10.0p1-7+deb13u1"},{"name":"openssl","pkg_version":"3.5.1-1"}]`
	if got != want {
		t.Fatalf("packages\n got %s\nwant %s", got, want)
	}
	if s := asJSON(t, f["services"]); s != `[{"name":"openssh","pkg_version":"1:10.0p1-7+deb13u1"}]` {
		t.Fatalf("services %s", s)
	}
	if f["installed_total"] != 5 || f["containers"] != 1 {
		t.Fatalf("%v", f)
	}
	doc := report.Document{Sections: map[string]report.Section{"software": {Facts: f}}}
	if bad := privacy.Check(doc); len(bad) != 0 { // a version that looks like an address must not lose the audit
		t.Fatalf("refused by the privacy filter: %v", bad)
	}
}

func TestSoftwareReadsRPM(t *testing.T) {
	out := "bash\t0:5.1.8-9.el9\tAlmaLinux\nnginx\t1:1.28.0-1.el9.ngx\tNGINX Packaging\ngpg-pubkey\t0:1-2\t(none)\nweird\t0:1 2\tAlmaLinux\n"
	f, err := Software{}.Collect(context.Background(), collect.Deps{FS: fstest.MapFS{}, Run: runner.NewFake(map[string]runner.Result{"rpm-packages": {Stdout: []byte(out)}})})
	if err == nil || f["packages_unread"] != 1 {
		t.Fatalf("a package that cannot be read must be told: %v %v", f, err)
	}
	if got := asJSON(t, f["packages"]); got != `[{"name":"bash","pkg_version":"0:5.1.8-9.el9"},{"foreign":true,"name":"nginx","pkg_version":"1:1.28.0-1.el9.ngx"}]` {
		t.Fatal(got)
	}
	if _, err := (Software{}).Collect(context.Background(), collect.Deps{FS: fstest.MapFS{}, Run: runner.NewFake(nil)}); err == nil {
		t.Fatal("no list at all must be an error, never an empty list")
	}
}

func TestPlainWebReadsNginxAndApache(t *testing.T) {
	fsys := fstest.MapFS{
		"etc/nginx/nginx.conf": file(`http { # server { server_name commented.test; }
  log_format x '{ "a": "$host" }';
  include /etc/nginx/sites-enabled/*;
  include /etc/passwd;
}
stream { server { listen 25; server_name mail.test; } }`),
		"etc/nginx/sites-enabled/a": file(`server { listen 80; server_name shop.test www.shop.test; return 301 https://$host$request_uri; }
server { listen 443 ssl; listen [::]:443 ssl; server_name shop.test www.shop.test; include snippets/x.conf;
  location ~ ^/a{2}/ { deny all; } location / { try_files $uri ${uri}/ =404; } }
server { listen 8.8.8.8:80; server_name plain.test *.wild.test ~^re\d+$ localhost _; }
server { listen 80; server_name both.test; if ($host = both.test) { return 301 https://$host$request_uri; } }
server { listen 443 ssl; server_name both.test; }
server { listen 80; listen 443 ssl; server_name open.test; if ($request_uri ~ ^/admin) { return 301 https://$host$request_uri; } rewrite ^/old$ https://open.test/new; }`),
		"etc/nginx/snippets/x.conf": file(`location /api { return 200 "ok }"; }`),
		"etc/apache2/apache2.conf":  file("LoadModule ssl_module x\nLoadModule rewrite_module x\nIncludeOptional sites-enabled/*.conf\n"),
		"etc/apache2/sites-enabled/b.conf": file(`<VirtualHost *:80>
 ServerName apache.test
 ServerAlias www.apache.test
 Redirect permanent / https://apache.test/
</VirtualHost>
<IfModule mod_ssl.c>
<VirtualHost *:443>
 ServerName apache.test:443
 SSLEngine on
 <Directory /var/www>
  <IfModule mod_rewrite.c>
  </IfModule>
  RewriteRule ^ https://elsewhere.test/
 </Directory>
</VirtualHost>
</IfModule>
<VirtualHost *:80>
 ServerName part.test
 Redirect /old https://part.test/new
 RewriteRule ^/a$ https://part.test/b
 <Location />
 </Location>
 <Directory /srv>
  Redirect / https://part.test/
 </Directory>
</VirtualHost>`),
	}
	now := time.Date(2026, 12, 24, 0, 0, 0, 0, time.UTC)
	f, err := Web{Now: func() time.Time { return now }}.Collect(context.Background(), collect.Deps{FS: fsys, Run: runner.NewFake(nil), Probe: probe.Fake{}})
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, x := range f["sites"].([]any) {
		s := x.(map[string]any)
		got = append(got, strings.Join([]string{s["domain"].(string), s["server"].(string), asJSON(t, s["ssl"]), asJSON(t, s["https_redirect"])}, " "))
	}
	want := "apache.test apache true true|both.test nginx true true|open.test nginx true false|part.test apache false false|plain.test nginx false false|shop.test nginx true true"
	if strings.Join(got, "|") != want {
		t.Fatalf("\n got %s\nwant %s", strings.Join(got, "|"), want)
	}
	if f["panel"] != "none" {
		t.Fatal("panel")
	}
}

func TestWebConfNeverHangs(t *testing.T) {
	for _, s := range []string{"", "{", "}", "server {", `"`, `a "b`, `a\`, "include *;", strings.Repeat("a {", 5000), strings.Repeat("}", 5000), "http { server { server_name ${x}} }"} {
		fsys := fstest.MapFS{"etc/nginx/nginx.conf": file(s), "etc/nginx/loop.conf": file("include nginx.conf;"), "etc/httpd/conf/httpd.conf": file("<VirtualHost\nServerName\n</VirtualHost>\nInclude conf/httpd.conf\n" + s)}
		_, _ = plainWeb(context.Background(), collect.Deps{FS: fsys}, time.Now())
	}
}

func TestOpenRelay(t *testing.T) {
	safe := "permit_mynetworks, reject_unauth_destination"
	for _, c := range []struct {
		nets, relay, rcpt string
		open              bool
	}{
		{"127.0.0.0/8 [::1]/128", safe, "", false},
		{"127.0.0.0/8", "", "permit_sasl_authenticated, defer_unauth_destination", false},
		{"0.0.0.0/0", safe, "", true},
		{"127.0.0.0/8", "permit", "", true},
		{"127.0.0.0/8", "permit_mynetworks reject", "", false},
		{"127.0.0.0/8", "permit, reject_unauth_destination", "", true},
		{"127.0.0.0/8", "permit", safe, false},
		{"127.0.0.0/8", "${{$compatibility_level} <level {1} ? {} : {permit_mynetworks, permit_sasl_authenticated, defer_unauth_destination}}", "", false}, // default of Postfix 3.10
	} {
		if got := openRelay(map[string]string{"mynetworks": c.nets, "smtpd_relay_restrictions": c.relay, "smtpd_recipient_restrictions": c.rcpt}); got != c.open {
			t.Errorf("%+v: %v", c, got)
		}
	}
}

func TestDatabaseWithoutPlesk(t *testing.T) {
	fsys := fstest.MapFS{"usr/bin/mariadb": file("")}
	run := runner.NewFake(map[string]runner.Result{
		"mariadb-db-version": {Stdout: []byte("11.8.3-MariaDB-0+deb13u1 from Debian\n")}, "mariadb-db-variables": {Stdout: []byte("slow_query_log\tOFF\n")}, "mariadb-db-empty-passwords": {Stdout: []byte("0\n")}})
	f, err := Database{}.Collect(context.Background(), collect.Deps{FS: fsys, Run: run})
	if err != nil || f["engine"] != "MariaDB" || f["engine_version"] != "11.8.3" || f["slow_query_log"] != false || f["users_without_password"] != 0 || f["panel"] != "none" {
		t.Fatalf("%v %v", f, err)
	}
}

func TestPlainBackups(t *testing.T) {
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	at := func(h int, s string) *fstest.MapFile {
		return &fstest.MapFile{Data: []byte(s), ModTime: now.Add(-time.Duration(h) * time.Hour)}
	}
	b := Backups{Now: func() time.Time { return now }}
	system := fstest.MapFS{"var/backups/dpkg.status.1.gz": at(2, "x"), "var/backups/apt.extended_states.0": at(2, "x"), "etc/cron.daily/dpkg": file("backup of dpkg"),
		"backup/empty.tar.gz": at(1, "")}
	f, err := b.Collect(context.Background(), collect.Deps{FS: system})
	if err != nil || f["scheduled"] != false || f["latest_file_age_h"] != nil || len(f["tools"].([]any)) != 0 {
		t.Fatalf("the files of the system are not a backup: %v %v", f, err)
	}
	full := fstest.MapFS{"usr/bin/restic": file(""), "srv/backups/db/2026/a.sql.gz": at(30, "x"), "srv/backups/b.tar": at(99, "x"), "etc/cron.d/job": file("# backup off\n0 3 * * * root restic backup /srv\n")}
	f, err = b.Collect(context.Background(), collect.Deps{FS: full})
	if err != nil || f["scheduled"] != true || f["latest_file_age_h"] != 30 || asJSON(t, f["tools"]) != `["restic"]` {
		t.Fatalf("%v %v", f, err)
	}
}

func TestPlainBackupsSayWhatWasNotRead(t *testing.T) {
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	b := Backups{Now: func() time.Time { return now }}
	link := func(to string) *fstest.MapFile {
		return &fstest.MapFile{Data: []byte(to), Mode: fs.ModeSymlink | 0o777}
	}
	f, err := b.Collect(context.Background(), collect.Deps{FS: fstest.MapFS{"etc/cron.d/big": file(strings.Repeat("#", maxCronFile+1))}})
	if _, known := f["scheduled"]; known || err == nil {
		t.Errorf("a task that was not read is not \"none\": %v %v", f, err)
	}
	f, err = b.Collect(context.Background(), collect.Deps{FS: fstest.MapFS{"backup": link("/"), "etc/passwd": file("")}})
	if err != nil || f["scheduled"] != false {
		t.Errorf("%v %v", f, err)
	}
	f, err = b.Collect(context.Background(), collect.Deps{FS: fstest.MapFS{"backup": link("disk2/copies"), "disk2/copies/a.tar": {Data: []byte("x"), ModTime: now.Add(-3 * time.Hour)},
		"etc/cron.daily/save": link("save.sh"), "etc/cron.daily/save.sh": file("restic backup /srv")}})
	if err != nil || f["latest_file_age_h"] != 3 || f["scheduled"] != true {
		t.Errorf("links: %v %v", f, err)
	}
}

func TestPostfixLocalOnly(t *testing.T) {
	for v, want := range map[string]bool{"loopback-only": true, "localhost": true, "127.0.0.1, [::1]": true, "all": false, "": false, "127.0.0.1, 192.0.2.1": false} {
		if localOnly(v) != want {
			t.Errorf("%q", v)
		}
	}
}

func TestDpkgTellsPackagesOfAnotherRepository(t *testing.T) {
	for _, c := range []struct {
		version, maintainer string
		foreign             bool
	}{
		{"1.26.3-3+deb13u12", "Debian Nginx Maintainers <x@alioth-lists.debian.net>", false},
		{"1:10.11.14-0ubuntu0.24.04.1", "Ubuntu Developers <ubuntu-devel-discuss@lists.ubuntu.com>", false},
		{"2.38.1-5~bpo12+1", "Debian <x@debian.org>", false},
		{"156.0.8078.108-1~deb13u1", "Debian Chromium Team <chromium@packages.debian.org>", false},
		{"2.0.12-1ubuntu3", "Ubuntu Developers <x@lists.ubuntu.com>", false},
		{"8.4.29-1+0~20261220.61+debian13~1.gbp5c5a2d", "Debian PHP Maintainers <x@debian.org>", true},
		{"8.3.20-1+ubuntu24.04.1+deb.sury.org+1", "Debian PHP Maintainers <x@debian.org>", true},
		{"1:11.4.5+maria~deb13", "MariaDB Developers <x@lists.mariadb.org>", true},
		{"1.30.1-1~trixie", "NGINX Packaging <nginx-packaging@f5.com>", true},
		{"5:28.3.0-1~debian.13~trixie", "Docker <support@docker.com>", true},
		{"17.5-1.pgdg130+1", "Debian PostgreSQL Maintainers <x@debian.org>", true},
		{"22.17.0-1nodesource1", "x", true},
		{"8.4.6-1debian13", "MySQL Release Engineering <mysql-build@oss.oracle.com>", true},
		{"1.30.9-v.ubuntu.24.04+p18.0.82.9+t261222.0211", "Plesk <info@plesk.com>", true},
		{"32.8.14-2", "CloudLinux Packaging Team <packager@cloudlinux.com>", true},
	} {
		if got := dpkgPackage(map[string]string{"Package": "x", "Version": c.version, "Maintainer": c.maintainer}).foreign; got != c.foreign {
			t.Errorf("%s: foreign = %v", c.version, got)
		}
	}
}
