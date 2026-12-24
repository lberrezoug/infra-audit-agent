package collectors

import (
	"context"
	"io/fs"
	"syscall"
	"testing"
	"testing/fstest"
	"time"

	"agent/internal/collect"
	"agent/internal/scan"
)

func text(s string) *fstest.MapFile { return &fstest.MapFile{Data: []byte(s)} }

const shell = "<?php @eval(base64_decode('ZWNobyAndGVzdCc7')); ?>"

func scanPlain(m fstest.MapFS) scan.Result {
	return siteFiles(context.Background(), collect.Deps{FS: m}, time.Now(), scan.DefaultLimits)
}

func TestSiteFilesWithoutPanelFollowsTheWebServer(t *testing.T) {
	m := fstest.MapFS{
		"etc/nginx/nginx.conf": text("http { include /etc/nginx/sites/*; }"),
		// The folder is a link to the latest release.
		"etc/nginx/sites/a":                    text("server { server_name shop.example.test; root /var/www/shop/current/public; }"),
		"etc/nginx/sites/b":                    text("server { listen 80 default_server; server_name _; root /var/www/html; location /f { alias /var/www/one.txt; } }"),
		"etc/nginx/sites/c":                    text("server { server_name api.example.test; location / { proxy_pass http://127.0.0.1:3000; } }"),
		"var/www/shop/current":                 {Data: []byte("releases/7"), Mode: fs.ModeSymlink | 0o777},
		"var/www/shop/releases/7/public/x.php": text(shell),
		"var/www/html/index.php":               text("<?php echo 1;"),
		"var/www/one.txt":                      text("x"),
		"var/www/other/y.php":                  text(shell), // served by no site
	}
	r := scanPlain(m)
	if r.Status != scan.StatusOK || len(r.Sites) != 2 {
		t.Fatalf("got %+v", r)
	}
	for _, s := range r.Sites {
		if want := map[string]int{"shop.example.test": 1, "other": 0}[s.Domain]; s.Suspicious != want || s.PHPFiles != 1 {
			t.Errorf("%s: %+v", s.Domain, s)
		}
	}
}

func TestSiteFilesApache(t *testing.T) {
	r := scanPlain(fstest.MapFS{
		"etc/httpd/conf/httpd.conf": text("DocumentRoot \"/var/www/html\"\n<VirtualHost *:80>\nServerName www.example.test\nDocumentRoot /srv/images/site\n</VirtualHost>\n"),
		"var/www/html/a.php":        text(shell),
		"srv/images/site/index.php": text("<?php echo 1;"), // "images" above the site is not a folder of the site
	})
	if r.Status != scan.StatusOK || len(r.Sites) != 2 || r.Sites[0].Suspicious != 1 || r.Sites[1].PHPInStaticDirs != 0 {
		t.Fatalf("got %+v", r)
	}
}

func TestSiteFilesNeverSaysNothingFoundWhenNotRead(t *testing.T) {
	conf := func(root string) fstest.MapFS {
		return fstest.MapFS{"etc/nginx/nginx.conf": text("http { server { server_name a.example.test; root " + root + "; } }"),
			"etc/x.php": text(shell), "var/www/a/index.php": text("<?php"), "loop": {Data: []byte("loop"), Mode: fs.ModeSymlink | 0o777}}
	}
	for _, root := range []string{"/", "/etc", "/var", "/proc/1", "/var/www/$host", "/loop", "/var/www/../../etc"} {
		m := conf(root)
		m["proc/1/x"] = text("")
		if r := scanPlain(m); r.Status == scan.StatusOK || r.Status == scan.StatusNoSite || r.FilesScanned != 0 {
			t.Errorf("%s: %+v", root, r)
		}
	}
	if r := scanPlain(fstest.MapFS{"etc/passwd": text("")}); r.Status != scan.StatusNoSite {
		t.Errorf("no web server: %+v", r)
	}
	// The folder of the only site is not there: perhaps a disk that is not mounted.
	if r := scanPlain(conf("/var/www/gone")); r.Status != scan.StatusMissing {
		t.Errorf("missing folder: %+v", r)
	}
	// Another control panel keeps its own folders: unknown, never "no site".
	m := conf("/var/www/a")
	m["usr/local/cpanel/version"] = text("")
	if r := scanPlain(m); r.Status != scan.StatusMissing {
		t.Errorf("cPanel: %+v", r)
	}
}

func TestSiteFilesOfSettingsKeptElsewhere(t *testing.T) {
	php := text("<?php echo 1;")
	for name, c := range map[string]struct {
		m    fstest.MapFS
		want scan.Status
		n    int
	}{
		"root set for every site": {fstest.MapFS{"etc/nginx/nginx.conf": text("http { root /srv/web; server { server_name a.example.test; } }"), "srv/web/a.php": php}, scan.StatusOK, 1},
		"settings of a package":   {fstest.MapFS{"etc/nginx/nginx.conf": text("http { include /etc/pma/nginx.conf; }"), "etc/pma/nginx.conf": text("server { root /usr/share/pma; }"), "usr/share/pma/a.php": php}, scan.StatusOK, 1},
		"settings not read":       {fstest.MapFS{"etc/nginx/nginx.conf": text("http { include /home/a/nginx.conf; }")}, scan.StatusMissing, 0},
		"Include of a folder":     {fstest.MapFS{"etc/httpd/conf/httpd.conf": text("Include conf.d"), "etc/httpd/conf.d/a.conf": text("DocumentRoot /srv/web"), "srv/web/a.php": php}, scan.StatusOK, 1},
		"stray brace":             {fstest.MapFS{"etc/nginx/nginx.conf": text("} http { server { root /srv/web; } }"), "srv/web/a.php": php}, scan.StatusMissing, 0},
		"another web server":      {fstest.MapFS{"etc/caddy/Caddyfile": text("a.example.test")}, scan.StatusMissing, 0},
	} {
		if r := scanPlain(c.m); r.Status != c.want || len(r.Sites) != c.n {
			t.Errorf("%s: %+v", name, r)
		}
	}
}

// The owner of a website cannot send the audit, which runs as root, elsewhere.
func TestSiteFilesIgnoreLinksOfAWebsiteOwner(t *testing.T) {
	link := func(to string, uid uint32) *fstest.MapFile {
		return &fstest.MapFile{Data: []byte(to), Mode: fs.ModeSymlink | 0o777, Sys: &syscall.Stat_t{Uid: uid}}
	}
	for _, c := range []struct {
		to   string
		uid  uint32
		want scan.Status
	}{{"/root/private", 1000, scan.StatusMissing}, {"../../root/private", 1000, scan.StatusMissing}, {"www", 1000, scan.StatusOK}, {"/root/private", 0, scan.StatusOK}} {
		m := fstest.MapFS{"etc/nginx/nginx.conf": text("http { server { server_name a.example.test; root /home/alice/public_html; } }"),
			"home/alice/public_html": link(c.to, c.uid), "home/alice/www/a.php": text("<?php"), "root/private/a.php": text("<?php")}
		if r := scanPlain(m); r.Status != c.want {
			t.Errorf("%s by %d: %+v", c.to, c.uid, r)
		}
	}
}
