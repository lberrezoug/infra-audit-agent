package collectors

import (
	"context"
	"io/fs"
	"strings"
	"syscall"
	"testing"
	"testing/fstest"
	"time"

	"agent/internal/collect"
	"agent/internal/privacy"
	"agent/internal/probe"
	"agent/internal/report"
	"agent/internal/runner"
)

func linkTo(to string) *fstest.MapFile {
	return &fstest.MapFile{Data: []byte(to), Mode: fs.ModeSymlink | 0o777, Sys: &syscall.Stat_t{}}
}

func plainFacts(t *testing.T, fsys fstest.MapFS, p probe.Fake) map[string]any {
	t.Helper()
	f, err := plainWeb(context.Background(), collect.Deps{FS: fsys, Run: runner.NewFake(nil), Probe: p}, time.Date(2026, 12, 26, 0, 0, 0, 0, time.UTC))
	if f == nil {
		t.Fatal(err)
	}
	doc := report.Document{Sections: map[string]report.Section{"web": {Facts: f}}}
	if bad := privacy.Check(doc); len(bad) != 0 {
		t.Fatalf("refused by the privacy filter: %v", bad)
	}
	return f
}

// As Debian ships it, with the site of its documentation.
func goodNginx() fstest.MapFS {
	return fstest.MapFS{
		"etc/nginx/nginx.conf": text(`user www-data; worker_processes auto; events { worker_connections 768; }
http { server_tokens off; gzip on; client_max_body_size 20m; ssl_protocols TLSv1.2 TLSv1.3;
 upstream app { server 127.0.0.1:3000; server localhost:3001; server 192.0.2.7:80; }
 include /etc/nginx/sites-enabled/*; }`),
		"etc/nginx/snippets/php.conf": text("location ~ \\.php$ { include fastcgi.conf; fastcgi_pass unix:/run/php/php-fpm.sock; }"),
		"etc/nginx/fastcgi.conf":      text("fastcgi_param A b;"),
		"etc/nginx/sites-enabled/shop": text(`server { listen 443 ssl; server_name shop.example.test; root /var/www/shop/public;
 ssl_certificate /etc/letsencrypt/live/shop.example.test/fullchain.pem; include snippets/php.conf; }`),
		"etc/nginx/sites-enabled/api": text(`server { listen 443 ssl; server_name api.example.test; ssl_certificate /etc/ssl/bought.pem; location / { proxy_pass http://app; } }`),
		"etc/nginx/sites-enabled/status": text(`server { listen 127.0.0.1:81; server_name status.example.test; location / { stub_status; } }
server { server_name plain.example.test; root /srv/plain; location /nginx_status { stub_status; allow 127.0.0.1; deny all; } }`),
		"run/php/php-fpm.sock":                                 linkTo("/etc/alternatives/php-fpm.sock"),
		"etc/alternatives/php-fpm.sock":                        linkTo("/run/php/php8.4-fpm.sock"),
		"run/php/php8.4-fpm.sock":                              text(""),
		"usr/sbin/php-fpm8.4":                                  text(""),
		"etc/php/8.4/fpm/php.ini":                              text("expose_php = Off\ndisplay_errors = Off ; production\nmemory_limit = 256M\nupload_max_filesize = 20M\npost_max_size = 25M\n"),
		"etc/php/8.4/fpm/conf.d/10-opc.ini":                    text("zend_extension=opcache.so\n"),
		"etc/php/8.4/fpm/pool.d/www.conf":                      text("[www]\nuser = www-data\nlisten = /run/php/php8.4-fpm.sock\npm = dynamic\npm.max_children = 5\n[shop]\nuser = $pool\nlisten = 127.0.0.1:9001\npm = static\npm.max_children = 8\nphp_admin_value[memory_limit] = 128M\n"),
		"etc/php/8.2/fpm/php.ini":                              text("display_errors = On\n"), // removed from the server, its settings stay
		"etc/php/8.2/fpm/pool.d/www.conf":                      text("[www]\nuser = root\nlisten = /run/php/php8.2-fpm.sock\n"),
		"etc/letsencrypt/renewal/shop.example.test.conf":       text("authenticator = nginx\n"),
		"etc/systemd/system/timers.target.wants/certbot.timer": text(""),
		"etc/cron.d/certbot":                                   text("0 */12 * * * root test -x /usr/bin/certbot -a \\! -d /run/systemd/system && certbot -q renew\n"),
	}
}

func TestPlainWebOnAWellSetServer(t *testing.T) {
	cert := probe.Cert{NotAfter: time.Date(2027, 3, 1, 0, 0, 0, 0, time.UTC), Issuer: "Let's Encrypt"}
	f := plainFacts(t, goodNginx(), probe.Fake{Certs: map[string]probe.Cert{"shop.example.test": cert, "api.example.test": cert}, Old: map[string]bool{"shop.example.test": false}})
	if got := asJSON(t, []any{f["listing_sites"], f["wide_root_sites"], f["nginx"], f["nginx_gzip"], f["nginx_worker_processes"]}); got != `[[],[],{"max_body_mb":20,"status_open":false,"version_shown":false,"worker_connections":768,"writable_files":0},true,"auto"]` {
		t.Error(got)
	}
	if got := asJSON(t, f["php_ini"]); got != `[{"disable_functions_empty":true,"display_errors":false,"expose_php":false,"memory_limit_mb":256,"opcache":true,"php":"8.4","post_mb":25,"sapi":"fpm","upload_mb":20}]` {
		t.Error(got)
	}
	if got := asJSON(t, f["fpm_pools"]); got != `[{"account":"www-data","domain":"www","max_children":5,"memory_limit_mb":256,"php":"8.4","pm":"dynamic"},{"account":"shop","domain":"shop","max_children":8,"memory_limit_mb":128,"php":"8.4","pm":"static"}]` {
		t.Error(got)
	}
	if got := asJSON(t, f["cert_renewal"]); got != `{"scheduled":true,"tools":["certbot"]}` {
		t.Error(got)
	}
	want := map[string]string{
		"api.example.test":    `{"backend_ports":[3000,3001],"certificate":{"days_left":65,"expires":"2027-03-01","issuer":"Let's Encrypt","self_signed":false},"domain":"api.example.test","hosting":"physical","https_redirect":true,"php":false,"proxied":true,"server":"nginx","ssl":true}`,
		"shop.example.test":   `{"cert_auto":true,"certificate":{"days_left":65,"expires":"2027-03-01","issuer":"Let's Encrypt","self_signed":false},"domain":"shop.example.test","hosting":"physical","https_redirect":true,"old_tls":false,"php":true,"php_pool":"www","php_version":"8.4","proxied":false,"server":"nginx","ssl":true}`,
		"plain.example.test":  `{"domain":"plain.example.test","hosting":"physical","https_redirect":false,"php":false,"proxied":false,"server":"nginx","ssl":false}`,
		"status.example.test": `{"domain":"status.example.test","hosting":"physical","https_redirect":false,"php":false,"proxied":false,"server":"nginx","ssl":false}`,
	}
	for _, s := range f["sites"].([]any) {
		dom := s.(map[string]any)["domain"].(string)
		if got := asJSON(t, s); got != want[dom] {
			t.Errorf("%s\n got %s\nwant %s", dom, got, want[dom])
		}
		delete(want, dom)
	}
	if len(want) != 0 {
		t.Errorf("missing %v", want)
	}
}

func TestPlainWebOnABadlySetServer(t *testing.T) {
	m := goodNginx()
	m["etc/nginx/nginx.conf"] = text("worker_processes 1; http { autoindex on; root /var/www/html; include /etc/nginx/sites-enabled/*; }")
	m["etc/nginx/nginx.conf"].Mode = 0o666
	m["etc/nginx/sites-enabled/shop"] = &fstest.MapFile{Data: []byte("server { server_name shop.example.test; root /; }"), Mode: 0o644, Sys: &syscall.Stat_t{Uid: 1000}}
	m["etc/nginx/sites-enabled/api"] = text("server { server_name api.example.test; location / { proxy_pass http://127.0.0.1:3000; } }")
	m["etc/nginx/sites-enabled/status"] = text("server { server_name plain.example.test; location /s { stub_status; allow 192.0.2.1; } location /etc/x { root /; } autoindex off; }\nserver { server_name _; }")
	f := plainFacts(t, m, probe.Fake{})
	if got := asJSON(t, []any{f["listing_sites"], f["wide_root_sites"], f["nginx"], f["nginx_gzip"], f["nginx_worker_processes"]}); got != `[["other","shop.example.test"],["shop.example.test"],{"max_body_mb":1,"status_open":true,"version_shown":true,"writable_files":2},false,"1"]` {
		t.Error(got)
	}
}

const debianApache = `ServerTokens OS
TraceEnable Off
IncludeOptional mods-enabled/*.load
IncludeOptional mods-enabled/*.conf
<Directory />
	Options FollowSymLinks
	AllowOverride None
	Require all denied
</Directory>
<Directory /var/www/>
	Options Indexes FollowSymLinks
	Require all granted
</Directory>
IncludeOptional conf-enabled/*.conf
IncludeOptional sites-enabled/*.conf
`

func debian(site string) fstest.MapFS {
	return fstest.MapFS{
		"etc/apache2/apache2.conf":                 text(debianApache),
		"etc/apache2/mods-enabled/autoindex.load":  text("LoadModule autoindex_module /usr/lib/apache2/modules/mod_autoindex.so"),
		"etc/apache2/mods-enabled/status.load":     text("LoadModule status_module /usr/lib/apache2/modules/mod_status.so"),
		"etc/apache2/mods-enabled/status.conf":     text("<IfModule mod_status.c>\n<Location /server-status>\nSetHandler server-status\nRequire local\n</Location>\n</IfModule>"),
		"etc/apache2/mods-enabled/mpm_event.load":  text("LoadModule mpm_event_module x"),
		"etc/apache2/mods-enabled/mpm_event.conf":  text("MaxRequestWorkers 150"),
		"etc/apache2/conf-enabled/php8.4-fpm.conf": text("<FilesMatch \".+\\.ph(?:ar|p|tml)$\">\nSetHandler \"proxy:unix:/run/php/php8.4-fpm.sock|fcgi://localhost\"\n</FilesMatch>"),
		"etc/apache2/sites-enabled/a.conf":         text(site),
		"usr/sbin/php-fpm8.4":                      text(""),
		"etc/php/8.4/fpm/php.ini":                  text(""),
		"etc/php/8.4/fpm/pool.d/www.conf":          text("[www]\nlisten = /run/php/php8.4-fpm.sock\nuser = www-data\n"),
	}
}

func TestPlainWebApache(t *testing.T) {
	for name, c := range map[string]struct {
		m    fstest.MapFS
		want string
	}{
		"as Debian ships it": {debian("<VirtualHost *:80>\nServerName a.example.test\nDocumentRoot /var/www/html\n</VirtualHost>"),
			`[["a.example.test"],[],{"max_request_workers":150,"mpm":"event","root_denied":true,"status_open":false,"trace":false,"version_shown":true,"writable_files":0},true,"8.4"]`},
		"list turned off for the site": {debian("<VirtualHost *:80>\nServerName a.example.test\nDocumentRoot /var/www/html\n<Directory /var/www/html>\nOptions -Indexes\n</Directory>\n</VirtualHost>"),
			`[[],[],{"max_request_workers":150,"mpm":"event","root_denied":true,"status_open":false,"trace":false,"version_shown":true,"writable_files":0},true,"8.4"]`},
		"status open in the site, whole home served": {debian("<VirtualHost *:80>\nServerName a.example.test\nDocumentRoot /home/bob\n<Location /state>\nSetHandler server-status\nRequire all granted\n</Location>\n</VirtualHost>"),
			`[[],["a.example.test"],{"max_request_workers":150,"mpm":"event","root_denied":true,"status_open":true,"trace":false,"version_shown":true,"writable_files":0},true,"8.4"]`},
		"Red Hat family with mod_php": {fstest.MapFS{"etc/httpd/conf/httpd.conf": text("Include conf.modules.d/*.conf\n<Directory />\nRequire all granted\n</Directory>\n<VirtualHost *:80>\nServerName a.example.test\nDocumentRoot /srv/a\n</VirtualHost>"), "etc/httpd/conf.modules.d/15-php.conf": text("LoadModule php_module modules/libphp.so"), "etc/php.ini": text("")},
			`[[],[],{"root_denied":false,"status_open":false,"trace":true,"version_shown":true,"writable_files":0},true,null]`},
	} {
		f := plainFacts(t, c.m, probe.Fake{})
		s := f["sites"].([]any)[0].(map[string]any)
		if got := asJSON(t, []any{f["listing_sites"], f["wide_root_sites"], f["apache"], s["php"], s["php_version"]}); got != c.want {
			t.Errorf("%s\n got %s\nwant %s", name, got, c.want)
		}
	}
}

func TestPlainWebSaysNothingItDidNotRead(t *testing.T) {
	m := goodNginx()
	m["etc/nginx/nginx.conf"] = text("http { include /etc/nginx/sites-enabled/*; include /data/more.conf; }")
	f := plainFacts(t, m, probe.Fake{})
	for _, k := range []string{"listing_sites", "wide_root_sites", "nginx_gzip", "nginx_worker_processes"} {
		if v, known := f[k]; known {
			t.Errorf("%s = %v", k, v)
		}
	}
	if _, known := f["nginx"].(map[string]any)["status_open"]; known {
		t.Error("status_open")
	}
}

// nginx in front, Apache behind: the site keeps the PHP version of the second.
func TestPlainWebNginxInFrontOfApache(t *testing.T) {
	m := debian("<VirtualHost 127.0.0.1:8080>\nServerName a.example.test\nDocumentRoot /srv/a\n</VirtualHost>")
	m["etc/nginx/nginx.conf"] = text("http { server { listen 443 ssl; server_name a.example.test; location / { proxy_pass http://127.0.0.1:8080; } } }")
	s := plainFacts(t, m, probe.Fake{})["sites"].([]any)[0].(map[string]any)
	if s["server"] != "nginx" || s["php_version"] != "8.4" || asJSON(t, s["backend_ports"]) != "[8080]" {
		t.Error(asJSON(t, s))
	}
}

func TestCertificateRenewal(t *testing.T) {
	site := webSite{domain: "a.example.test", cert: "/etc/letsencrypt/live/a/fullchain.pem"}
	for name, c := range map[string]struct {
		add      fstest.MapFS
		auto, ok bool
	}{
		"nothing starts it":          {fstest.MapFS{}, false, true},
		"timer":                      {fstest.MapFS{"etc/systemd/system/timers.target.wants/snap.certbot.renew.timer": text("")}, true, true},
		"crontab of root":            {fstest.MapFS{"var/spool/cron/crontabs/root": text("0 3 * * * certbot renew -q")}, true, true},
		"crontab of someone":         {fstest.MapFS{"var/spool/cron/crontabs/bob": text("0 3 * * * certbot renew -q")}, false, false},
		"cron asleep under systemd":  {fstest.MapFS{"run/systemd/system/x": text(""), "etc/cron.d/certbot": text("0 */12 * * * root test -x /usr/bin/certbot -a \\! -d /run/systemd/system && certbot -q renew")}, false, true},
		"cron without systemd":       {fstest.MapFS{"etc/cron.d/certbot": text("0 */12 * * * root test -x /usr/bin/certbot -a \\! -d /run/systemd/system && certbot -q renew")}, true, true},
		"answered by hand each time": {fstest.MapFS{"etc/letsencrypt/renewal/a.conf": text("authenticator = manual\n"), "etc/cron.d/certbot": text("0 1 * * * root certbot renew")}, false, true},
	} {
		m := fstest.MapFS{"etc/letsencrypt/renewal/a.conf": text("authenticator = nginx\n")}
		for k, v := range c.add {
			m[k] = v
		}
		if auto, ok, ours := renewals(m).of(site); auto != c.auto || ok != c.ok || !ours {
			t.Errorf("%s: %v %v", name, auto, ok)
		}
	}
	bought := webSite{domain: "b.example.test", cert: "/etc/ssl/b.pem"}
	if _, ok, ours := renewals(fstest.MapFS{"etc/letsencrypt/renewal/a.conf": text("")}).of(bought); ok || ours {
		t.Error("nobody knows who renews a certificate that was bought")
	}
}

func TestPHPOfTheRedHatFamily(t *testing.T) {
	m := fstest.MapFS{
		"etc/nginx/nginx.conf": text("http { upstream php-fpm { server unix:/run/php-fpm/www.sock; } server { server_name a.example.test; root /srv/a; location ~ \\.php$ { fastcgi_pass php-fpm; } } server { server_name b.example.test; root /srv/b; location ~ \\.php$ { fastcgi_pass unix:/var/opt/remi/php82/run/php-fpm/www.sock; } } }"),
		"etc/php.ini":          text("expose_php = On\n"), "usr/sbin/php-fpm": text(""),
		"etc/php-fpm.d/www.conf":     text("[www]\nuser = apache\nlisten = /run/php-fpm/www.sock\n"),
		"etc/opt/remi/php82/php.ini": text(""), "opt/remi/php82/root/usr/sbin/php-fpm": text(""),
		"etc/opt/remi/php82/php-fpm.d/www.conf": text("[www]\nuser = root\nlisten = /var/opt/remi/php82/run/php-fpm/www.sock\nphp_admin_flag[display_errors] = on\n"),
	}
	run := runner.NewFake(map[string]runner.Result{"rpm-packages": {Stdout: []byte("php-common\t0:8.3.19-1.el9\tAlmaLinux\n")}})
	f, err := plainWeb(context.Background(), collect.Deps{FS: m, Run: run}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, s := range f["sites"].([]any) {
		got = append(got, s.(map[string]any)["php_version"].(string))
	}
	if strings.Join(got, " ") != "8.3 8.2" {
		t.Error(got)
	}
	if got := asJSON(t, f["fpm_pools"]); got != `[{"account":"apache","domain":"www 8.3","memory_limit_mb":128,"php":"8.3"},{"account":"root","display_errors":true,"domain":"www 8.2","memory_limit_mb":128,"php":"8.2"}]` {
		t.Error(got)
	}
}

func TestExposureWithoutPanel(t *testing.T) {
	m := debian("<VirtualHost *:80>\nServerName a.example.test\nDocumentRoot /srv/a\n</VirtualHost>")
	m["etc/nginx/nginx.conf"] = text("http { server { server_name n.example.test; } }")
	status := probe.Response{Code: 200, Body: []byte("<html>Apache Server Status</html>")}
	p := probe.Fake{Responses: map[string]probe.Response{
		"a.example.test/server-status": status, "n.example.test/server-status": status,
		"a.example.test/.env": {Code: 200, Body: []byte("APP_KEY=x\n")},
	}}
	f, err := Exposure{}.Collect(context.Background(), collect.Deps{FS: m, Run: runner.NewFake(nil), Probe: p})
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, s := range f["sites"].([]any) {
		x := s.(map[string]any)
		got = append(got, x["domain"].(string)+asJSON(t, x["files"])+asJSON(t, x["info_pages"]))
	}
	// Apache opens its page to the server itself; behind nginx, everyone is "local".
	if strings.Join(got, " ") != `a.example.test["env"][] n.example.test[]["server_status"]` {
		t.Error(got)
	}
	if _, err := (Exposure{}).Collect(context.Background(), collect.Deps{FS: fstest.MapFS{}, Run: runner.NewFake(nil), Probe: p}); err == nil {
		t.Error("no settings read must not be \"no site\"")
	}
}
