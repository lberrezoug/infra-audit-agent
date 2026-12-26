package collectors

import (
	"errors"
	"fmt"
	"io/fs"
	"strings"
	"syscall"
	"testing"
	"testing/fstest"
	"time"

	"agent/internal/probe"
	"agent/internal/safefs"
)

func nginxWith(http string) fstest.MapFS {
	return fstest.MapFS{"etc/nginx/nginx.conf": text("http { " + http + " }")}
}

func apacheWith(conf string) fstest.MapFS {
	return fstest.MapFS{"etc/apache2/apache2.conf": text(conf)}
}

// fact gives one value; "absent" for what is not known.
func fact(m map[string]any, key string) any {
	if v, ok := m[key]; ok {
		return v
	}
	return "absent"
}

func siteOf(t *testing.T, m fstest.MapFS, domain string) map[string]any {
	t.Helper()
	for _, s := range plainFacts(t, m, probe.Fake{})["sites"].([]any) {
		if s := s.(map[string]any); s["domain"] == domain {
			return s
		}
	}
	t.Fatalf("no site %s", domain)
	return nil
}

func TestWhoIsSentToHTTPS(t *testing.T) {
	const tls = " server { listen 443 ssl; server_name a.example.test www.a.example.test; }"
	ng := func(body string) fstest.MapFS {
		return nginxWith("server { listen 80; server_name a.example.test www.a.example.test; " + body + " }" + tls)
	}
	ap := func(body string) fstest.MapFS {
		return apacheWith("<VirtualHost *:80>\nServerName a.example.test\nServerAlias www.a.example.test\n" + body + "\n</VirtualHost>\n<VirtualHost *:443>\nServerName a.example.test\nSSLEngine on\n</VirtualHost>")
	}
	const to = "return 301 https://$host$request_uri;"
	const rule = "\nRewriteRule ^ https://%{SERVER_NAME}%{REQUEST_URI} [END,R=permanent]"
	for name, c := range map[string]struct {
		m    fstest.MapFS
		want any
	}{
		"nginx: whole site":              {ng(to), true},
		"nginx: address alone":           {ng("return https://a.example.test;"), true},
		"nginx: a text with an address":  {ng(`return 200 "https://a.example.test";`), false},
		"nginx: scheme":                  {ng("if ($scheme = http) { " + to + " }"), true},
		"nginx: scheme, the other way":   {ng("if ($scheme = https) { " + to + " }"), false},
		"nginx: not https":               {ng("if ($scheme != https) { " + to + " }"), true},
		"nginx: https empty":             {ng(`if ($https = "") { ` + to + " }"), true},
		"nginx: https set":               {ng("if ($https) { " + to + " }"), false},
		"nginx: port":                    {ng("if ($server_port = 443) { " + to + " }"), false},
		"nginx: in location /":           {ng("location / { if ($scheme = http) { " + to + " } }"), true},
		"nginx: certbot, both names":     {ng("if ($host = www.a.example.test) { " + to + " } if ($host = a.example.test) { " + to + " } return 404;"), true},
		"nginx: certbot, one name":       {ng("if ($host = www.a.example.test) { " + to + " }"), false},
		"nginx: every other name":        {ng("if ($host != a.example.test) { " + to + " }"), false},
		"nginx: names by pattern":        {ng("if ($host ~* ^(www\\.)?a\\.example\\.test$) { " + to + " }"), true},
		"nginx: one page":                {ng("if ($request_uri = /login) { " + to + " }"), false},
		"nginx: written by a proxy":      {ng("if ($http_x_forwarded_proto = http) { " + to + " }"), "absent"},
		"nginx: proxy or not":            {ng("if ($http_x_forwarded_proto != https) { " + to + " }"), true},
		"apache: written by a proxy":     {ap("RewriteEngine on\nRewriteCond %{HTTP:X-Forwarded-Proto} =http" + rule), "absent"},
		"apache: proxy or not":           {ap("RewriteEngine on\nRewriteCond %{HTTP:X-Forwarded-Proto} !https" + rule), true},
		"apache: handed to a program":    {ap("RewriteEngine on\nRewriteRule ^(.*)$ https://127.0.0.1:8443$1 [P]"), false},
		"apache: module not loaded":      {ap("<IfModule mod_rewrite.c>\nRewriteEngine on" + rule + "\n</IfModule>"), false},
		"nginx: port 80 not read":        {nginxWith("include /data/x; " + tls), "absent"},
		"nginx: sent, others not read":   {nginxWith("include /data/x; server { server_name a.example.test www.a.example.test; " + to + " }" + tls), true},
		"nginx: not known":               {ng("if ($geo_country = XX) { " + to + " }"), "absent"},
		"apache: whole site":             {ap("Redirect permanent / https://a.example.test/"), true},
		"apache: rule alone":             {ap("RewriteEngine on" + rule), true},
		"apache: engine off":             {ap(strings.TrimSpace(rule)), false},
		"apache: certbot":                {ap("RewriteEngine on\nRewriteCond %{SERVER_NAME} =www.a.example.test [OR]\nRewriteCond %{SERVER_NAME} =a.example.test" + rule), true},
		"apache: certbot, one name":      {ap("RewriteEngine on\nRewriteCond %{SERVER_NAME} =www.a.example.test" + rule), false},
		"apache: not https":              {ap("RewriteEngine on\nRewriteCond %{HTTPS} !=on" + rule), true},
		"apache: https already":          {ap("RewriteEngine on\nRewriteCond %{HTTPS} on" + rule), false},
		"apache: port":                   {ap("RewriteEngine on\nRewriteCond %{SERVER_PORT} ^80$" + rule), true},
		"apache: all but one folder":     {ap("RewriteEngine on\nRewriteCond %{REQUEST_URI} !^/\\.well-known/" + rule), true},
		"apache: home page alone":        {ap("RewriteEngine on\nRewriteCond %{REQUEST_URI} ^/$" + rule), false},
		"apache: condition of another":   {ap("RewriteEngine on\nRewriteCond %{HTTPS} on\nRewriteRule ^/x$ - [F]" + rule), true},
		"apache: not known":              {ap("RewriteEngine on\nRewriteCond %{HTTP_USER_AGENT} bot" + rule), "absent"},
		"apache: for some requests only": {ap("<If \"%{REQUEST_URI} == '/x'\">\nRedirect / https://a.example.test/\n</If>"), false},
	} {
		if got := fact(siteOf(t, c.m, "a.example.test"), "https_redirect"); got != c.want {
			t.Errorf("%s: %v", name, got)
		}
	}
}

func TestWhichSitesSpeakTLS(t *testing.T) {
	const cert = "\nSSLCertificateFile /etc/ssl/a.pem"
	vhost := func(body string) string {
		return "<VirtualHost *:443>\nServerName a.example.test" + body + "\n</VirtualHost>\n"
	}
	for name, c := range map[string]struct {
		m    fstest.MapFS
		want bool
	}{
		"nginx: port 443 without ssl":     {nginxWith("server { listen 443; server_name a.example.test; }"), false},
		"nginx: ssl set by another site":  {nginxWith("server { listen 443; server_name a.example.test; } server { listen *:443 ssl; server_name b.example.test; }"), true},
		"nginx: another address":          {nginxWith("server { listen 443; server_name a.example.test; } server { listen [::]:443 ssl; server_name b.example.test; }"), false},
		"nginx: older directive":          {nginxWith("ssl on; server { listen 443; server_name a.example.test; }"), true},
		"nginx: another port":             {nginxWith("server { listen 8443 ssl; server_name a.example.test; }"), true},
		"apache: port 443 alone":          {apacheWith(vhost("")), false},
		"apache: with a certificate":      {apacheWith(vhost(cert)), true},
		"apache: engine turned off":       {apacheWith(vhost(cert + "\nSSLEngine off")), false},
		"apache: engine set for them all": {apacheWith("SSLEngine on\n" + vhost("")), true},
	} {
		if got := siteOf(t, c.m, "a.example.test")["ssl"]; got != c.want {
			t.Errorf("%s: %v", name, got)
		}
	}
}

func TestSettingsOfNginxChangedBySite(t *testing.T) {
	for conf, want := range map[string][2]any{
		"server_tokens off; server { server_tokens on; }":                          {true, 1},
		"server_tokens off; server { location / { server_tokens build; } }":        {true, 1},
		"server_tokens build; server { }":                                          {true, 1},
		"server { server_tokens off; }":                                            {false, 1},
		"server_tokens off; server { client_max_body_size 0; } server { }":         {false, "absent"},
		"server_tokens off; server { client_max_body_size 8m; }":                   {false, 8},
		"server_tokens off; server { location /up { client_max_body_size 64m; } }": {false, "absent"},
	} {
		n := plainFacts(t, nginxWith(conf), probe.Fake{})["nginx"].(map[string]any)
		if got := [2]any{fact(n, "version_shown"), fact(n, "max_body_mb")}; asJSON(t, got) != asJSON(t, want) {
			t.Errorf("%s: %v", conf, got)
		}
	}
	for conf, want := range map[string]bool{
		"location /s { stub_status; allow all; deny all; }":                                     true,
		"location /s { stub_status; allow 0.0.0.0/0; deny all; }":                               true,
		"auth_basic x; location /s { stub_status; }":                                            false,
		"auth_basic x; location /s { stub_status; auth_basic off; }":                            true,
		"auth_basic x; allow 192.0.2.1; deny all; location /s { stub_status; auth_basic off; }": false,
		"allow 192.0.2.1; deny all; location /s { stub_status; allow 192.0.2.2; }":              true,
	} {
		if got := plainFacts(t, nginxWith("server { listen 80; "+conf+" }"), probe.Fake{})["nginx"].(map[string]any)["status_open"]; got != want {
			t.Errorf("%s: %v", conf, got)
		}
	}
}

func TestWhoSeesTheStatusOfApache(t *testing.T) {
	for rules, want := range map[string]any{
		"Require local":                          false,
		"Require all granted":                    true,
		"Require all denied":                     false,
		"Require valid-user":                     false,
		"Require ip 192.0.2.0/24\nRequire local": false,
		"Require local\nRequire all granted":     true,
		"<RequireAny>\nRequire local\nRequire all granted\n</RequireAny>":            true,
		"<RequireAll>\nRequire all granted\nRequire not ip 192.0.2.1\n</RequireAll>": true,
		"<RequireAll>\nRequire all granted\nRequire ip 192.0.2.1\n</RequireAll>":     false,
		"Require valid-user\nSatisfy any":                                            true,
		"Require ip 0.0.0.0/0":                                                       true,
		"Order allow,deny\nAllow from 0.0.0.0/0":                                     true,
		"Require local\n<If \"true\">\nRequire all granted\n</If>":                   "absent",
		"Require local\n</Location>\n<Location />\nRequire all granted":              "absent",
		"Require local\n</Location>\n<Location /other>\nRequire all granted":         false,
		"Require method GET":                                                true,
		"Require expr %{REMOTE_ADDR} == '192.0.2.1'":                        "absent",
		"Order deny,allow\nDeny from all\nAllow from 127.0.0.1":             false,
		"Order allow,deny\nAllow from all":                                  true,
		"Order deny,allow\nDeny from all\nAllow from all":                   true,
		"Order allow,deny\nDeny from all\nAllow from all":                   false,
		"Order allow,deny\nAllow from all\nRequire valid-user":              false,
		"Satisfy any\nOrder allow,deny\nAllow from all\nRequire valid-user": true,
	} {
		conf := "LoadModule status_module x\n<Location /server-status>\nSetHandler server-status\n" + rules + "\n</Location>"
		if got := fact(plainFacts(t, apacheWith(conf), probe.Fake{})["apache"].(map[string]any), "status_open"); got != want {
			t.Errorf("%s: %v", rules, got)
		}
	}
	for conf, want := range map[string]any{
		"<Directory />\nRequire all denied\n</Directory>":                                                                            true,
		"<Directory />\nRequire all denied\n</Directory>\n<Directory />\nRequire all granted\n</Directory>":                          false,
		"<Directory />\n<RequireAny>\nRequire all denied\nRequire all granted\n</RequireAny>\n</Directory>":                          false,
		"<Directory />\nRequire all denied\n</Directory>\n<Directory ~ \"^/\">\nRequire all granted\n</Directory>":                   false,
		"<Directory />\nRequire all denied\n</Directory>\n<DirectoryMatch \"^/var/www/.*\">\nRequire all granted\n</DirectoryMatch>": true,
		"<Directory />\nRequire env X\n</Directory>":                                                                                 "absent",
	} {
		if got := fact(plainFacts(t, apacheWith(conf), probe.Fake{})["apache"].(map[string]any), "root_denied"); got != want {
			t.Errorf("%s: %v", conf, got)
		}
	}
}

func TestConditionalSectionsOfApache(t *testing.T) {
	const load = "LoadModule authz_core_module x\n"
	for conf, want := range map[string]any{
		load + "<IfModule !mod_authz_core.c>\nTraceEnable off\n</IfModule>":                           true,
		"<IfModule !mod_php.c>\nTraceEnable off\n</IfModule>":                                         false,
		"<IfModule !mod_so.c>\n<IfModule mod_x.c>\nTraceEnable off\n</IfModule>\n</IfModule>":         true,
		"<IfModule mod_x.c>\nTraceEnable off\n</IfModule>":                                            true,
		"LoadModule mpm_event_module x\n<IfModule event.c>\nTraceEnable off\n</IfModule>":             false,
		"<IfDefine !SAFE>\nTraceEnable off\n</IfDefine>":                                              "absent",
		"<IfModule mod_cgi.c>\nDefine CGI\n</IfModule>\n<IfDefine CGI>\nTraceEnable off\n</IfDefine>": true, // as Debian does
		"Define SAFE\nUnDefine SAFE\n<IfDefine SAFE>\nTraceEnable off\n</IfDefine>":                   true,
		"<IfVersion >= 2.4.60>\nTraceEnable off\n</IfVersion>":                                        "absent",
		"TraceEnable off\n<VirtualHost *:80>\nTraceEnable on\n</VirtualHost>":                         true,
		"Define SAFE\n<IfDefine SAFE>\nTraceEnable off\n</IfDefine>":                                  false,
		"Define SAFE\n<IfDefine !SAFE>\nTraceEnable off\n</IfDefine>":                                 true,
		"<IfDefine SAFE>\nTraceEnable off\n</IfDefine>":                                               "absent",
		"<IfVersion < 2.4>\nTraceEnable off\n</IfVersion>":                                            true,
	} {
		if got := fact(plainFacts(t, apacheWith(conf), probe.Fake{})["apache"].(map[string]any), "trace"); got != want {
			t.Errorf("%s: %v", conf, got)
		}
	}
}

func TestSettingsThatIncludeEachOther(t *testing.T) {
	m := nginxWith("include /etc/nginx/a; server { server_name a.example.test; }")
	m["etc/nginx/a"] = text(strings.Repeat("include /etc/nginx/a; x y;", 50))
	w := &webConf{fsys: m, left: maxWebTotal}
	if w.all(); !w.unread || w.files != 2 {
		t.Errorf("unread %v, %d files", w.unread, w.files)
	}
	// A small file included many times must not grow without end.
	m = nginxWith(strings.Repeat("include /etc/nginx/a; ", 1000))
	m["etc/nginx/a"] = text(strings.Repeat("a;", 5000))
	w = &webConf{fsys: m, left: maxWebTotal}
	if w.all(); !w.unread || w.words > maxWebWords+1000 || w.files > 100 {
		t.Errorf("unread %v, %d words, %d files", w.unread, w.words, w.files)
	}
	m = apacheWith(strings.Repeat("Include /etc/apache2/a\n", 1000))
	m["etc/apache2/a"] = text(strings.Repeat("A b\n", 5000))
	w = &webConf{fsys: m, left: maxWebTotal}
	if w.all(); !w.unread || w.files > 100 {
		t.Errorf("unread %v, %d files", w.unread, w.files)
	}
}

func TestOnlyRegularSettingsAreRead(t *testing.T) {
	m := fstest.MapFS{"pipe": {Mode: fs.ModeNamedPipe | 0o644}, "zero": {Mode: fs.ModeDevice | 0o644}, "big": text("12345"), "fine": text("1234"), "link": linkTo("/fine")}
	for name, want := range map[string]error{"pipe": safefs.ErrUnsafe, "zero": safefs.ErrUnsafe, "big": safefs.ErrTooLarge, "fine": nil, "gone": fs.ErrNotExist} {
		if _, err := readSettings(m, name, 4); !errors.Is(err, want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	m = goodNginx()
	m["etc/php/8.4/fpm/conf.d/20-x.ini"] = &fstest.MapFile{Mode: fs.ModeNamedPipe | 0o644}
	f := plainFacts(t, m, probe.Fake{})
	if got := asJSON(t, []any{f["php_ini"], f["php_unread"], fact(f, "web_unread")}); got != `[[],true,"absent"]` {
		t.Error(got)
	}
	if f = plainFacts(t, nginxWith("include /data/x;"), probe.Fake{}); f["web_unread"] != true || fact(f, "php_unread") != "absent" {
		t.Error("the settings left out are not said")
	}
}

func TestSettingsOfOneFolderAreNotThoseOfPHP(t *testing.T) {
	kv := map[string]string{}
	addIni(kv, []byte("display_errors = On\n[PATH=/srv/a]\ndisplay_errors = Off\n[ host=a.example.test ]\nexpose_php = Off\n[Session]\nmemory_limit = 64M\n"))
	if got := asJSON(t, kv); got != `{"display_errors":"On","memory_limit":"64M"}` {
		t.Error(got)
	}
}

func TestSettingsReadElsewhereAreLookedAt(t *testing.T) {
	m := nginxWith("include /etc/nginx/on/*; include /srv/conf/b;")
	m["etc/nginx/on/a"] = linkTo("../../../srv/conf/a")
	m["etc/nginx/on/c"] = linkTo("../off/c")
	m["etc/nginx/off/c"] = &fstest.MapFile{Mode: 0o666}
	m["srv/conf/a"] = &fstest.MapFile{Mode: 0o666}
	m["srv/conf"] = &fstest.MapFile{Mode: fs.ModeDir | 0o755, Sys: &syscall.Stat_t{Uid: 1000}}
	m["srv/conf/b"] = text("")
	if got := plainFacts(t, m, probe.Fake{})["nginx"].(map[string]any)["writable_files"]; got != 3 {
		t.Error(got)
	}
}

func TestSettingsMadeToExhaustTheAudit(t *testing.T) {
	m := nginxWith("include /etc/nginx/a;")
	m["etc/nginx/a"] = text(strings.Repeat("include /usr/share/doc/*;", 20000))
	for i := range 300 {
		m[fmt.Sprintf("usr/share/doc/p%d/x", i)] = text("")
	}
	w := &webConf{fsys: m, left: maxWebTotal}
	if w.all(); !w.unread || len(w.nginxRead) != 2 || w.includes > 2*maxWebFiles+20001 {
		t.Errorf("unread %v, %d read, %d includes", w.unread, len(w.nginxRead), w.includes)
	}
	var names strings.Builder
	for i := range 60000 {
		fmt.Fprintf(&names, " n%d.example.test", i)
	}
	ifs := strings.Repeat("if ($host ~ ^x[a-z]+$) { return 301 https://x; } ", 5000)
	w = &webConf{fsys: nginxWith("server { server_name" + names.String() + "; " + ifs + "}"), left: maxWebTotal}
	start := time.Now()
	if sites := w.all(); !w.unread || len(sites) != maxWebNames || time.Since(start) > 30*time.Second {
		t.Errorf("unread %v, %d sites in %s", w.unread, len(sites), time.Since(start))
	}
}

func TestFoldersThatCannotBeTold(t *testing.T) {
	const load = "LoadModule autoindex_module x\n"
	const pattern = "<DirectoryMatch ^/srv>\nOptions Indexes\n</DirectoryMatch>\n"
	for name, c := range map[string]struct {
		m    fstest.MapFS
		want string // sites with a list, sites served too widely, web_unread
	}{
		"nginx, one folder by name":  {nginxWith("server { server_name a.example.test; root /srv/$host; }"), `[[],[],"absent"]`},
		"nginx, alias of a part":     {nginxWith("server { server_name a.example.test; location ~ ^/s/(.*)$ { alias /srv/app/$1; } }"), `[[],[],"absent"]`},
		"nginx, any folder":          {nginxWith("server { server_name a.example.test; root /$x; }"), `[[],"absent","absent"]`},
		"apache, variable":           {apacheWith("<VirtualHost *:80>\nServerName a.example.test\nDocumentRoot ${W}\n</VirtualHost>"), `["absent","absent","absent"]`},
		"apache, main site":          {apacheWith(load + "Define W /srv/a\nDocumentRoot ${W}\n<Directory /srv/a>\nOptions Indexes\n</Directory>"), `["absent","absent","absent"]`},
		"apache, pattern":            {apacheWith(load + pattern + "DocumentRoot /srv/a"), `["absent",[],"absent"]`},
		"apache, pattern and one":    {apacheWith(load + pattern + "DocumentRoot /srv/a\n<Directory /opt/b>\nOptions Indexes\n</Directory>\n<VirtualHost *:80>\nServerName b.example.test\nDocumentRoot /opt/b\n</VirtualHost>"), `[["b.example.test"],[],true]`},
		"apache, pattern of no list": {apacheWith(load + "DocumentRoot /srv/a\n<DirectoryMatch /\\.git>\nRequire all denied\n</DirectoryMatch>"), `[[],[],"absent"]`},
	} {
		f := plainFacts(t, c.m, probe.Fake{})
		if got := asJSON(t, []any{fact(f, "listing_sites"), fact(f, "wide_root_sites"), fact(f, "web_unread")}); got != c.want {
			t.Errorf("%s: %s", name, got)
		}
	}
}

func TestIfVersion(t *testing.T) {
	for section, want := range map[string][2]bool{
		"<IfVersion >= 2.3>": {true, true}, "<IfVersion < 2.3>": {false, true}, "<IfVersion > 2.2>": {true, true}, "<IfVersion <= 2.2>": {false, true},
		"<IfVersion !< 2.4>": {true, true}, "<IfVersion 2.2>": {false, true}, "<IfVersion >= 2.4.6>": {false, false}, "<IfVersion < 2.4.50>": {false, false},
		"<IfVersion < 2.5>": {true, true}, "<IfVersion ~ ^2.4>": {false, false},
	} {
		w := &webConf{fsys: apacheWith(section + "\nTraceEnable off\n</IfVersion>"), left: maxWebTotal}
		w.all()
		if got := [2]bool{len(w.apache) == 1, !w.unread}; got != want {
			t.Errorf("%s: %v", section, got)
		}
	}
}

// nginx has the site on HTTPS alone, and Apache may answer on port 80.
func TestPlainHTTPLeftToTheOtherServer(t *testing.T) {
	const everyone = " server { listen 80 default_server; server_name _; return 301 https://$host$request_uri; }"
	for name, c := range map[string]struct {
		nginx, listen, vhost string
		want                 bool
	}{
		"Apache on port 80":         {"", "80", "*:80", false},
		"this server alone":         {"", "127.0.0.1:80", "*:80", true},
		"another port":              {"", "8080", "*:8080", true},
		"port 80 is that of nginx":  {everyone, "80", "*:80", true},
		"address of the site local": {"", "80", "127.0.0.1:80", true},
	} {
		m := nginxWith("server { listen 443 ssl; server_name a.example.test; }" + c.nginx)
		m["etc/apache2/apache2.conf"] = text("Listen " + c.listen + "\n<VirtualHost " + c.vhost + ">\nServerName a.example.test\n</VirtualHost>")
		if got := siteOf(t, m, "a.example.test")["https_redirect"]; got != c.want {
			t.Errorf("%s: %v", name, got)
		}
	}
}

func TestPatternsTooLongAreNotJudged(t *testing.T) {
	w := &webConf{}
	for _, p := range []string{strings.Repeat("a", 5000), "(ab){1000}", "a{2,40}", "((a{9}){9}){9}"} {
		if _, sure := w.matches(p, "a", false); sure || len(w.patterns) != 0 {
			t.Errorf("%.20s: judged", p)
		}
	}
	for i := range 2 * maxPatterns {
		if yes, sure := w.matches(fmt.Sprintf("^a{2}%d$", i), fmt.Sprintf("aa%d", i), false); !yes || !sure {
			t.Errorf("%d: not judged", i)
		}
	}
	if len(w.patterns) != maxPatterns {
		t.Error("kept without a limit")
	}
	w.compiled = maxCompiled
	if _, sure := w.matches("^new$", "new", false); sure {
		t.Error("compiled without a limit")
	}
	if yes, sure := w.matches("^a{2}1$", "aa1", false); !yes || !sure {
		t.Error("one that is kept is still judged")
	}
	if wildcards("etc/nginx/*/x/*.conf") != 2 || wildcards("etc/nginx/nginx.conf") != 0 {
		t.Error("wildcards")
	}
}
