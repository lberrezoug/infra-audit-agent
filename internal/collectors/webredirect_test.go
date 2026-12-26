package collectors

import (
	"errors"
	"io/fs"
	"strings"
	"syscall"
	"testing"
	"testing/fstest"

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
	m := nginxWith("server { listen 80; location /s { stub_status; allow all; deny all; } }")
	if got := plainFacts(t, m, probe.Fake{})["nginx"].(map[string]any)["status_open"]; got != true {
		t.Error("the first rule that matches wins")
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
		"<Directory />\nRequire all denied\n</Directory>":                                                   true,
		"<Directory />\nRequire all denied\n</Directory>\n<Directory />\nRequire all granted\n</Directory>": false,
		"<Directory />\n<RequireAny>\nRequire all denied\nRequire all granted\n</RequireAny>\n</Directory>": false,
		"<Directory />\nRequire env X\n</Directory>":                                                        "absent",
	} {
		if got := fact(plainFacts(t, apacheWith(conf), probe.Fake{})["apache"].(map[string]any), "root_denied"); got != want {
			t.Errorf("%s: %v", conf, got)
		}
	}
}

func TestConditionalSectionsOfApache(t *testing.T) {
	const load = "LoadModule authz_core_module x\n"
	for conf, want := range map[string]any{
		load + "<IfModule !mod_authz_core.c>\nTraceEnable off\n</IfModule>":                   true,
		"<IfModule !mod_php.c>\nTraceEnable off\n</IfModule>":                                 false,
		"<IfModule !mod_so.c>\n<IfModule mod_x.c>\nTraceEnable off\n</IfModule>\n</IfModule>": true,
		"<IfModule mod_x.c>\nTraceEnable off\n</IfModule>":                                    false,
		"Define SAFE\n<IfDefine SAFE>\nTraceEnable off\n</IfDefine>":                          false,
		"Define SAFE\n<IfDefine !SAFE>\nTraceEnable off\n</IfDefine>":                         true,
		"<IfDefine SAFE>\nTraceEnable off\n</IfDefine>":                                       "absent",
		"<IfVersion < 2.4>\nTraceEnable off\n</IfVersion>":                                    true,
		"<IfVersion >= 2.4>\nTraceEnable off\n</IfVersion>":                                   false,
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
	m["etc/nginx/on/a"] = linkTo("/srv/conf/a")
	m["etc/nginx/on/c"] = linkTo("/etc/nginx/off/c")
	m["etc/nginx/off/c"] = &fstest.MapFile{Mode: 0o666}
	m["srv/conf/a"] = &fstest.MapFile{Mode: 0o666}
	m["srv/conf/b"] = &fstest.MapFile{Mode: 0o644, Sys: &syscall.Stat_t{Uid: 1000}}
	if got := plainFacts(t, m, probe.Fake{})["nginx"].(map[string]any)["writable_files"]; got != 3 {
		t.Error(got)
	}
}
