package collectors

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"agent/internal/collect"
	"agent/internal/runner"
)

const namedPlesk = `// $Id: named.conf,v 1.1.1.1 $
options {
	allow-recursion {
		localnets;
	};
	listen-on-v6 { any; };
	version "none";
	directory "/var";
	auth-nxdomain no;
};
key "rndc-key" {
	algorithm hmac-md5;
	secret "c2VjcmV0LXRoYXQtc3RheXM=";
};
controls { inet 127.0.0.1 port 953 allow { 127.0.0.1; } keys { "rndc-key"; }; };
include "/etc/named-user-options.conf";
zone "." { type hint; file "named.root"; };
zone "2.0.192.in-addr.arpa" { type master; file "2.0.192.in-addr.arpa"; };
acl common-allow-transfer { 192.0.2.53; };
/* zone "commented.test" { type master; }; */
zone "Shop.test" { type master; file "shop.test"; allow-transfer { common-allow-transfer; }; };
zone "open.test" { type master; file "open.test"; allow-transfer { any; }; };
zone "copy.test" { type slave; file "copy.test"; masters { 192.0.2.10; }; };
`

func servicesDeps(fsys fstest.MapFS, out map[string]string) collect.Deps {
	r := map[string]runner.Result{}
	for k, v := range out {
		r[k] = runner.Result{Stdout: []byte(v)}
	}
	return collect.Deps{Run: runner.NewFake(r), FS: fsys}
}

func file(s string) *fstest.MapFile { return &fstest.MapFile{Data: []byte(s)} }

func TestDNSReadsThePleskConfiguration(t *testing.T) {
	fsys := fstest.MapFS{
		"usr/sbin/named":                                 file(""),
		"var/named/run-root/etc/named.conf":              file(namedPlesk),
		"var/named/run-root/etc/named-user-options.conf": file("# empty\n"),
		slaveDNSFolder + "/slave_192.0.2.53.conf":        file("secret"),
		slaveDNSFolder + "/other.conf":                   file("x"),
	}
	f, err := DNS{}.Collect(context.Background(), servicesDeps(fsys, map[string]string{"extensions": "slave-dns-manager - Slave DNS Manager\nwp-toolkit - WP Toolkit\n"}))
	if err != nil {
		t.Fatal(err)
	}
	for k, want := range map[string]any{"server": true, "sync_tool": "slave-dns-manager", "secondaries": 1, "recursion": "local", "zones_total": 3, "transfer_open": 1, "transfer_unset": 0} {
		if f[k] != want {
			t.Errorf("%s = %v, want %v", k, f[k], want)
		}
	}
	b, _ := json.Marshal(f)
	if s := string(b); strings.Contains(s, "192.0.2") || strings.Contains(s, "c2Vj") || strings.Contains(s, "commented") || !strings.Contains(s, `{"name":"shop.test","type":"primary"}`) || !strings.Contains(s, `{"name":"copy.test","type":"secondary"}`) {
		t.Errorf("zones: %s", s)
	}
}

func TestDNSRecursion(t *testing.T) {
	for conf, want := range map[string]string{
		`options { recursion no; };`:                                                                           "none",
		`options { allow-recursion { none; }; };`:                                                              "none",
		`options { directory "/var"; };`:                                                                       "local",
		`options { allow-recursion { any; }; };`:                                                               "anyone",
		`acl all { any; }; options { allow-recursion { all; }; };`:                                             "anyone",
		`options { allow-query { any; }; };`:                                                                   "anyone",
		`options { allow-recursion { localhost; localnets; }; };`:                                              "local",
		`options { allow-recursion { 192.0.2.0/24; }; };`:                                                      "listed",
		`options { allow-recursion { !any; }; };`:                                                              "none",
		`acl a { b; }; acl b { a; }; options { allow-recursion { a; }; };`:                                     "listed",
		`options { allow-query { any; }; allow-recursion { localnets; }; }; zone "`:                            "local",
		`options { allow-recursion { any; }; allow-query-cache { localnets; }; };`:                             "local",
		`options { allow-recursion { localnets; }; allow-query-cache { any; }; };`:                             "local",
		`options { allow-recursion { any; }; allow-query { 192.0.2.0/24; }; };`:                                "listed",
		`}; options { allow-recursion { any; }; };`:                                                            "anyone",
		`options { recursion no; }; view "all" { recursion yes; allow-recursion { any; }; };`:                  "anyone",
		`view "in" { match-clients { localnets; }; allow-recursion { any; }; }; view "out" { recursion no; };`: "listed",
	} {
		f, err := DNS{}.Collect(context.Background(), servicesDeps(fstest.MapFS{"usr/sbin/named": file(""), "etc/named.conf": file(conf)}, nil))
		if err != nil || f["recursion"] != want {
			t.Errorf("%s: %v %v, want %s", conf, f["recursion"], err, want)
		}
	}
}

func TestDNSWithoutServerAndWithAMissingInclude(t *testing.T) {
	f, err := DNS{}.Collect(context.Background(), servicesDeps(fstest.MapFS{}, nil))
	if err != nil || f["server"] != false || f["zones"] != nil {
		t.Errorf("no server: %v %v", f, err)
	}
	var partial *collect.PartialError
	_, err = DNS{}.Collect(context.Background(), servicesDeps(fstest.MapFS{"usr/sbin/named": file(""), "etc/bind/named.conf": file(`include "/etc/bind/gone.conf";`)}, nil))
	if !errors.As(err, &partial) {
		t.Errorf("missing include: %v", err)
	}
	// A file that includes itself must not loop.
	_, err = DNS{}.Collect(context.Background(), servicesDeps(fstest.MapFS{"usr/sbin/named": file(""), "etc/named.conf": file(`include "/etc/named.conf";`)}, nil))
	if !errors.As(err, &partial) {
		t.Errorf("loop: %v", err)
	}
}

const crmXML = `<pacemaker-result api-version="2.38" request="crm_mon -1 --output-as=xml">
  <summary>
    <current_dc present="true" name="node-a" id="1" with_quorum="true" mixed_version="false"/>
    <cluster_options stonith-enabled="false" maintenance-mode="false"/>
  </summary>
  <nodes>
    <node name="node-a" id="1" online="true" standby="false" maintenance="false" unclean="false" resources_running="1" type="member"/>
    <node name="node-b" id="2" online="false" standby="false" maintenance="false" unclean="false" resources_running="0" type="member"/>
  </nodes>
  <node_history><node name="node-a"/></node_history>
  <failures><failure op_key="ip_start_0" node="node-b"/></failures>
  <status code="0" message="OK"/>
</pacemaker-result>`

func TestHA(t *testing.T) {
	fsys := fstest.MapFS{
		"usr/local/psa/admin/conf/panel.ini": file("; [webserver]\n[webserver]\n;enablePleskHA = false\nenablePleskHA = true ; two nodes\n[other]\nenablePleskHA = false\n"),
		"etc/corosync/corosync.conf":         file(""), "usr/sbin/crm_mon": file(""),
	}
	f, err := HA{}.Collect(context.Background(), servicesDeps(fsys, map[string]string{"cluster-status": crmXML}))
	if err != nil {
		t.Fatal(err)
	}
	for k, want := range map[string]any{"plesk_ha": true, "cluster": true, "nodes": 2, "nodes_online": 1, "nodes_active": 1, "nodes_held": 0, "quorum": true, "fencing": false, "maintenance": false, "failures": 1} {
		if f[k] != want {
			t.Errorf("%s = %v, want %v", k, f[k], want)
		}
	}
	if b, _ := json.Marshal(f); strings.Contains(string(b), "node-a") {
		t.Errorf("a node is named: %s", b)
	}
	f, err = HA{}.Collect(context.Background(), servicesDeps(fstest.MapFS{}, nil))
	if err != nil || f["cluster"] != false || f["plesk_ha"] != false {
		t.Errorf("single server: %v %v", f, err)
	}
	if _, err = (HA{}).Collect(context.Background(), servicesDeps(fsys, nil)); err == nil {
		t.Error("an unreadable cluster must be reported")
	}
}

func TestLogsCountByKindAndSite(t *testing.T) {
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.Local)
	site := vhostLogs + "/shop.test/logs/"
	fsys := fstest.MapFS{
		site + "error_log": file(`[Thu Dec 10 00:00:00.000000 2026] [proxy_fcgi:error] [pid 1:tid 2] [client 192.0.2.7:50] AH01071: Got error 'PHP message: PHP Fatal error:  Allowed memory size of 134217728 bytes exhausted'
[Tue Dec 22 10:00:00.379963 2026] [proxy_fcgi:error] [pid 1:tid 2] [client 192.0.2.7:50] AH01071: Got error 'PHP message: PHP Fatal error:  Allowed memory size of 134217728 bytes exhausted in /var/www/x.php on line 3', referer: https://shop.test/?PHP Warning:
[Wed Dec 23 10:00:00.379963 2026] [proxy_fcgi:error] [pid 1:tid 2] [client 192.0.2.7:50] AH01071: Got error 'PHP message: PHP Fatal error:  Allowed memory size of 134217728 bytes exhausted in /var/www/x.php on line 3'
[Wed Dec 23 11:00:00.379963 2026] [ssl:warn] [pid 1:tid 2] AH01909: shop.test:443:0 server certificate does NOT include an ID which matches the server name
not a dated line PHP Fatal error: x
`),
		site + "proxy_error_log": file(`2026/12/23 09:00:00 [error] 2905#0: *42 upstream timed out (110: Connection timed out) while reading response header from upstream, client: 192.0.2.7, server: shop.test, request: "GET /connect() failed HTTP/2.0"
`),
		vhostLogs + "/Not A Site/logs/error_log": file("[Wed Dec 23 10:00:00.1 2026] [x:error] PHP Fatal error:  x\n"),
		"var/log/plesk-php83-fpm/error.log":      file("[23-Dec-2026 08:00:00] WARNING: [pool shop.test] server reached max_children setting (5), consider raising it\n"),
		"var/log/mysql/error.log":                file("2026-12-23  7:00:00 0 [Note] InnoDB: Starting crash recovery from checkpoint LSN=1\n2026-12-23  7:00:01 0 [ERROR] mysqld: Table './shop/wp_options' is marked as crashed and should be repaired\n"),
	}
	f, err := Logs{Now: func() time.Time { return now }}.Collect(context.Background(), servicesDeps(fsys, nil))
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]int{}
	for _, r := range f["errors"].([]any) {
		m := r.(map[string]any)
		got[m["kind"].(string)+"@"+m["site"].(string)] = m["count"].(int)
	}
	want := map[string]int{"php_memory@shop.test": 2, "php_slow@shop.test": 1, "php_pool_full@": 1, "db_corrupt@": 1, "db_stopped@": 1}
	if len(got) != len(want) {
		t.Errorf("kinds: %v", got)
	}
	for k, n := range want {
		if got[k] != n {
			t.Errorf("%s = %d, want %d", k, got[k], n)
		}
	}
	if f["partial"] != false || f["files"] != 4 {
		t.Errorf("files %v, partial %v", f["files"], f["partial"])
	}
	if b, _ := json.Marshal(f); strings.Contains(string(b), "192.0.2") || strings.Contains(string(b), "x.php") {
		t.Errorf("raw text left the server: %s", b)
	}
	if _, err := (Logs{}).Collect(context.Background(), servicesDeps(fstest.MapFS{}, nil)); err == nil {
		t.Error("no log at all must be reported")
	}
}

func TestAVisitorCannotForgeAnErrorOfTheSite(t *testing.T) {
	apache := "[Fri Dec 25 10:00:00.000000 2026] [authz_core:error] [pid 1:tid 2] "
	for line, want := range map[string]string{
		apache + "[client 192.0.2.1:1] AH01630: client denied by server configuration: /x/.htAH01079: y":                                  "",
		apache + "[client 192.0.2.1:1] AH01630: client denied by server configuration: /x/.htNo space left on device":                     "",
		apache + "[client 192.0.2.1:1] AH01797: client denied by server configuration: /x/PHP message: PHP Fatal error: x":                "",
		apache + "[client 192.0.2.1:1] AH01264: script not found or unable to stat: /x/AH01079: y":                                        "",
		apache + "(28)No space left on device: [client 192.0.2.1:1] AH00132: file permissions deny server access: /x/y":                   "disk_full",
		apache + "[client 192.0.2.1:1] AH01079: failed to make connection to backend: httpd-UDS":                                          "php_unreachable",
		apache + "[client 192.0.2.1:1] AH01071: Got error 'PHP message: PHP Fatal error:  Uncaught Error: x'":                             "php_fatal",
		apache + "[client 192.0.2.1:1] PHP Fatal error:  Uncaught Error: x":                                                               "php_fatal",
		apache + "mod_proxy_fcgi.c(912): [client 192.0.2.1:1] AH01078: serving URL fcgi://x/AH01079: y":                                   "",
		`2026/12/25 10:00:00 [error] 1#1: *1 FastCGI sent in stderr: "PHP message: login of AH99999: x PHP message: PHP Fatal error:  x"`: "php_fatal",
		`2026/12/25 10:00:00 [error] 1#1: *1 open() "/x/` + strings.Repeat("a", 1900) + `" failed (28: No space left on device)" ...`:     "",
		`2026/12/25 10:00:00 [error] 1#1: *1 open() "/x/a" failed (28: No space left on device), client: 192.0.2.1, request: "GET /a"`:    "disk_full",
	} {
		s := &logScan{rows: map[logKey]*logCount{}}
		s.add(line, "a.test", time.Now(), webKinds)
		got := ""
		for k := range s.rows {
			got = k.kind
		}
		if got != want {
			t.Errorf("%.160s: %q, want %q", line, got, want)
		}
	}
}

func TestLogTimes(t *testing.T) {
	for _, l := range []string{"[Thu Dec 24 00:00:13.379963 2026] [ssl:warn] x", "[Thu Dec  3 00:00:13 2026] [ssl:warn] x", "2026/12/08 16:04:08 [error] x", "[23-Dec-2026 08:00:00] NOTICE: x", "2026-12-23  7:00:00 0 [Note] x", "2026-12-24T12:40:01.123456Z 0 [ERROR] [MY-010119] x", "161224 12:40:01 [ERROR] x", "[24-Dec-2026 12:40:01.123456] WARNING: x"} {
		if _, ok := logTime(l); !ok {
			t.Errorf("no date read in %q", l)
		}
	}
}

func TestDNSIncludesStayInTheirFolderAndWithinTheBudget(t *testing.T) {
	collectDNS := func(fsys fstest.MapFS) (map[string]any, error) {
		fsys["usr/sbin/named"] = file("")
		return DNS{}.Collect(context.Background(), servicesDeps(fsys, nil))
	}
	f, err := collectDNS(fstest.MapFS{"etc/outside.conf": file(`zone "outside.test" { type master; };`), "var/named/run-root/etc/named.conf": file(`include "../../../../etc/outside.conf"; zone "in.test" { type master; };`)})
	if err == nil || f["zones_total"] != 1 {
		t.Errorf("an include left its folder: %v %v", f["zones"], err)
	}
	big := strings.Repeat("a;", 3<<20)
	if f, err = collectDNS(fstest.MapFS{"etc/named.conf": file(`include "/etc/big"; include "/etc/big";` + big), "etc/big": file(big)}); err == nil {
		t.Errorf("a huge configuration must be reported as incomplete: %v", f["zones_total"])
	}
	f, _ = collectDNS(fstest.MapFS{"etc/named.conf": file(`options { allow-transfer { none; }; }; view "v" { allow-transfer { any; }; zone "v.test" { type master; }; };`)})
	if f["transfer_open"] != 1 {
		t.Errorf("the setting of the view was not used: %v", f)
	}
}

func TestLogsHostileFiles(t *testing.T) {
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.Local)
	const at = "[Wed Dec 23 10:00:00.1 2026] [core:error] [pid 1:tid 2] [client 192.0.2.7:50] "
	log := vhostLogs + "/shop.test/logs/error_log"
	scan := func(fsys fstest.MapFS) map[string]any {
		f, _ := Logs{Now: func() time.Time { return now }}.Collect(context.Background(), servicesDeps(fsys, nil))
		return f
	}
	kinds := func(f map[string]any) string {
		var out []string
		for _, e := range f["errors"].([]any) {
			out = append(out, e.(map[string]any)["kind"].(string))
		}
		return strings.Join(out, ",")
	}
	// Words typed by a visitor never become an error of PHP.
	f := scan(fstest.MapFS{log: file(at + "AH00128: File does not exist: /var/www/x/] PHP Fatal error:  Allowed memory size of\n" +
		at + "ModSecurity: Access denied [data \"PHP message: PHP Fatal error: x\"]\n" +
		at + "AH00037: Symbolic link not allowed: /x/PHP Fatal error: y\n")})
	if kinds(f) != "missing_file" {
		t.Errorf("forged: %s", kinds(f))
	}
	// A very long line is skipped, and what follows is still read.
	f = scan(fstest.MapFS{log: file(at + strings.Repeat("x", 3*maxLogLine) + "\n" + at + "PHP Fatal error:  x\n")})
	if kinds(f) != "php_fatal" || f["partial"] != false {
		t.Errorf("long line: %s %v", kinds(f), f["partial"])
	}
	// Only the end of a huge file is read, and it is said.
	f = scan(fstest.MapFS{log: file(strings.Repeat("x\n", maxLogTail/2+100) + at + "PHP Fatal error:  x\n")})
	if kinds(f) != "php_fatal" || f["partial"] != true {
		t.Errorf("huge file: %s %v", kinds(f), f["partial"])
	}
	// All the bytes count in the budget, those of a skipped line included.
	s := &logScan{now: now, since: now.AddDate(0, 0, -7), rows: map[logKey]*logCount{}, budget: 100000, share: 100000}
	fsys := fstest.MapFS{"a": file(strings.Repeat("x", 90000)), "b": file(strings.Repeat("x", 90000)), "c": file("x")}
	for _, n := range []string{"a", "b", "c"} {
		s.file(context.Background(), fsys, n, "", webKinds)
	}
	if s.read != 100000 || s.files != 2 || !s.partial {
		t.Errorf("budget: %d bytes, %d files, partial %v", s.read, s.files, s.partial)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if s = (&logScan{budget: 1000, share: 1000}); true {
		s.file(ctx, fsys, "a", "", webKinds)
	}
	if s.files != 0 || !s.partial {
		t.Error("a cancelled audit must stop reading")
	}
}
