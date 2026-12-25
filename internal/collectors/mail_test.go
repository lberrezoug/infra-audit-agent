package collectors

import (
	"context"
	"fmt"
	"io/fs"
	"strconv"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"agent/internal/collect"
	"agent/internal/maillog"
	"agent/internal/runner"
)

func TestMailFromLab(t *testing.T) {
	now := func() time.Time { return time.Unix(1796742476+3600, 0) }
	f, err := Mail{Now: now}.Collect(context.Background(), labDeps(t))
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range map[string]any{
		"dkim_sign": true, "dkim_verify": true, "dmarc": true, "spf_enabled": true, "spf_rejects_fail": true,
		"greylisting": true, "spamassassin": true, "spamassassin_score": 7.0, "dnsbl": false,
		"relay": "auth", "cert_default": true, "dictionary_check": true, "tls_protocols": "TLSv1.2 TLSv1.3",
		"smtp_auth_tls_only": true, "imap_cleartext_auth": false, "weak_auth_schemes": true, "antivirus": "none",
	} {
		if f[k] != v {
			t.Errorf("%s = %v, want %v", k, f[k], v)
		}
	}
	lim := f["outgoing_limits"].(map[string]any)
	if lim["enabled"] != true || lim["mailbox_per_hour"] != 30 || lim["domain_per_hour"] != 50 || lim["subscription_per_hour"] != 100 {
		t.Errorf("limits = %v", lim)
	}
	q := f["queue"].(map[string]any)
	if q["total"] != 1 || q["oldest_s"] != 3600 {
		t.Errorf("queue = %v", q)
	}
	if c := q["causes"].(map[string]any); c["connection timed out"] != 1 {
		t.Errorf("causes = %v", c)
	}
}

func TestNormalizeDelayReason(t *testing.T) {
	for in, want := range map[string]string{
		"host mx.example.com[198.51.100.2] said: 550 5.1.1 <a@b.c>: Recipient address rejected": "550 5.1.1",
		"connect to 192.0.2.1[192.0.2.1]:25: Connection timed out":                              "connection timed out",
		"Host or domain name not found. Name service error for name=example.invalid type=MX":    "host not found",
		"host mx.example.com[198.51.100.2] said: 550 user jean dupont unknown":                  "550",
		"mail for client-domain.fr loops back to myself":                                        "other",
		"connect to mx.example.com[198.51.100.2]:25: Connection refused":                        "connection refused",
	} {
		if got := normalizeDelayReason(in); got != want {
			t.Errorf("%q -> %q, want %q", in, got, want)
		}
	}
}

func TestMailAuthSettingsFromLab(t *testing.T) {
	now := func() time.Time { return time.Unix(1796742476+3600, 0) }
	f, err := Mail{Now: now}.Collect(context.Background(), labDeps(t))
	if err != nil {
		t.Fatal(err)
	}
	if f["password_hashing"] != false || f["helo_is_default"] != true || f["bind_address_set"] != false {
		t.Errorf("hashing %v helo %v bind %v", f["password_hashing"], f["helo_is_default"], f["bind_address_set"])
	}
	if w := f["auth_mechanisms_weak"]; fmt.Sprint(w) != "[digest-md5 cram-md5 apop]" {
		t.Errorf("weak = %v", w)
	}
	logs := f["logs"].(map[string]any)
	if logs["status"] != "ok" || logs["files"] != 2 || logs["since"] != "2026-12-07T21:10:11Z" || logs["bytes_read"].(int64) < 100000 {
		t.Errorf("logs = %v", logs)
	}
	doms := map[string]maillog.DomainStats{}
	for _, s := range f["domains"].([]maillog.DomainStats) {
		doms[s.Domain] = s
	}
	lm, ok := doms["lab-mail.test"]
	if !ok || lm.Accounts == 0 || lm.AccountsOverThreshold != 0 {
		t.Errorf("lab-mail.test = %+v (all: %v)", lm, doms)
	}
	if lm.RejectsByProvider["apple_hm"] == 0 && doms[maillog.OtherDomain].RejectsByProvider["apple_hm"] == 0 {
		t.Errorf("the lab's iCloud refusals are not counted: %+v", doms)
	}
}

func TestMailLogsMissingKeepsSettings(t *testing.T) {
	d := labDeps(t)
	fsys := d.FS.(fstest.MapFS)
	for k := range fsys {
		if strings.HasPrefix(k, "var/log/maillog") {
			delete(fsys, k)
		}
	}
	f, err := Mail{}.Collect(context.Background(), d)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := f["domains"]; ok {
		t.Error("domains must be absent without logs")
	}
	if f["logs"].(map[string]any)["status"] != "missing" || f["dkim_sign"] != true {
		t.Errorf("logs = %v", f["logs"])
	}
}

func TestMailLogsTooLarge(t *testing.T) {
	f, err := Mail{MaxLogBytes: 1000}.Collect(context.Background(), labDeps(t))
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := f["domains"]; ok {
		t.Error("domains must be absent when the limit is reached")
	}
	if f["logs"].(map[string]any)["status"] != "too_large" {
		t.Errorf("logs = %v", f["logs"])
	}
}

func TestWeakMechanisms(t *testing.T) {
	for in, want := range map[string]string{
		"auth_mechanisms = plain login digest-md5 cram-md5 apop\n": "[digest-md5 cram-md5 apop]",
		"auth_mechanisms = plain login\n":                          "[]",
		"auth_mechanisms = PLAIN CRAM-MD5\n":                       "[cram-md5]",
	} {
		if got := fmt.Sprint(weakMechanisms([]byte(in))); got != want {
			t.Errorf("%q -> %s, want %s", in, got, want)
		}
	}
}

func TestMailLogsKeepNewestWhenOldestDoNotFit(t *testing.T) {
	f, err := Mail{MaxLogBytes: 10000}.Collect(context.Background(), labDeps(t))
	if err != nil {
		t.Fatal(err)
	}
	logs := f["logs"].(map[string]any)
	if logs["status"] != "ok" || logs["truncated"] != true || logs["files"] != 1 || logs["since"] == nil {
		t.Errorf("logs = %v", logs)
	}
	if _, ok := f["domains"]; !ok {
		t.Error("domains must be present for the files read in full")
	}
}

func TestMailReportsLineCountsAndDovecot(t *testing.T) {
	d := labDeps(t)
	f, err := Mail{}.Collect(context.Background(), d)
	if err != nil {
		t.Fatal(err)
	}
	lines := f["logs"].(map[string]any)["lines"].(maillog.LineCounts)
	if lines.SMTPAuth < 30 || lines.Unparsed != 0 {
		t.Errorf("lines = %+v", lines)
	}
	if f["has_dovecot"] != true {
		t.Errorf("has_dovecot = %v", f["has_dovecot"])
	}
	delete(d.FS.(fstest.MapFS), "usr/sbin/dovecot")
	f, _ = Mail{}.Collect(context.Background(), d)
	if f["has_dovecot"] != false {
		t.Errorf("without the binary has_dovecot = %v", f["has_dovecot"])
	}
}

func TestMailForwardingFromLabIsEmpty(t *testing.T) {
	f, err := Mail{}.Collect(context.Background(), labDeps(t))
	if err != nil {
		t.Fatal(err)
	}
	fw := f["forwarding"].(map[string]any)
	if fw["status"] != "ok" || fw["external_forwards"] != 0 || fw["sieve_external"] != 0 || len(fw["domains"].([]any)) != 0 {
		t.Errorf("forwarding = %v", fw)
	}
}

func TestMailForwardingCountsOutsideRedirects(t *testing.T) {
	d := labDeps(t)
	d.Run = runner.NewFake(map[string]runner.Result{
		"mail-options":  {Stdout: lab(t, "mail-options")},
		"domains":       {Stdout: []byte("a.example\nb.example\n")},
		"mail-forwards": {Stdout: []byte("a.example\t2\nnot a domain\t1\nb.example\tx\n")},
		"mail-domains":  {Stdout: []byte("a.example\nb.example\n")},
	})
	m := d.FS.(fstest.MapFS)
	box := "var/qmail/mailnames/b.example/"
	m[box+"jo/sieve/roundcube.sieve"] = &fstest.MapFile{Data: []byte("require [\"copy\"];\nif true { redirect :copy \"x@gmail.example\"; }\n")}
	m[box+"al/sieve/roundcube.sieve"] = &fstest.MapFile{Data: []byte("if true { redirect \"al2@A.example\"; }\n")}
	m[box+"li/sieve/x.sieve"] = &fstest.MapFile{Data: []byte("/root/x"), Mode: fs.ModeSymlink}
	m[box+"mo/sieve/a.sieve"] = &fstest.MapFile{Data: []byte("# redirect \"x@evil.example\";\nkeep;\n")}
	f, err := Mail{}.Collect(context.Background(), d)
	if err != nil {
		t.Fatal(err)
	}
	fw := f["forwarding"].(map[string]any)
	doms := fw["domains"].([]any)
	if fw["external_forwards"] != 2 || fw["sieve_external"] != 1 || len(doms) != 2 || doms[0] != "a.example" || doms[1] != "b.example" {
		t.Errorf("forwarding = %v", fw)
	}
	if fw["status"] != "partial" {
		t.Errorf("an unparsable line or an unreadable script must be reported: %v", fw)
	}
}

func TestMailForwardingQueryFails(t *testing.T) {
	d := labDeps(t)
	d.Run = runner.NewFake(map[string]runner.Result{"mail-options": {Stdout: lab(t, "mail-options")}, "mail-forwards": {ExitCode: 1}})
	f, _ := Mail{}.Collect(context.Background(), d)
	if fw := f["forwarding"].(map[string]any); fw["status"] != "error" {
		t.Errorf("forwarding = %v", fw)
	}
}

func forwardDeps(t *testing.T, domains string, failDomains bool) collect.Deps {
	d := labDeps(t)
	res := map[string]runner.Result{
		"mail-options":  {Stdout: lab(t, "mail-options")},
		"domains":       {Stdout: []byte(domains)},
		"mail-domains":  {Stdout: []byte(domains + "alias.example\n")},
		"mail-forwards": {Stdout: []byte("")},
	}
	if failDomains {
		res["domains"], res["mail-domains"] = runner.Result{ExitCode: 1}, runner.Result{ExitCode: 1}
	}
	d.Run = runner.NewFake(res)
	return d
}

func TestSieveRedirectToAliasOrCommentIsLocal(t *testing.T) {
	d := forwardDeps(t, "b.example\n", false)
	m := d.FS.(fstest.MapFS)
	box := "var/qmail/mailnames/b.example/"
	m[box+"jo/sieve/a.sieve"] = &fstest.MapFile{Data: []byte("redirect \"x@alias.example\";\n/* redirect \"x@evil.example\";\n */ keep;\n")}
	f, _ := Mail{}.Collect(context.Background(), d)
	if fw := f["forwarding"].(map[string]any); fw["status"] != "ok" || fw["sieve_external"] != 0 {
		t.Errorf("forwarding = %v", fw)
	}
}

func TestSieveWithoutHostedDomainsIsPartial(t *testing.T) {
	d := forwardDeps(t, "", true)
	d.FS.(fstest.MapFS)["var/qmail/mailnames/b.example/jo/sieve/a.sieve"] = &fstest.MapFile{Data: []byte("redirect \"x@b.example\";\n")}
	f, _ := Mail{}.Collect(context.Background(), d)
	if fw := f["forwarding"].(map[string]any); fw["status"] != "partial" || fw["sieve_external"] != 0 {
		t.Errorf("forwarding = %v", fw)
	}
}

func TestUnlistableMailboxIsPartial(t *testing.T) {
	d := forwardDeps(t, "b.example\n", false)
	m := d.FS.(fstest.MapFS)
	m["var/qmail/mailnames/b.example/jo/sieve/a.sieve"] = &fstest.MapFile{Data: []byte("keep;\n")}
	d.FS = denyFS{m, "var/qmail/mailnames/b.example/jo/sieve"}
	f, _ := Mail{}.Collect(context.Background(), d)
	if fw := f["forwarding"].(map[string]any); fw["status"] != "partial" {
		t.Errorf("forwarding = %v", fw)
	}
}

// denyFS refuses to list one directory.
type denyFS struct {
	fstest.MapFS
	dir string
}

func (f denyFS) Open(name string) (fs.File, error) {
	if name == f.dir {
		return nil, fs.ErrPermission
	}
	return f.MapFS.Open(name)
}

func (f denyFS) ReadDir(name string) ([]fs.DirEntry, error) {
	if name == f.dir {
		return nil, fs.ErrPermission
	}
	return f.MapFS.ReadDir(name)
}

func TestTooManySieveScriptsIsPartial(t *testing.T) {
	d := forwardDeps(t, "b.example\n", false)
	m := d.FS.(fstest.MapFS)
	for i := range maxSieveScripts + 1 {
		m["var/qmail/mailnames/b.example/jo/sieve/"+strconv.Itoa(i)+".sieve"] = &fstest.MapFile{Data: []byte("keep;\n")}
	}
	f, _ := Mail{}.Collect(context.Background(), d)
	if fw := f["forwarding"].(map[string]any); fw["status"] != "partial" {
		t.Errorf("forwarding = %v", fw)
	}
}
