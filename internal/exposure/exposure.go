// Package exposure looks at a site the way anyone on the Internet would:
// sensitive files the web server hands out and the protection headers it
// sends. A file counts as exposed only when the content received is
// recognised; a 200 alone proves nothing (some applications answer 200 to
// every address). Content is read in memory only and never reported.
package exposure

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"regexp"
	"strings"
	"syscall"

	"agent/internal/probe"
)

// Check is one sensitive path and how to recognise its content.
type Check struct {
	ID   string // reported name of the check
	Path string
	Info bool // an information page (phpinfo, server status) rather than a file
	HTML bool // the content is expected to be a web page
	Sig  func(body []byte) bool
}

var (
	envLineRe   = regexp.MustCompile(`(?m)^[A-Z][A-Z0-9_]*=`)
	sqlDumpRe   = regexp.MustCompile(`(?i)(-- (MySQL|MariaDB) dump|CREATE TABLE|INSERT INTO|-- PostgreSQL database dump)`)
	gitHeadRe   = regexp.MustCompile(`^(ref: refs/|[0-9a-f]{40}\s*$)`)
	laravelLog  = regexp.MustCompile(`(?m)^\[\d{4}-\d{2}-\d{2}[ T][\d:]+[^\]]*\] \w+\.(DEBUG|INFO|NOTICE|WARNING|ERROR|CRITICAL|ALERT|EMERGENCY):`)
	jsSourceRe  = regexp.MustCompile(`(require\(|module\.exports|^import |\nimport |export (default|const|function)|createServer)`)
	digitRe     = regexp.MustCompile(`\d`)
	startupRe   = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)
	wpConfigSig = func(b []byte) bool {
		return bytes.Contains(b, []byte("DB_PASSWORD")) || bytes.Contains(b, []byte("DB_NAME"))
	}
)

// isHTML is true for an HTML page (an error page, a catch-all application).
func isHTML(b []byte) bool {
	t := bytes.ToLower(bytes.TrimSpace(bytes.TrimPrefix(b, []byte("\xef\xbb\xbf"))))
	for _, p := range []string{"<!doctype html", "<html", "<head", "<body", "<!--", "<?xml"} {
		if bytes.HasPrefix(t, []byte(p)) {
			return true
		}
	}
	return false
}

func notHTML(sig func([]byte) bool) func([]byte) bool {
	return func(b []byte) bool { return !isHTML(b) && sig(b) }
}

// servedAsHTML is true when the server labels the answer as a web page; a
// file such as .env or a SQL dump is never served that way.
func servedAsHTML(r probe.Response) bool {
	return strings.Contains(strings.ToLower(r.Header.Get("Content-Type")), "text/html")
}

func prefix(p string) func([]byte) bool {
	return func(b []byte) bool { return bytes.HasPrefix(b, []byte(p)) }
}

func contains(s ...string) func([]byte) bool {
	return func(b []byte) bool {
		for _, x := range s {
			if !bytes.Contains(b, []byte(x)) {
				return false
			}
		}
		return true
	}
}

// Env, GitHead... are reusable signatures.
var (
	Env     = notHTML(envLineRe.Match)
	SQLDump = notHTML(sqlDumpRe.Match)
)

// Common checks, run on every site.
var Common = []Check{
	{ID: "git", Path: "/.git/HEAD", Sig: notHTML(gitHeadRe.Match)},
	{ID: "env", Path: "/.env", Sig: Env},
	{ID: "wp_config_backup", Path: "/wp-config.php.bak", Sig: notHTML(wpConfigSig)},
	{ID: "wp_config_backup", Path: "/wp-config.php~", Sig: notHTML(wpConfigSig)},
	{ID: "wp_config_backup", Path: "/wp-config.php.old", Sig: notHTML(wpConfigSig)},
	{ID: "wp_config_backup", Path: "/wp-config.php.save", Sig: notHTML(wpConfigSig)},
	{ID: "wp_config_backup", Path: "/.wp-config.php.swp", Sig: notHTML(wpConfigSig)},
	{ID: "sql_dump", Path: "/backup.sql", Sig: SQLDump},
	{ID: "sql_dump", Path: "/dump.sql", Sig: SQLDump},
	{ID: "sql_dump", Path: "/database.sql", Sig: SQLDump},
	{ID: "sql_dump", Path: "/db.sql", Sig: SQLDump},
	{ID: "archive", Path: "/backup.zip", Sig: prefix("PK\x03\x04")},
	{ID: "archive", Path: "/backup.tar.gz", Sig: prefix("\x1f\x8b")},
	{ID: "phpinfo", Path: "/phpinfo.php", Info: true, HTML: true, Sig: contains("phpinfo()")},
	{ID: "phpinfo", Path: "/info.php", Info: true, HTML: true, Sig: contains("phpinfo()")},
	{ID: "server_status", Path: "/server-status", Info: true, HTML: true, Sig: contains("Apache Server Status")},
	{ID: "server_status", Path: "/nginx_status", Info: true, Sig: notHTML(contains("Active connections:"))},
}

// Laravel checks, run on the domain of a Laravel application.
// Under moves checks below a web path (an application in a sub-folder of a
// site); each segment of the path is escaped for the URL.
func Under(sub string, checks []Check) []Check {
	parts := strings.Split(strings.Trim(sub, "/"), "/")
	for i, p := range parts {
		parts[i] = url.PathEscape(p)
	}
	prefix := "/" + strings.Join(parts, "/")
	out := make([]Check, len(checks))
	for i, c := range checks {
		c.Path, c.ID = prefix+c.Path, prefix+c.ID
		out[i] = c
	}
	return out
}

var Laravel = []Check{
	{ID: "/.env", Path: "/.env", Sig: Env},
	{ID: "/composer.lock", Path: "/composer.lock", Sig: notHTML(contains(`"packages"`, `"content-hash"`))},
	{ID: "/storage/logs/laravel.log", Path: "/storage/logs/laravel.log", Sig: notHTML(laravelLog.Match)},
	{ID: "/database/database.sqlite", Path: "/database/database.sqlite", Sig: prefix("SQLite format 3\x00")},
	{ID: "/artisan", Path: "/artisan", Sig: notHTML(contains("<?php"))},
}

// Node returns the checks for a Node.js application with this startup file
// ("" when unknown or not a plain file name).
func Node(startup string) []Check {
	cs := []Check{
		{ID: "/package.json", Path: "/package.json", Sig: notHTML(contains(`"name"`, `"version"`))},
		{ID: "/package-lock.json", Path: "/package-lock.json", Sig: notHTML(contains(`"lockfileVersion"`))},
		{ID: "/.env", Path: "/.env", Sig: Env},
	}
	if startupRe.MatchString(startup) && !strings.Contains(startup, "..") {
		cs = append(cs, Check{ID: "/" + startup, Path: "/" + startup, Sig: notHTML(jsSourceRe.Match)})
	}
	return cs
}

// Site is what one site shows.
type Site struct {
	Reachable bool
	CatchAll  bool     // a page that cannot exist answers 200
	Errors    int      // probes that got no answer: the result is partial
	Failed    []string // which ones, and why ("/.env: timeout")
	// Maintenance is the status a site answers to every address (0: none).
	Maintenance int
	Files       []string        // IDs of exposed files
	InfoPages   []string        // IDs of exposed information pages
	Headers     map[string]bool // protection headers and version disclosure
}

// Look runs the checks against one site. The root page gives the headers; a
// random page that cannot exist tells whether the site answers everything.
func Look(ctx context.Context, p probe.Prober, ip, host string, checks []Check) Site {
	s := Site{Files: []string{}, InfoPages: []string{}}
	if p == nil || ip == "" {
		return s
	}
	s.Failed = []string{}
	root, err := p.Get(ctx, ip, host, "/")
	if err != nil {
		return s
	}
	s.Reachable = true
	// A site in maintenance answers the same status (often 503) for every address:
	// that is its answer to anyone, so pages that get it are not missing answers.
	maintenance := 0
	if noAnswer(root.Code) {
		maintenance = root.Code
	}
	s.Headers = headers(root)
	canary, err := Canary(ctx, p, ip, host)
	if err != nil {
		s.Failed = append(s.Failed, "page that cannot exist: "+reason(err, 0))
	}
	s.CatchAll = canary != nil
	var failed []string
	s.Files, s.InfoPages, failed = Files(ctx, p, ip, host, checks, canary)
	s.Failed = append(s.Failed, failed...)
	if maintenance != 0 {
		same := fmt.Sprintf("HTTP %d", maintenance)
		kept := []string{}
		for _, f := range s.Failed {
			if !strings.HasSuffix(f, same) {
				kept = append(kept, f)
			}
		}
		if len(kept) < len(s.Failed) {
			s.Maintenance = maintenance
		}
		s.Failed = kept
	}
	s.Errors = len(s.Failed)
	return s
}

// noAnswer is true for a status that says nothing about the page asked for:
// wrong site, too many requests, a site or gateway not available (502-504).
// 403 is an answer (refused to everyone), and so is 500: the application
// failed on that address, so the file was not handed out.
func noAnswer(code int) bool { return code == 421 || code == 429 || (code >= 502 && code <= 504) }

// reason says in a few words why a probe got no answer (no detail of the site).
func reason(err error, code int) string {
	if code != 0 {
		return fmt.Sprintf("HTTP %d", code)
	}
	var ne net.Error
	switch {
	case errors.Is(err, errNoAnswer):
		var code int
		if _, scanErr := fmt.Sscanf(err.Error()[strings.LastIndex(err.Error(), "HTTP "):], "HTTP %d", &code); scanErr == nil {
			return fmt.Sprintf("HTTP %d", code)
		}
		return "no answer"
	case errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &ne) && ne.Timeout()):
		return "timeout"
	case errors.Is(err, syscall.ECONNREFUSED):
		return "connection refused"
	case errors.Is(err, syscall.ECONNRESET) || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF):
		return "connection cut"
	case err != nil && strings.Contains(strings.ToLower(err.Error()), "tls"):
		return "TLS error"
	}
	return "error"
}

var errNoAnswer = errors.New("the site did not answer for this page")

// Canary asks for a random page that cannot exist and returns its body when
// the site answers 200 (it answers every address), nil otherwise.
func Canary(ctx context.Context, p probe.Prober, ip, host string) ([]byte, error) {
	c, err := p.Get(ctx, ip, host, "/"+randomName())
	if err != nil {
		return nil, err
	}
	if noAnswer(c.Code) {
		return nil, fmt.Errorf("%w: HTTP %d", errNoAnswer, c.Code)
	}
	if c.Code != 200 {
		return nil, nil
	}
	if c.Body == nil {
		return []byte{}, nil
	}
	return c.Body, nil
}

// Files returns the IDs of the checks whose content is recognised, split
// between files and information pages. canary is the body of a page that
// cannot exist when the site answers everything (nil otherwise): an identical
// answer is never counted.
func Files(ctx context.Context, p probe.Prober, ip, host string, checks []Check, canary []byte) (files, info, failed []string) {
	files, info, failed = []string{}, []string{}, []string{}
	seen := map[string]bool{}
	for _, c := range checks {
		if seen[c.ID] {
			continue
		}
		r, err := p.Get(ctx, ip, host, c.Path)
		if err != nil {
			failed = append(failed, c.ID+": "+reason(err, 0))
			continue
		}
		if noAnswer(r.Code) {
			failed = append(failed, c.ID+": "+reason(nil, r.Code))
			continue
		}
		if r.Code != 200 || len(r.Body) == 0 || (canary != nil && bytes.Equal(r.Body, canary)) || (!c.HTML && servedAsHTML(r)) || !c.Sig(r.Body) {
			continue
		}
		seen[c.ID] = true
		if c.Info {
			info = append(info, c.ID)
		} else {
			files = append(files, c.ID)
		}
	}
	return files, info, failed
}

func headers(r probe.Response) map[string]bool {
	h := r.Header
	xfo := strings.ToUpper(strings.TrimSpace(h.Get("X-Frame-Options")))
	csp := strings.ToLower(strings.Join(h.Values("Content-Security-Policy"), ";"))
	powered := false
	for _, v := range h.Values("X-Powered-By") {
		if digitRe.MatchString(v) {
			powered = true
		}
	}
	return map[string]bool{
		"hsts":               strings.Contains(strings.ToLower(h.Get("Strict-Transport-Security")), "max-age="),
		"nosniff":            strings.EqualFold(strings.TrimSpace(h.Get("X-Content-Type-Options")), "nosniff"),
		"frame_protection":   xfo == "DENY" || xfo == "SAMEORIGIN" || strings.Contains(csp, "frame-ancestors"),
		"csp":                csp != "",
		"server_version":     digitRe.MatchString(h.Get("Server")),
		"powered_by_version": powered,
	}
}

func randomName() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return "audit-" + hex.EncodeToString(b)
}
