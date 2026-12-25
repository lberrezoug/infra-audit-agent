package collectors

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"net/netip"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"agent/internal/collect"
	"agent/internal/maillog"
	"agent/internal/runner"
	"agent/internal/safefs"
)

// Mail reports the anti-spam and sending protections Plesk provides for free,
// and the mail queue reduced to counts (no address ever leaves the server).
type Mail struct {
	Now         func() time.Time
	MaxLogBytes int64 // 0 means maillog.MaxBytes
}

// logReadTimeout bounds the time spent reading the mail logs.
const logReadTimeout = 3 * time.Minute

func (Mail) Name() string { return "mail" }
func (Mail) Applies(e collect.Env) bool {
	return e.HasPostfix && !(e.OtherPanel && !e.HasPlesk)
}

func (m Mail) Collect(ctx context.Context, d collect.Deps) (map[string]any, error) {
	now := time.Now
	if m.Now != nil {
		now = m.Now
	}
	if !hasPlesk(d) {
		return plainMail(ctx, d, now())
	}
	f := map[string]any{}
	out, err := run(ctx, d, "mail-options")
	if err != nil {
		return f, err
	}
	o := colonPairs(out)
	on := func(k string) bool { return o[k] == "on" }
	f["dkim_sign"], f["dkim_verify"], f["dmarc"] = on("DKIM Sign Outgoing Mail"), on("DKIM Verify Incoming Mail"), on("DMARC Policy")
	f["dnsbl"], f["dictionary_check"] = on("Enable MAPS spam protection"), on("Check the passwords in the dictionary")
	f["relay"], f["antivirus"] = o["Relaying"], o["VirusFilter"]
	f["cert_default"] = strings.EqualFold(o["Certificate"], "default certificate")
	num := func(k string) int { v, _ := strconv.Atoi(o[k]); return v }
	f["outgoing_limits"] = map[string]any{
		"enabled":               on("Limits on outgoing email messages"),
		"mailbox_per_hour":      num("The number of outgoing messages from a mailbox (per hour)."),
		"domain_per_hour":       num("The number of outgoing messages from a domain (per hour)."),
		"subscription_per_hour": num("The number of outgoing messages from a subscription (per hour)."),
	}
	if out, err := run(ctx, d, "mail-spf"); err == nil {
		s := colonPairs(out)
		f["spf_enabled"] = s["SPF spam protection"] == "on"
		f["spf_rejects_fail"] = strings.HasPrefix(s["SPF checking mode"], "Reject")
	}
	if out, err := run(ctx, d, "greylisting"); err == nil {
		f["greylisting"] = regexp.MustCompile(`Grey listing checking\s+enabled`).Match(out)
	}
	var notes []string
	switch out, err := run(ctx, d, "spamassassin"); {
	case err == nil:
		f["spamassassin"] = regexp.MustCompile(`(?m)^Status\s+true`).Match(out)
		if m := regexp.MustCompile(`The score that a message must\s+([0-9.]+)`).FindSubmatch(out); m != nil {
			f["spamassassin_score"], _ = strconv.ParseFloat(string(m[1]), 64)
		}
	case errors.Is(err, runner.ErrNotFound):
		f["spamassassin"] = false // the Plesk component is not installed
	default:
		notes = append(notes, "spamassassin status could not be read") // left out: unknown
	}
	if av, spam, ok := mailScanners(d.FS); ok {
		f["mail_antivirus"], f["mail_antispam"] = av, spam
	}
	notes = append(notes, mailServer(ctx, d, now(), f)...)
	if out, err := run(ctx, d, "server-pref"); err == nil {
		if v, ok := colonPairs(out)["email-password-hashing"]; ok {
			f["password_hashing"] = v == "true"
		}
	}
	var hosted []string
	out, err = run(ctx, d, "domains")
	if err == nil {
		hosted = strings.Fields(string(out))
	}
	m.logStats(ctx, d, now(), hosted, f)
	f["forwarding"] = forwarding(ctx, d)
	return f, collect.Partial(notes...)
}

// mailServer reads the settings of Postfix and Dovecot themselves and the
// queue, the same with or without a control panel.
func mailServer(ctx context.Context, d collect.Deps, now time.Time, f map[string]any) (notes []string) {
	if out, err := run(ctx, d, "postfix-tls"); err == nil {
		p := keyValues(out)
		f["tls_protocols"], f["smtp_auth_tls_only"] = p["smtpd_tls_protocols"], p["smtpd_tls_auth_only"] == "yes"
	}
	if out, err := run(ctx, d, "dovecot-config"); err == nil {
		s := string(out)
		f["imap_cleartext_auth"] = strings.Contains(s, "auth_allow_cleartext = yes") || strings.Contains(s, "disable_plaintext_auth = no")
		f["weak_auth_schemes"] = strings.Contains(s, "auth_allow_weak_schemes = yes")
	}
	// A very large queue is cut at the most a command may return: what was read is
	// kept, and said to be a minimum. It is when it matters most.
	if res, err := d.Run.Run(ctx, "mail-queue"); err != nil || (res.ExitCode != 0 && !res.Truncated) {
		if _, missing := fs.Stat(d.FS, "usr/sbin/postqueue"); missing == nil {
			notes = append(notes, "mail queue could not be read")
		}
	} else if q, err := parseQueue(res.Stdout, now); err == nil {
		if res.Truncated {
			q["at_least"] = true
		}
		f["queue"] = q
	} else {
		notes = append(notes, "mail queue could not be read entirely")
	}
	if out, err := run(ctx, d, "doveconf-auth"); err == nil {
		f["auth_mechanisms_weak"] = weakMechanisms(out)
	}
	if out, err := run(ctx, d, "postconf-helo"); err == nil {
		p := keyValues(out)
		f["helo_is_default"] = p["smtp_helo_name"] == "$myhostname" || p["smtp_helo_name"] == ""
		f["bind_address_set"] = p["smtp_bind_address"] != ""
	}
	_, err := fs.Stat(d.FS, "usr/sbin/dovecot")
	f["has_dovecot"] = err == nil
	return notes
}

// plainMail is the "mail" section of a server without a control panel.
func plainMail(ctx context.Context, d collect.Deps, now time.Time) (map[string]any, error) {
	f := map[string]any{"panel": "none"}
	notes := mailServer(ctx, d, now, f)
	out, err := run(ctx, d, "postconf-access")
	if err != nil {
		return f, collect.Partial(append(notes, "Postfix settings could not be read")...)
	}
	p := keyValues(out)
	f["local_only"] = localOnly(p["inet_interfaces"])
	f["relay"] = "auth"
	if openRelay(p) {
		f["relay"] = "open"
	}
	return f, collect.Partial(notes...)
}

// openRelay tells whether Postfix forwards mail for anyone: a network open to
// all in "mynetworks", or no restriction that refuses other destinations
// (postconf(5): smtpd_relay_restrictions, smtpd_recipient_restrictions).
func openRelay(p map[string]string) bool {
	for _, n := range strings.FieldsFunc(p["mynetworks"], func(r rune) bool { return r == ',' || r == ' ' || r == '\t' }) {
		if strings.HasSuffix(n, "/0") {
			return true
		}
	}
	return !refusesOthers(p["smtpd_relay_restrictions"]) && !refusesOthers(p["smtpd_recipient_restrictions"])
}

// refusesOthers reads one list in its order: what follows "permit" is never used.
func refusesOthers(list string) bool {
	for _, w := range strings.FieldsFunc(list, func(r rune) bool { return strings.ContainsRune(", \t{}", r) }) {
		switch w {
		case "permit":
			return false
		case "reject_unauth_destination", "defer_unauth_destination", "reject", "defer":
			return true
		}
	}
	return false
}

// localOnly tells whether Postfix listens to the server itself only.
func localOnly(interfaces string) bool {
	list := strings.FieldsFunc(interfaces, func(r rune) bool { return strings.ContainsRune(", \t", r) })
	for _, w := range list {
		a, err := netip.ParseAddr(strings.Trim(w, "[]"))
		if w != "loopback-only" && w != "localhost" && (err != nil || !a.IsLoopback()) {
			return false
		}
	}
	return len(list) > 0
}

var (
	forwardLine = regexp.MustCompile(`^(\S+)\t(\d+)$`)
)

// Bounds of the Sieve search: mail domains, mailbox directories visited in
// all, and scripts of one mailbox. Beyond them the status is "partial".
const (
	maxMailDomains  = 10000
	maxMailboxes    = 50000
	maxSieveScripts = 1000
)

// forwarding counts mailboxes that forward mail outside the server (M20), a
// classic sign of a stolen mailbox: Plesk forwarding (internal table
// mail_redir, filled by "plesk bin mail -forwarding-addresses") and Sieve
// "redirect" actions (RFC 5228) in the mailbox filters. The query returns
// only domain names and counts; no address leaves the database. Any part
// that cannot be read makes the status "partial".
func forwarding(ctx context.Context, d collect.Deps) map[string]any {
	out, err := run(ctx, d, "mail-forwards")
	if err != nil {
		return map[string]any{"status": "error"}
	}
	status, total, sieve := "ok", 0, 0
	doms := map[string]bool{}
	for _, l := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		if l == "" {
			continue
		}
		mt := forwardLine.FindStringSubmatch(l)
		if mt == nil || !runner.DomainPattern.MatchString(mt[1]) {
			status = "partial"
			continue
		}
		n, _ := strconv.Atoi(mt[2])
		total += n
		doms[mt[1]] = true
	}
	local := map[string]bool{}
	if out, err := run(ctx, d, "mail-domains"); err == nil {
		for _, a := range strings.Fields(string(out)) {
			local[strings.ToLower(a)] = true
		}
	} else {
		// Without the domains whose mail stays here, local and outside redirects cannot be told apart.
		return forwardResult("partial", total, 0, doms)
	}
	const root = "var/qmail/mailnames"
	domDirs, err := safefs.ReadDir(d.FS, root, maxMailDomains)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		status = "partial"
	}
	boxesSeen := 0
	for _, dd := range domDirs {
		if !dd.IsDir() || !runner.DomainPattern.MatchString(dd.Name()) {
			continue
		}
		boxes, err := safefs.ReadDir(d.FS, root+"/"+dd.Name(), maxMailboxes)
		if err != nil {
			status = "partial"
			continue
		}
		for _, bx := range boxes {
			if !bx.IsDir() {
				continue
			}
			if boxesSeen++; boxesSeen > maxMailboxes || ctx.Err() != nil {
				return forwardResult("partial", total, sieve, doms)
			}
			dir := root + "/" + dd.Name() + "/" + bx.Name() + "/sieve"
			scripts, err := safefs.ReadDir(d.FS, dir, maxSieveScripts)
			if err != nil {
				if !errors.Is(err, fs.ErrNotExist) {
					status = "partial"
				}
				continue
			}
			external := false
			for _, sc := range scripts {
				if !strings.HasSuffix(sc.Name(), ".sieve") {
					continue
				}
				b, err := safefs.ReadFile(d.FS, dir+"/"+sc.Name(), maxSmallFile)
				if err != nil {
					status = "partial"
					continue
				}
				// Every script counts, active or not.
				targets, ok := sieveRedirects(string(b))
				if !ok {
					status = "partial" // cannot be read with confidence: unknown, not clean
				}
				for _, dom := range targets {
					if dom != "" && !local[dom] {
						external = true
					}
				}
			}
			if external {
				sieve++
				doms[dd.Name()] = true
			}
		}
	}
	return forwardResult(status, total, sieve, doms)
}

func forwardResult(status string, total, sieve int, doms map[string]bool) map[string]any {
	names := make([]string, 0, len(doms))
	for n := range doms {
		names = append(names, n)
	}
	sort.Strings(names)
	return map[string]any{"status": status, "external_forwards": total, "sieve_external": sieve, "domains": toAny(names)}
}

// logStats reads the mail logs on the server and adds counters only. When
// the logs are missing, unreadable, too large or too slow to read, "domains"
// is left out and logs.status says why; the settings above stay valid.
func (m Mail) logStats(ctx context.Context, d collect.Deps, now time.Time, hosted []string, f map[string]any) {
	limit := m.MaxLogBytes
	if limit <= 0 {
		limit = maillog.MaxBytes
	}
	ctx, cancel := context.WithTimeout(ctx, logReadTimeout)
	defer cancel()
	a := maillog.NewAnalyzer(hosted)
	a.CountAttempts(now)
	info, err := maillog.Scan(ctx, d.FS, limit, now, a)
	logs := map[string]any{"files": info.Files, "bytes_read": info.BytesRead, "truncated": info.Truncated}
	if !info.Since.IsZero() {
		logs["since"] = info.Since.UTC().Format(time.RFC3339)
	}
	switch {
	case err == nil:
		logs["status"] = "ok"
		logs["lines"] = a.Lines()
		f["domains"] = a.Result()
		f["login_attempts_24h"] = a.Attempts()
	case errors.Is(err, maillog.ErrNoLogs):
		logs["status"] = "missing"
	case errors.Is(err, maillog.ErrTooLarge):
		logs["status"] = "too_large"
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, context.Canceled):
		logs["status"] = "timeout"
	default:
		logs["status"] = "unreadable"
	}
	if err != nil {
		delete(logs, "since") // partial reads are not reported
	}
	f["logs"] = logs
}

// weakMechanisms lists the challenge-response mechanisms Dovecot accepts;
// they need passwords stored in clear or reversible form.
func weakMechanisms(out []byte) []string {
	_, v, _ := strings.Cut(string(out), "=")
	on := map[string]bool{}
	for _, w := range strings.Fields(strings.ToLower(v)) {
		on[w] = true
	}
	weak := []string{}
	for _, w := range []string{"digest-md5", "cram-md5", "apop"} {
		if on[w] {
			weak = append(weak, w)
		}
	}
	return weak
}

// keyValues reads "name = value" lines (postconf, doveconf).
func keyValues(out []byte) map[string]string {
	p := map[string]string{}
	for _, l := range strings.Split(string(out), "\n") {
		if k, v, ok := strings.Cut(l, "="); ok {
			p[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}
	return p
}

// parseQueue reads "postqueue -j" (one JSON object per line) and keeps only
// counts: total, age of the oldest message and delay causes. It fails when
// the output cannot be read to the end (a line longer than 1 MB): the counts
// would then be too low.
func parseQueue(b []byte, now time.Time) (map[string]any, error) {
	total, oldest := 0, 0
	causes := map[string]any{}
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		var m struct {
			Arrival    int64 `json:"arrival_time"`
			Recipients []struct {
				DelayReason string `json:"delay_reason"`
			} `json:"recipients"`
		}
		if json.Unmarshal(sc.Bytes(), &m) != nil {
			continue
		}
		total++
		if age := int(now.Unix() - m.Arrival); age > oldest {
			oldest = age
		}
		for _, r := range m.Recipients {
			if r.DelayReason != "" {
				c := normalizeDelayReason(r.DelayReason)
				n, _ := causes[c].(int)
				causes[c] = n + 1
			}
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return map[string]any{"total": total, "oldest_s": oldest, "causes": causes}, nil
}

var (
	enhancedCodeRe = regexp.MustCompile(`\b([245]\d\d)[ -]([245]\.\d{1,3}\.\d{1,3})\b`)
	basicCodeRe    = regexp.MustCompile(`said: ([245]\d\d)\b`)
)

// causeWords maps phrases of Postfix delay reasons to fixed causes.
var causeWords = []struct{ match, cause string }{
	{"connection timed out", "connection timed out"},
	{"connection refused", "connection refused"},
	{"host or domain name not found", "host not found"},
	{"name service error", "host not found"},
	{"no route to host", "no route to host"},
	{"network is unreachable", "network unreachable"},
	{"tls", "tls error"},
	{"mailbox full", "mailbox full"},
	{"over quota", "mailbox full"},
}

// normalizeDelayReason reduces a Postfix delay reason to an SMTP code or to
// one cause from a fixed list, so no name or address can leave the server.
func normalizeDelayReason(s string) string {
	if m := enhancedCodeRe.FindStringSubmatch(s); m != nil {
		return m[1] + " " + m[2]
	}
	if m := basicCodeRe.FindStringSubmatch(s); m != nil {
		return m[1]
	}
	low := strings.ToLower(s)
	for _, c := range causeWords {
		if strings.Contains(low, c.match) {
			return c.cause
		}
	}
	return "other"
}

// mailScanners lists the mail filters running now, from the program names of
// the processes: whatever installed them (SpamAssassin of Plesk, Plesk Email
// Security, Warden, Dr.Web, Kaspersky), what runs is what filters the mail.
// Only these fixed names are reported.
func mailScanners(fsys fs.FS) (antivirus, antispam []any, ok bool) {
	entries, err := fs.ReadDir(fsys, "proc")
	if err != nil {
		return nil, nil, false
	}
	seen := map[string]bool{}
	for _, e := range entries {
		if _, err := strconv.Atoi(e.Name()); err != nil {
			continue
		}
		// The account of a website can give any name to its own program.
		if info, err := fs.Stat(fsys, "proc/"+e.Name()); err != nil || !systemAccount(info) {
			continue
		}
		b, err := fs.ReadFile(fsys, "proc/"+e.Name()+"/comm")
		if err != nil {
			continue
		}
		name := strings.TrimSpace(string(b))
		name = name[strings.LastIndex(name, "/")+1:] // a Perl daemon may show its path
		// The name is the one of the link used to start a program: the file that runs
		// decides, or anyone could start "su" under the name of a filter.
		exe, err := fs.ReadLink(fsys, "proc/"+e.Name()+"/exe")
		if err != nil {
			continue
		}
		exe = path.Base(exe)
		for prefix, scanner := range mailScannerNames {
			if strings.HasPrefix(name, prefix) && (strings.HasPrefix(exe, prefix) || perlScanners[prefix] && strings.HasPrefix(exe, "perl")) {
				seen[scanner] = true
			}
		}
	}
	antivirus, antispam = []any{}, []any{}
	for _, s := range []string{"clamav", "drweb", "kaspersky"} {
		if seen[s] {
			antivirus = append(antivirus, s)
		}
	}
	for _, s := range []string{"spamassassin", "rspamd", "amavis"} {
		if seen[s] {
			antispam = append(antispam, s)
		}
	}
	return antivirus, antispam, true
}

// systemAccount is false for the owner of a website or any other person: their
// accounts are numbered from 1000 (UID_MIN of login.defs).
func systemAccount(info fs.FileInfo) bool {
	st, ok := info.Sys().(*syscall.Stat_t)
	return !ok || st.Uid < 1000
}

// perlScanners are written in Perl: /usr/bin/perl is the program that runs.
var perlScanners = map[string]bool{"spamd": true, "amavi": true}

// mailScannerNames maps the start of a program name (at most 15 characters
// in /proc) to the filter it is.
var mailScannerNames = map[string]string{
	"clamd": "clamav", "drweb": "drweb", "kav4ms": "kaspersky",
	"spamd": "spamassassin", "rspamd": "rspamd", "amavi": "amavis",
}
