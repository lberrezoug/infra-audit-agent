package maillog

import (
	"hash/maphash"
	"net/netip"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// OtherDomain groups mail of domains not hosted on this server, of logins
// without a domain, and of messages whose sender is unknown.
const OtherDomain = "other"

// Thresholds of a stolen mailbox (MESSAGERIE M25, M27): more distinct source
// addresses for one account than this, in one hour or in one day.
const (
	MaxIPsPerHour = 5
	MaxIPsPerDay  = 20
)

// DayCount is a count for one UTC day (YYYY-MM-DD).
type DayCount struct {
	Day   string `json:"day"`
	Count int    `json:"count"`
}

// DomainStats holds counters only: no login, address, recipient or subject.
type DomainStats struct {
	Domain                  string         `json:"domain"`
	Accounts                int            `json:"accounts"`
	MaxIPsPerAccount1h      int            `json:"max_ips_per_account_1h"`
	MaxIPsPerAccount24h     int            `json:"max_ips_per_account_24h"`
	AccountsOverThreshold   int            `json:"accounts_over_threshold"`
	SentPerDay              []DayCount     `json:"sent_per_day"`
	MaxSentPerAccountDay    int            `json:"max_sent_per_account_day"`
	ImapMaxIPsPerAccount24h int            `json:"imap_max_ips_per_account_24h"`
	RejectsByProvider       map[string]int `json:"rejects_by_provider"`
	LocalSubmissions        int            `json:"local_submissions"`
	MaxLocalPerDay          int            `json:"max_local_per_day"` // sent by the sites and scripts of the server
}

// MaxSourcesCounted caps each set of source addresses: above the thresholds
// only the fact matters, and memory stays bounded.
const MaxSourcesCounted = 100

// LineCounts says how many lines of each kind were recognised. Unparsed lines
// look like a known kind but did not match its format: a log format the
// agent does not know must not read as "nothing suspicious".
type LineCounts struct {
	SMTPAuth  int `json:"smtp_auth"`
	IMAPLogin int `json:"imap_login"`
	Pickup    int `json:"pickup"`
	Refused   int `json:"refused"`
	Unparsed  int `json:"unparsed"`
	// Refused logins, in every file read (Attempts keeps the last 24 hours).
	SMTPFailed int `json:"smtp_failed"`
	IMAPFailed int `json:"imap_failed"`
}

func (c *LineCounts) add(o LineCounts) {
	c.SMTPAuth += o.SMTPAuth
	c.IMAPLogin += o.IMAPLogin
	c.Pickup += o.Pickup
	c.Refused += o.Refused
	c.Unparsed += o.Unparsed
	c.SMTPFailed += o.SMTPFailed
	c.IMAPFailed += o.IMAPFailed
}

var (
	// Each pattern reads what one program wrote, from the first character: the
	// text of a line holds names, subjects and addresses chosen by strangers.
	smtpdAuthRe = regexp.MustCompile(`^(\w+): client=[^ ]*\[([0-9A-Fa-f:.]+)\](?::\d+)?, sasl_method=[^,]*, sasl_username=([^ ,]+)`)
	pickupRe    = regexp.MustCompile(`^(\w+): uid=\d+ from=<([^>]*)>`)
	deliveryRe  = regexp.MustCompile(`^(\w+): to=<[^>]*>,.*? relay=([^,\[ ]+)[^,]*,.* status=(?:deferred|bounced) \((.*)\)`)
	smtpFailRe  = regexp.MustCompile(`^warning: [^ ]*\[([0-9A-Fa-f:.]+)\](?::\d+)?: SASL [\w-]+ authentication failed`)
	// The same lines in a form not read by the others: their start is still what the
	// program writes, never what a stranger typed.
	saslWarnRe  = regexp.MustCompile(`^warning: [^ ]*\[[^\] ]*\][^ ]* SASL .* authentication failed`)
	imapWarnRe  = regexp.MustCompile(`^[a-z0-9]+-login: [^<]*\(auth failed, `)
	imapLoginRe = regexp.MustCompile(`^[a-z0-9]+-login: (?:Login|Logged in): `)
	imapFailRe  = regexp.MustCompile(`^(?:imap|pop3|managesieve|submission)-login: [^<]*\(auth failed, (\d{1,6}) attempts[^<]*user=<.*>, (?:method=[\w-]+, )?rip=([0-9A-Fa-f:.]+), lip=`)
	removedRe   = regexp.MustCompile(`^(\w+): removed$`)
	dovecotRe   = regexp.MustCompile(`^(?:imap|pop3)-login: (?:Login|Logged in): user=<([^>]+)>.*?\brip=([0-9A-Fa-f:.]+)`)
	smtpdUserRe = regexp.MustCompile(`^\w+: client=.*sasl_username=`)
	programRe   = regexp.MustCompile(`^(postfix[^ :\[]*/(smtpd|pickup|smtp|qmgr)|(dovecot))(?:\[\d+\])?: `)
	// Tag of a mail program under a name of its own ("syslog_name" of Postfix).
	mailTagRe = regexp.MustCompile(`^[^ ]*(/smtpd|/pickup|dovecot[^ ]*|-login)(\[\d+\])?: `)
	// Words of the lines read here, to tell a log format the agent does not know.
	knownWordsRe = regexp.MustCompile(`sasl_username=|/pickup\[|-login: (Login|Logged in|Disconnected)|SASL \S+ authentication failed`)
	policyRe     = regexp.MustCompile(`\b([45])\.7\.(\d{1,3})\b`)
)

type set map[uint64]struct{}

// account keeps, for one login, hashed source addresses per hour and per day.
type account struct {
	perHour map[int64]set
	perDay  map[int64]set
	sent    map[int64]int
}

func newAccount() *account {
	return &account{map[int64]set{}, map[int64]set{}, map[int64]int{}}
}

func addTo(m map[int64]set, k int64, h uint64) {
	if m[k] == nil {
		m[k] = set{}
	}
	if len(m[k]) < MaxSourcesCounted {
		m[k][h] = struct{}{}
	}
}

func mergeSets(dst, src map[int64]set) {
	for k, s := range src {
		for h := range s {
			addTo(dst, k, h)
		}
	}
}

func maxSet(m map[int64]set) int {
	n := 0
	for _, s := range m {
		n = max(n, len(s))
	}
	return n
}

type domain struct {
	smtp, imap map[uint64]*account
	sentDay    map[int64]int
	rejects    map[string]int
	local      int
	localDay   map[int64]int
}

// state holds the counters of one or several files.
type state struct {
	domains map[string]*domain
	lines   LineCounts
	logins  int // accounts kept, over all the domains
	failed  int // refused logins of the last 24 hours
	from    set // their sources
}

func newState() *state { return &state{domains: map[string]*domain{}, from: set{}} }

func (st *state) dom(name string) *domain {
	d := st.domains[name]
	if d == nil {
		d = &domain{smtp: map[uint64]*account{}, imap: map[uint64]*account{}, sentDay: map[int64]int{}, rejects: map[string]int{}, localDay: map[int64]int{}}
		st.domains[name] = d
	}
	return d
}

// maxAttackSources bounds the sources of refused logins kept in memory; the
// count then reads as "at least".
const maxAttackSources = 200_000

func (st *state) addSource(h uint64) {
	if len(st.from) < maxAttackSources {
		st.from[h] = struct{}{}
	}
}

// Bounds of what is kept in memory while a log is read; no real server gets near.
const (
	maxAccounts = 100_000
	maxQueueIDs = 500_000
	maxRefusals = 1_000_000
)

// mergeAccounts keeps at most maxAccounts over all the files read.
func (st *state) mergeAccounts(dst, src map[uint64]*account) {
	for k, a := range src {
		d := dst[k]
		if d == nil {
			if st.logins >= maxAccounts {
				st.lines.Unparsed++ // said, not hidden: the counts are too low
				continue
			}
			st.logins++
			dst[k] = a
			continue
		}
		mergeSets(d.perHour, a.perHour)
		mergeSets(d.perDay, a.perDay)
		for day, n := range a.sent {
			d.sent[day] += n
		}
	}
}

func (st *state) merge(src *state) {
	st.lines.add(src.lines)
	st.failed += src.failed
	for h := range src.from {
		st.addSource(h)
	}
	for name, s := range src.domains {
		d := st.dom(name)
		st.mergeAccounts(d.smtp, s.smtp)
		st.mergeAccounts(d.imap, s.imap)
		for k, n := range s.sentDay {
			d.sentDay[k] += n
		}
		for k, n := range s.rejects {
			d.rejects[k] += n
		}
		d.local += s.local
		for k, n := range s.localDay {
			d.localDay[k] += n
		}
	}
}

// Analyzer turns log lines into per-domain counters. Logins and addresses
// are reduced to hashes; no part of a line is kept once it is read, except
// queue ids, kept until Postfix removes the message.
type Analyzer struct {
	hosted  map[string]string // lower-case name -> name
	seed    maphash.Seed
	total   *state
	pending *state
	queue   map[string]string // queue id -> domain
	seen    map[uint64]struct{}
	since   time.Time // start of the last 24 hours; zero: Attempts stays at 0
}

// Attempts counts the refused logins of the last 24 hours, never whose.
type Attempts struct {
	Failed  int `json:"failed"`
	Sources int `json:"sources"`
}

// CountAttempts sets the end of the 24 hours covered by Attempts.
func (a *Analyzer) CountAttempts(now time.Time) { a.since = now.Add(-24 * time.Hour) }

// Attempts returns the refused logins of the committed files.
func (a *Analyzer) Attempts() Attempts { return Attempts{a.total.failed, len(a.total.from)} }

func (a *Analyzer) refused(st *state, n int, ip string, t time.Time) {
	if a.since.IsZero() || t.Before(a.since) || t.After(a.since.Add(25*time.Hour)) { // a line without a time is before
		return
	}
	st.failed += n
	st.addSource(a.hash(sourceKey(ip)))
}

// NewAnalyzer counts per domain for the domains hosted on the server; every
// other domain is grouped under OtherDomain.
func NewAnalyzer(hosted []string) *Analyzer {
	a := &Analyzer{hosted: map[string]string{}, seed: maphash.MakeSeed(), total: newState(), queue: map[string]string{}, seen: map[uint64]struct{}{}}
	for _, d := range hosted {
		low := strings.ToLower(d)
		a.hosted[low] = low
	}
	return a
}

// Begin starts a file; its lines count only once Commit is called.
func (a *Analyzer) Begin() func(Line) {
	a.pending = newState()
	return a.add
}

// Commit adds the counters of the file read since Begin.
func (a *Analyzer) Commit() {
	if a.pending != nil {
		a.total.merge(a.pending)
		a.pending = nil
	}
}

// Lines returns how many lines of each kind were recognised in committed files.
func (a *Analyzer) Lines() LineCounts { return a.total.lines }

func (a *Analyzer) hash(s string) uint64 { return maphash.String(a.seed, s) }

// domainOf returns the canonical name of a hosted domain (never a slice of
// the log line), or OtherDomain.
func (a *Analyzer) domainOf(addr string) string {
	at := strings.LastIndexByte(addr, '@')
	if at < 0 {
		return OtherDomain
	}
	if d, ok := a.hosted[strings.ToLower(addr[at+1:])]; ok {
		return d
	}
	return OtherDomain
}

// sourceKey groups the addresses of one client: an IPv4 address, or the /64
// of an IPv6 address (phones rotate temporary addresses inside it).
func sourceKey(ip string) string {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return ip
	}
	addr = addr.Unmap().WithZone("")
	if addr.Is6() {
		p, _ := addr.Prefix(64)
		return p.String()
	}
	return addr.String()
}

func (a *Analyzer) login(set map[uint64]*account, login, ip string, t time.Time) *account {
	k := a.hash(strings.ToLower(login))
	acc := set[k]
	if acc == nil {
		if a.pending.logins >= maxAccounts {
			a.pending.lines.Unparsed++ // said, not hidden: the counts are too low
			return newAccount()
		}
		a.pending.logins++
		acc = newAccount()
		set[k] = acc
	}
	if !t.IsZero() {
		h := a.hash(sourceKey(ip))
		addTo(acc.perHour, t.Unix()/3600, h)
		addTo(acc.perDay, t.Unix()/86400, h)
	}
	return acc
}

// keep remembers the domain of a message until Postfix removes it.
func (a *Analyzer) keep(st *state, id, name string) {
	if len(a.queue) >= maxQueueIDs {
		st.lines.Unparsed++
		return
	}
	a.queue[strings.Clone(id)] = name
}

func (a *Analyzer) add(l Line) {
	st := a.pending
	if st == nil {
		return
	}
	program, text, ok := message(l.Text)
	if program == "" {
		if knownWordsRe.MatchString(l.Text) && (!ok || mailTagRe.MatchString(text)) {
			st.lines.Unparsed++
		}
		return
	}
	switch {
	// Before the accepted logins: a refused one names its account the same way.
	case program == "smtpd" && strings.HasPrefix(text, "warning: "):
		if !saslWarnRe.MatchString(text) {
			return
		}
		m := smtpFailRe.FindStringSubmatch(text)
		if m == nil {
			st.lines.Unparsed++
			return
		}
		st.lines.SMTPFailed++
		a.refused(st, 1, m[1], l.Time)
	case program == "smtpd" && smtpdUserRe.MatchString(text):
		m := smtpdAuthRe.FindStringSubmatch(text)
		if m == nil {
			st.lines.Unparsed++
			return
		}
		st.lines.SMTPAuth++
		name := a.domainOf(m[3])
		a.keep(st, m[1], name)
		d := st.dom(name)
		acc := a.login(d.smtp, m[3], m[2], l.Time)
		if !l.Time.IsZero() {
			day := l.Time.Unix() / 86400
			acc.sent[day]++
			d.sentDay[day]++
		}
	case program == "dovecot" && imapWarnRe.MatchString(text):
		m := imapFailRe.FindStringSubmatch(text)
		if m == nil {
			st.lines.Unparsed++
			return
		}
		n, _ := strconv.Atoi(m[1]) // digits only
		st.lines.IMAPFailed += n
		a.refused(st, n, m[2], l.Time)
	case program == "dovecot" && imapLoginRe.MatchString(text):
		m := dovecotRe.FindStringSubmatch(text)
		if m == nil {
			st.lines.Unparsed++
			return
		}
		st.lines.IMAPLogin++
		a.login(st.dom(a.domainOf(m[1])).imap, m[1], m[2], l.Time)
	case program == "pickup":
		m := pickupRe.FindStringSubmatch(text)
		if m == nil {
			st.lines.Unparsed++
			return
		}
		st.lines.Pickup++
		name := a.domainOf(m[2])
		a.keep(st, m[1], name)
		d := st.dom(name)
		d.local++
		if !l.Time.IsZero() {
			d.sentDay[l.Time.Unix()/86400]++
			d.localDay[l.Time.Unix()/86400]++
		}
	case program == "qmgr":
		if m := removedRe.FindStringSubmatch(text); m != nil {
			delete(a.queue, m[1])
		}
	case program == "smtp":
		m := deliveryRe.FindStringSubmatch(text)
		if m == nil {
			return
		}
		code := rejectCode(strings.ToLower(m[2]), m[3])
		if code == "" {
			return
		}
		// A deferred message is retried many times: count it once per code.
		k := a.hash(m[1] + "|" + code)
		if _, dup := a.seen[k]; dup {
			return
		}
		if len(a.seen) >= maxRefusals {
			st.lines.Unparsed++
			return
		}
		a.seen[k] = struct{}{}
		st.lines.Refused++
		name, ok := a.queue[m[1]]
		if !ok {
			name = OtherDomain
		}
		st.dom(name).rejects[code]++
	}
}

// message reads the start of a syslog line: time, host and program. The tag of
// the program is trusted, although an account of this server that may write to the
// system log can use any tag: the counters are those of the log, not a proof. It returns the short name of a program of the mail system and
// what it wrote; for any other one program is "" and text starts at its tag. ok is false when the line
// does not start this way.
func message(line string) (program, text string, ok bool) {
	rest := ""
	if first, after, found := strings.Cut(line, " "); found {
		if _, err := time.Parse(time.RFC3339Nano, first); err == nil {
			rest = after
		}
	}
	if rest == "" {
		if len(line) < 17 || line[15] != ' ' {
			return "", "", false
		}
		if _, err := time.Parse(time.Stamp, line[:15]); err != nil {
			return "", "", false
		}
		rest = line[16:]
	}
	_, rest, ok = strings.Cut(rest, " ") // the host
	if !ok {
		return "", "", false
	}
	m := programRe.FindStringSubmatch(rest)
	if m == nil {
		return "", rest, true
	}
	return m[2] + m[3], rest[len(m[0]):], true
}

func hasSuffix(host string, sfx ...string) bool {
	for _, s := range sfx {
		if host == s || strings.HasSuffix(host, "."+s) {
			return true
		}
	}
	return false
}

// rejectCode reduces a refusal to a fixed code, or "" when it is not a
// policy or reputation refusal (x.7.x, Yahoo TSS04).
func rejectCode(relay, text string) string {
	p := policyRe.FindStringSubmatch(text)
	switch {
	case hasSuffix(relay, "yahoodns.net", "yahoo.com") && strings.Contains(text, "TSS04"):
		return "yahoo_tss04"
	case p == nil:
		return ""
	case hasSuffix(relay, "google.com", "googlemail.com") && p[1] == "4" && p[2] == "28":
		return "gmail_4.7.28"
	case hasSuffix(relay, "outlook.com", "hotmail.com") && p[1] == "5":
		return "microsoft_5.7"
	case hasSuffix(relay, "icloud.com", "me.com") && strings.Contains(text, "[HM"):
		return "apple_hm"
	}
	return "other_" + p[1] + ".7"
}

// Result returns the counters, one entry per domain, sorted by name.
func (a *Analyzer) Result() []DomainStats {
	out := make([]DomainStats, 0, len(a.total.domains))
	for name, d := range a.total.domains {
		s := DomainStats{Domain: name, Accounts: len(d.smtp), RejectsByProvider: map[string]int{}, LocalSubmissions: d.local, SentPerDay: []DayCount{}}
		for _, acc := range d.smtp {
			h, day := maxSet(acc.perHour), maxSet(acc.perDay)
			s.MaxIPsPerAccount1h = max(s.MaxIPsPerAccount1h, h)
			s.MaxIPsPerAccount24h = max(s.MaxIPsPerAccount24h, day)
			if h > MaxIPsPerHour || day > MaxIPsPerDay {
				s.AccountsOverThreshold++
			}
			for _, n := range acc.sent {
				s.MaxSentPerAccountDay = max(s.MaxSentPerAccountDay, n)
			}
		}
		for _, acc := range d.imap {
			s.ImapMaxIPsPerAccount24h = max(s.ImapMaxIPsPerAccount24h, maxSet(acc.perDay))
		}
		days := make([]int64, 0, len(d.sentDay))
		for k := range d.sentDay {
			days = append(days, k)
		}
		sort.Slice(days, func(i, j int) bool { return days[i] < days[j] })
		for _, k := range days {
			s.SentPerDay = append(s.SentPerDay, DayCount{time.Unix(k*86400, 0).UTC().Format(time.DateOnly), d.sentDay[k]})
		}
		for _, n := range d.localDay {
			s.MaxLocalPerDay = max(s.MaxLocalPerDay, n)
		}
		for k, v := range d.rejects {
			s.RejectsByProvider[k] = v
		}
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Domain < out[j].Domain })
	return out
}
