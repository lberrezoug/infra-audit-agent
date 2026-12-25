package maillog

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
)

func feed(a *Analyzer, text string) {
	add := a.Begin()
	for _, l := range strings.Split(strings.TrimSpace(text), "\n") {
		add(Line{Time: parseTime(l, now), Text: l})
	}
	a.Commit()
}

func smtpAuth(t time.Time, qid, ip, user string) string {
	return fmt.Sprintf("%s host postfix/smtpd[1]: %s: client=unknown[%s], sasl_method=PLAIN, sasl_username=%s", t.Format(time.Stamp), qid, ip, user)
}

func byDomain(stats []DomainStats) map[string]DomainStats {
	m := map[string]DomainStats{}
	for _, s := range stats {
		m[s.Domain] = s
	}
	return m
}

func TestStolenAccountIsOverThreshold(t *testing.T) {
	a := NewAnalyzer([]string{"victim.test", "calm.test"})
	base := time.Date(2026, 12, 9, 8, 0, 0, 0, time.UTC)
	var b strings.Builder
	for i := 0; i < 30; i++ {
		fmt.Fprintln(&b, smtpAuth(base.Add(time.Duration(i)*time.Minute), fmt.Sprintf("Q%d", i), fmt.Sprintf("198.51.100.%d", i%8+1), "box@victim.test"))
	}
	for i := 0; i < 10; i++ {
		fmt.Fprintln(&b, smtpAuth(base.Add(time.Duration(i)*time.Minute), fmt.Sprintf("C%d", i), fmt.Sprintf("192.0.2.%d", i%2+1), "anne@calm.test"))
	}
	feed(a, b.String())
	got := byDomain(a.Result())
	v := got["victim.test"]
	if v.AccountsOverThreshold != 1 || v.MaxIPsPerAccount1h != 8 || v.Accounts != 1 || v.MaxSentPerAccountDay != 30 {
		t.Errorf("victim = %+v", v)
	}
	c := got["calm.test"]
	if c.AccountsOverThreshold != 0 || c.MaxIPsPerAccount1h != 2 || c.MaxIPsPerAccount24h != 2 {
		t.Errorf("calm = %+v", c)
	}
	if len(v.SentPerDay) != 1 || v.SentPerDay[0] != (DayCount{"2026-12-09", 30}) {
		t.Errorf("sent per day = %v", v.SentPerDay)
	}
}

func TestSpreadOverADayIsOverThreshold(t *testing.T) {
	a := NewAnalyzer([]string{"spread.test"})
	base := time.Date(2026, 12, 9, 0, 0, 0, 0, time.UTC)
	var b strings.Builder
	for i := 0; i < 21; i++ { // 21 addresses, one per hour: never more than 1 in an hour
		fmt.Fprintln(&b, smtpAuth(base.Add(time.Duration(i)*time.Hour), fmt.Sprintf("Q%d", i), fmt.Sprintf("198.51.100.%d", i+1), "x@spread.test"))
	}
	feed(a, b.String())
	s := byDomain(a.Result())["spread.test"]
	if s.MaxIPsPerAccount1h != 1 || s.MaxIPsPerAccount24h != 21 || s.AccountsOverThreshold != 1 {
		t.Errorf("spread = %+v", s)
	}
}

func TestMobileUserIsNotOverThreshold(t *testing.T) {
	a := NewAnalyzer([]string{"mobile.test"})
	base := time.Date(2026, 12, 9, 0, 0, 0, 0, time.UTC)
	var b strings.Builder
	// A phone on 4G: a new address every 2 hours, 12 in a day, at most 1 per hour.
	for i := 0; i < 48; i++ {
		fmt.Fprintln(&b, smtpAuth(base.Add(time.Duration(i)*30*time.Minute), fmt.Sprintf("Q%d", i), fmt.Sprintf("198.51.100.%d", i/4+1), "m@mobile.test"))
	}
	feed(a, b.String())
	if s := byDomain(a.Result())["mobile.test"]; s.AccountsOverThreshold != 0 {
		t.Errorf("mobile = %+v", s)
	}
}

func TestImapSpread(t *testing.T) {
	a := NewAnalyzer([]string{"lab-mail.test"})
	feed(a, `Dec  9 06:00:00 host dovecot: imap-login: Login: user=<a@lab-mail.test>, method=PLAIN, rip=198.51.100.1, lip=192.0.2.10, mpid=1, TLS, session=<x>
Dec  9 07:00:00 host dovecot: pop3-login: Login: user=<a@lab-mail.test>, method=PLAIN, rip=198.51.100.2, lip=192.0.2.10, mpid=2, TLS, session=<y>
Dec  9 08:00:00 host dovecot: imap-login: Login: user=<a@lab-mail.test>, method=PLAIN, rip=198.51.100.2, lip=192.0.2.10, mpid=3, TLS, session=<z>
Dec  9 08:00:00 host dovecot: imap-login: Login aborted: Logged out (no auth attempts in 0 secs) (no_auth_attempts): user=<>, rip=198.51.100.9, lip=192.0.2.10, secured, session=<w>`)
	s := byDomain(a.Result())["lab-mail.test"]
	if s.ImapMaxIPsPerAccount24h != 2 {
		t.Errorf("imap = %+v", s)
	}
}

func TestRejectsByProvider(t *testing.T) {
	a := NewAnalyzer([]string{"lab-mail.test"})
	feed(a, `Dec  9 06:00:00 host postfix/smtpd[1]: AAA1: client=unknown[198.51.100.1], sasl_method=PLAIN, sasl_username=a@lab-mail.test
Dec  9 06:00:01 host postfix/smtp[2]: AAA1: to=<x@gmail.com>, relay=gmail-smtp-in.l.google.com[198.51.100.5]:25, delay=1, delays=0/0/0/1, dsn=4.7.28, status=deferred (host gmail-smtp-in.l.google.com[198.51.100.5] said: 421-4.7.28 Our system has detected an unusual rate of unsolicited mail (in reply to end of DATA command))
Dec  9 06:10:01 host postfix/smtp[2]: AAA1: to=<x@gmail.com>, relay=gmail-smtp-in.l.google.com[198.51.100.5]:25, delay=1, delays=0/0/0/1, dsn=4.7.28, status=deferred (host gmail-smtp-in.l.google.com[198.51.100.5] said: 421-4.7.28 Our system has detected an unusual rate of unsolicited mail (in reply to end of DATA command))
Dec  9 06:00:02 host postfix/smtp[2]: AAA1: to=<y@yahoo.com>, relay=mta5.am0.yahoodns.net[198.51.100.6]:25, delay=1, delays=0/0/0/1, dsn=4.7.0, status=deferred (host mta5.am0.yahoodns.net[198.51.100.6] said: 421 4.7.0 [TSS04] Messages from 198.51.100.1 temporarily deferred (in reply to MAIL FROM command))
Dec  9 06:00:03 host postfix/smtp[2]: AAA1: to=<z@icloud.com>, relay=mx02.mail.icloud.com[198.51.100.7]:25, delay=1, delays=0/0/0/1, dsn=5.7.1, status=bounced (host mx02.mail.icloud.com[198.51.100.7] said: 554 5.7.1 [HME1] This message was blocked (in reply to end of DATA command))
Dec  9 06:00:04 host postfix/smtp[2]: AAA1: to=<w@hotmail.com>, relay=hotmail-com.olc.protection.outlook.com[198.51.100.8]:25, delay=1, delays=0/0/0/1, dsn=5.7.1, status=bounced (host hotmail-com.olc.protection.outlook.com[198.51.100.8] said: 550 5.7.1 Unfortunately, messages from [198.51.100.1] weren't sent. (in reply to RCPT TO command))
Dec  9 06:00:05 host postfix/smtp[2]: AAA1: to=<v@other.example>, relay=mx.other.example[198.51.100.9]:25, delay=1, delays=0/0/0/1, dsn=5.7.1, status=bounced (host mx.other.example[198.51.100.9] said: 550 5.7.1 Spam (in reply to end of DATA command))
Dec  9 06:00:06 host postfix/smtp[2]: AAA1: to=<u@other.example>, relay=mx.other.example[198.51.100.9]:25, delay=1, delays=0/0/0/1, dsn=5.1.1, status=bounced (host mx.other.example[198.51.100.9] said: 550 5.1.1 User unknown (in reply to RCPT TO command))
Dec  9 06:00:07 host postfix/smtp[2]: BBB2: to=<u@gmail.com>, relay=gmail-smtp-in.l.google.com[198.51.100.5]:25, delay=1, delays=0/0/0/1, dsn=5.7.26, status=bounced (host gmail-smtp-in.l.google.com[198.51.100.5] said: 550-5.7.26 Unauthenticated email (in reply to end of DATA command))`)
	got := byDomain(a.Result())
	want := map[string]int{"gmail_4.7.28": 1, "yahoo_tss04": 1, "apple_hm": 1, "microsoft_5.7": 1, "other_5.7": 1}
	if r := got["lab-mail.test"].RejectsByProvider; fmt.Sprint(r) != fmt.Sprint(want) {
		t.Errorf("lab-mail.test rejects = %v, want %v", r, want)
	}
	if r := got[OtherDomain].RejectsByProvider; r["other_5.7"] != 1 {
		t.Errorf("unknown message rejects = %v", got[OtherDomain])
	}
}

func TestLocalSubmissions(t *testing.T) {
	a := NewAnalyzer([]string{"lab-php.test"})
	feed(a, `Dec  8 15:09:08 host postfix/pickup[1]: 4C0E1CACA0: uid=10001 from=<www@lab-php.test>
Dec  8 15:09:09 host postfix/pickup[1]: 4C0E1CACA1: uid=10001 from=<x@spoofed-random-domain.example>
Dec  8 15:09:10 host postfix/pickup[1]: 4C0E1CACA2: uid=0 from=<root>`)
	got := byDomain(a.Result())
	if got["lab-php.test"].LocalSubmissions != 1 || got[OtherDomain].LocalSubmissions != 2 {
		t.Errorf("local = %+v", got)
	}
	if _, ok := got["spoofed-random-domain.example"]; ok {
		t.Error("a domain not hosted here must not be listed")
	}
}

func TestResultHoldsNoLoginAddressOrRecipient(t *testing.T) {
	a := NewAnalyzer([]string{"trap.test"})
	feed(a, `Dec  9 06:00:00 host postfix/smtpd[1]: AAA1: client=mail.attacker.example[203.0.113.77], sasl_method=LOGIN, sasl_username=secret.login@trap.test
Dec  9 06:00:01 host postfix/smtp[2]: AAA1: to=<victim.recipient@gmail.com>, relay=gmail-smtp-in.l.google.com[2001:db8::5]:25, delay=1, delays=0/0/0/1, dsn=5.7.1, status=bounced (host gmail-smtp-in.l.google.com[2001:db8::5] said: 550 5.7.1 Subject "Invoice 77" rejected for secret.login@trap.test (in reply to end of DATA command))
Dec  9 06:00:02 host dovecot: imap-login: Login: user=<other.login@trap.test>, method=PLAIN, rip=2001:db8::77, lip=192.0.2.10, TLS
Dec  9 06:00:03 host postfix/smtpd[1]: AAA2: client=unknown[203.0.113.78], sasl_method=LOGIN, sasl_username=bare-login-without-domain`)
	b, _ := json.Marshal(a.Result())
	for _, bad := range []string{"secret.login", "other.login", "victim.recipient", "203.0.113", "2001:db8", "Invoice", "attacker", "bare-login"} {
		if strings.Contains(string(b), bad) {
			t.Errorf("result leaks %q: %s", bad, b)
		}
	}
}

func TestOtherDomainIsCapped(t *testing.T) {
	a := NewAnalyzer(nil) // hosted domains unknown: every domain is "other"
	feed(a, smtpAuth(now, "Q1", "198.51.100.1", "a@whatever.test"))
	got := byDomain(a.Result())
	if len(got) != 1 || got[OtherDomain].Accounts != 1 {
		t.Errorf("got %+v", got)
	}
}

func TestPhoneOnIPv6PrivacyAddressesIsOneSource(t *testing.T) {
	a := NewAnalyzer([]string{"mobile.test"})
	base := time.Date(2026, 12, 9, 8, 0, 0, 0, time.UTC)
	var b strings.Builder
	for i := 0; i < 30; i++ { // 30 temporary addresses of the same /64 in one hour
		fmt.Fprintf(&b, "%s host dovecot: imap-login: Login: user=<m@mobile.test>, method=PLAIN, rip=2001:db8:1:2::%x, lip=192.0.2.10, TLS\n", base.Add(time.Duration(i)*time.Minute).Format(time.Stamp), i+1)
		fmt.Fprintln(&b, smtpAuth(base.Add(time.Duration(i)*time.Minute), fmt.Sprintf("Q%d", i), fmt.Sprintf("2001:db8:1:2:%x::1", i+1), "m@mobile.test"))
	}
	feed(a, b.String())
	s := byDomain(a.Result())["mobile.test"]
	if s.AccountsOverThreshold != 0 || s.MaxIPsPerAccount1h != 1 || s.ImapMaxIPsPerAccount24h != 1 {
		t.Errorf("mobile = %+v", s)
	}
}

func TestMappedIPv4IsTheSameSource(t *testing.T) {
	a := NewAnalyzer([]string{"x.test"})
	feed(a, smtpAuth(now, "Q1", "198.51.100.1", "a@x.test")+"\n"+smtpAuth(now, "Q2", "::ffff:198.51.100.1", "a@x.test"))
	if s := byDomain(a.Result())["x.test"]; s.MaxIPsPerAccount1h != 1 {
		t.Errorf("got %+v", s)
	}
}

func TestDovecotTagWithPid(t *testing.T) {
	a := NewAnalyzer([]string{"x.test"})
	feed(a, "Dec  9 06:00:00 host dovecot[1234]: imap-login: Login: user=<a@x.test>, method=PLAIN, rip=198.51.100.1, lip=192.0.2.10, TLS")
	if s := byDomain(a.Result())["x.test"]; s.ImapMaxIPsPerAccount24h != 1 {
		t.Errorf("got %+v", s)
	}
}

func TestLineCounters(t *testing.T) {
	a := NewAnalyzer([]string{"x.test"})
	feed(a, smtpAuth(now, "Q1", "198.51.100.1", "a@x.test")+`
Dec  9 06:00:00 host dovecot: imap-login: Login: user=<a@x.test>, method=PLAIN, rip=198.51.100.1, lip=192.0.2.10, TLS
Dec  9 06:00:00 host postfix/pickup[1]: AB12: uid=0 from=<root>
Dec  9 06:00:00 host postfix/smtpd[1]: AB13: client=weird format sasl_username=a@x.test
Dec  9 06:00:00 host postfix/qmgr[1]: AB12: removed`)
	got := a.Lines()
	if got != (LineCounts{SMTPAuth: 1, IMAPLogin: 1, Pickup: 1, Unparsed: 1}) {
		t.Errorf("lines = %+v", got)
	}
}

func TestQueueEntryDroppedWhenRemoved(t *testing.T) {
	a := NewAnalyzer([]string{"x.test"})
	feed(a, smtpAuth(now, "Q1", "198.51.100.1", "a@x.test")+"\nDec  9 06:00:00 host postfix/qmgr[1]: Q1: removed")
	if len(a.queue) != 0 {
		t.Errorf("queue = %v", a.queue)
	}
}

func TestSourceSetsAreCapped(t *testing.T) {
	a := NewAnalyzer([]string{"x.test"})
	var b strings.Builder
	for i := 0; i < 1000; i++ {
		fmt.Fprintln(&b, smtpAuth(now, fmt.Sprintf("Q%d", i), fmt.Sprintf("10.%d.%d.1", i/250, i%250), "a@x.test"))
	}
	feed(a, b.String())
	s := byDomain(a.Result())["x.test"]
	if s.MaxIPsPerAccount1h != MaxSourcesCounted || s.AccountsOverThreshold != 1 {
		t.Errorf("got %+v", s)
	}
}

func TestUncommittedFileAddsNothing(t *testing.T) {
	a := NewAnalyzer([]string{"x.test"})
	feed(a, smtpAuth(now, "Q1", "198.51.100.1", "a@x.test"))
	add := a.Begin()
	add(Line{Time: now, Text: smtpAuth(now, "Q2", "198.51.100.2", "a@x.test")})
	if s := byDomain(a.Result())["x.test"]; s.MaxIPsPerAccount1h != 1 || s.MaxSentPerAccountDay != 1 {
		t.Errorf("got %+v", s)
	}
}

func TestFilesMergeAcrossCommits(t *testing.T) {
	a := NewAnalyzer([]string{"x.test"})
	for i := 0; i < 6; i++ { // newest file first, one address per file, same hour
		feed(a, smtpAuth(now, fmt.Sprintf("Q%d", i), fmt.Sprintf("198.51.100.%d", i+1), "a@x.test"))
	}
	if s := byDomain(a.Result())["x.test"]; s.MaxIPsPerAccount1h != 6 || s.AccountsOverThreshold != 1 || s.MaxSentPerAccountDay != 6 {
		t.Errorf("got %+v", s)
	}
}

func TestDovecot24LoggedInFormat(t *testing.T) {
	// Format seen on the lab (Plesk, Dovecot 2.4) on 2026-12-09.
	a := NewAnalyzer([]string{"lab-mail.test"})
	feed(a, "Dec  9 18:56:59 host dovecot: imap-login: Logged in: user=<a@lab-mail.test>, method=PLAIN, rip=127.0.0.2, lip=127.0.0.1, mpid=468607, TLS, session=<x>")
	if s := byDomain(a.Result())["lab-mail.test"]; s.ImapMaxIPsPerAccount24h != 1 || a.Lines().IMAPLogin != 1 {
		t.Errorf("got %+v, lines %+v", s, a.Lines())
	}
}

func TestRefusedLogins(t *testing.T) {
	stamp := func(d time.Duration) string { return now.Add(-d).Format(time.Stamp) }
	a := NewAnalyzer([]string{"victim.test"})
	a.CountAttempts(now)
	feed(a, strings.Join([]string{
		// Formats of the lab (Plesk 18.0.82, Ubuntu 24.04), then Dovecot 2.3.
		stamp(time.Hour) + " h postfix/smtpd[1]: warning: SASL authentication failure: Password verification failed",
		stamp(time.Hour) + " h postfix/smtpd[1]: warning: unknown[192.0.2.1]: SASL PLAIN authentication failed: authentication failure, sasl_username=box@victim.test",
		stamp(time.Hour) + " h postfix/smtpd[1]: warning: unknown[192.0.2.1]: SASL LOGIN authentication failed: UGFzc3dvcmQ6",
		stamp(time.Hour) + " h dovecot: imap-login: Login aborted: Connection closed (auth failed, 2 attempts in 2 secs) (auth_failed): user=<box@victim.test>, method=CRAM-MD5, rip=192.0.2.2, lip=192.0.2.9, TLS, session=<a>",
		stamp(time.Hour) + " h dovecot: pop3-login: Disconnected (auth failed, 1 attempts in 2 secs): user=<>, method=PLAIN, rip=192.0.2.3, lip=192.0.2.9, TLS, session=<b>",
		stamp(time.Hour) + " h dovecot: imap-login: Login aborted: Connection closed (disconnected before auth was ready, waited 0 secs) (auth_process_not_ready): user=<>, rip=192.0.2.4, lip=192.0.2.9",
		// The account is typed by the visitor: it can move neither the line nor the source.
		stamp(time.Hour) + " h dovecot: imap-login: Login aborted: Connection closed (auth failed, 1 attempts in 2 secs) (auth_failed): user=<x>, rip=203.0.113.9, lip=1.1.1.1 ]: SASL a authentication failed /smtpd[>, method=PLAIN, rip=192.0.2.2, lip=192.0.2.9, TLS, session=<c>",
		stamp(30*time.Hour) + " h postfix/smtpd[1]: warning: unknown[192.0.2.5]: SASL LOGIN authentication failed: x",
	}, "\n"))
	if got := a.Attempts(); got != (Attempts{Failed: 6, Sources: 3}) {
		t.Errorf("last 24 hours: %+v", got)
	}
	l := a.Lines()
	if l.SMTPFailed != 3 || l.IMAPFailed != 4 || l.SMTPAuth != 0 || l.Unparsed != 0 {
		t.Errorf("lines: %+v", l)
	}
	for _, s := range a.Result() {
		if s.MaxSentPerAccountDay != 0 || s.Accounts != 0 {
			t.Errorf("a refused login is not a send: %+v", s)
		}
	}
}

func TestMostSentByASiteInOneDay(t *testing.T) {
	a := NewAnalyzer([]string{"shop.test"})
	var b strings.Builder
	for i := range 7 {
		day := now.AddDate(0, 0, -i%2)
		fmt.Fprintf(&b, "%s h postfix/pickup[1]: Q%d: uid=10001 from=<www@shop.test>\n", day.Format(time.Stamp), i)
	}
	feed(a, b.String())
	if s := byDomain(a.Result())["shop.test"]; s.LocalSubmissions != 7 || s.MaxLocalPerDay != 4 {
		t.Errorf("got %+v", s)
	}
}

// Names, identifiers and subjects chosen by strangers are not records.
func TestForgedRecordsInsideALineCountForNothing(t *testing.T) {
	const at = "Dec  9 06:00:00 h "
	forged := []string{
		"postfix/smtpd[1]: ABC: client=x[192.0.2.1], sasl_method=PLAIN, sasl_username=user@x.test",
		"dovecot: imap-login: Login: user=<user@x.test>, method=PLAIN, rip=192.0.2.1, lip=192.0.2.9",
		"postfix/pickup[1]: ABC: uid=1 from=<user@x.test>",
		"postfix/smtpd[1]: warning: a[192.0.2.1]: SASL LOGIN authentication failed: x",
		"dovecot: imap-login: Disconnected (auth failed, 9 attempts in 2 secs): user=<>, method=PLAIN, rip=192.0.2.3, lip=192.0.2.9",
		"postfix/smtp[2]: ABC: to=<x@gmail.com>, relay=mx.google.com[192.0.2.5]:25, status=bounced (5.7.1 no)",
	}
	a := NewAnalyzer([]string{"x.test"})
	a.CountAttempts(now)
	for _, f := range forged {
		feed(a, at+"postfix/cleanup[3]: Q1: message-id=<"+f+">\n"+at+"other[4]: "+f)
	}
	if a.Lines() != (LineCounts{}) || len(a.Result()) != 0 || a.Attempts() != (Attempts{}) {
		t.Errorf("counted: %+v %+v %+v", a.Lines(), a.Result(), a.Attempts())
	}
	// A refused login whose account looks like another record is still counted.
	feed(a, at+"postfix/smtpd[1]: warning: a[192.0.2.1]: SASL LOGIN authentication failed: x, sasl_username=imap-login: (auth failed, 1")
	if l := a.Lines(); l.SMTPFailed != 1 || l.Unparsed != 0 {
		t.Errorf("hidden: %+v", l)
	}
}

func TestAnUnknownLogFormatIsSaid(t *testing.T) {
	for _, l := range []string{
		"<22>1 h postfix/smtpd[1]: ABC: client=x[192.0.2.1], sasl_method=PLAIN, sasl_username=user@x.test",
		"Dec  9 06:00:00 h mail-in/smtpd[1]: ABC: client=x[192.0.2.1], sasl_method=PLAIN, sasl_username=user@x.test",
		"Dec  9 06:00:00 h dovecot/imap-login[7]: imap-login: Login: user=<user@x.test>, rip=192.0.2.1",
	} {
		a := NewAnalyzer(nil)
		feed(a, l)
		if a.Lines().Unparsed != 1 {
			t.Errorf("%s: %+v", l, a.Lines())
		}
	}
}

func TestTheMemoryOfTheReaderIsBounded(t *testing.T) {
	a := NewAnalyzer([]string{"x.test"})
	add := a.Begin()
	for i := range maxAccounts + 10 {
		at := time.Date(2026, 12, 9, 1, 0, 0, 0, time.UTC)
		add(Line{Time: at, Text: smtpAuth(at, fmt.Sprintf("Q%d", i), "192.0.2.1", fmt.Sprintf("u%d@x.test", i))})
	}
	a.Commit()
	if n := len(a.total.domains["x.test"].smtp); n != maxAccounts || a.Lines().Unparsed != 10 {
		t.Errorf("%d accounts kept, %d lines said to be left out", n, a.Lines().Unparsed)
	}
}

func TestTheMemoryIsBoundedOverAllTheFiles(t *testing.T) {
	a := NewAnalyzer([]string{"x.test"})
	at := time.Date(2026, 12, 9, 1, 0, 0, 0, time.UTC)
	for file := range 2 {
		add := a.Begin()
		for i := range maxAccounts/2 + 10 {
			add(Line{Time: at, Text: smtpAuth(at, fmt.Sprintf("Q%d", i), "192.0.2.1", fmt.Sprintf("u%d-%d@x.test", file, i))})
		}
		a.Commit()
	}
	if n := len(a.total.domains["x.test"].smtp); n != maxAccounts || a.Lines().Unparsed != 20 {
		t.Errorf("%d accounts kept, %d lines said to be left out", n, a.Lines().Unparsed)
	}
}

func TestAStrangerCannotCastDoubtOnTheLog(t *testing.T) {
	const at = "Dec  9 08:00:00 host "
	a := NewAnalyzer(nil)
	feed(a, at+"postfix/smtpd[1]: warning: Illegal address syntax from unknown[192.0.2.1] in MAIL command: <x]: SASL y authentication failed>\n"+
		at+"dovecot[1]: imap-login: Disconnected: user=<-login: Login: (auth failed, 3>, rip=192.0.2.1")
	if l := a.Lines(); l.Unparsed != 0 || l.SMTPFailed != 0 || l.IMAPLogin != 0 {
		t.Errorf("%+v", l)
	}
}
