package collectors

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"agent/internal/collect"
	"agent/internal/privacy"
	"agent/internal/runner"
)

// Security reports SSH, Fail2ban, firewall, open ports, login attempts and antimalware.
type Security struct{}

func (Security) Name() string             { return "security" }
func (Security) Applies(collect.Env) bool { return true }

func (Security) Collect(ctx context.Context, d collect.Deps) (map[string]any, error) {
	f := map[string]any{}
	var errs []string
	f["service_certs"] = readServiceCerts(ctx, d.FS, time.Now())
	if out, err := run(ctx, d, "sshd-config"); err == nil {
		if s, err := parseSshd(out); err == nil {
			f["sshd"] = s
		} else {
			errs = append(errs, err.Error())
		}
	}
	// Only a missing file means no key; any other read error is unknown.
	switch b, err := fs.ReadFile(d.FS, "root/.ssh/authorized_keys"); {
	case err == nil:
		f["root_keys_count"] = countKeys(b)
	case errors.Is(err, fs.ErrNotExist):
		f["root_keys_count"] = 0
	}
	if b, err := fs.ReadFile(d.FS, "etc/passwd"); err == nil {
		uid0, shells := parsePasswd(b)
		f["uid0_extra_count"], f["shell_users_count"] = uid0, shells
	}
	if fb := fail2ban(ctx, d); fb != nil {
		f["fail2ban"] = fb
	}
	if _, err := fs.Stat(d.FS, "usr/sbin/firewalld"); err == nil {
		// firewalld filters through nftables, which "iptables -S" does not show.
		if res, err := d.Run.Run(ctx, "unit-active", "firewalld"); err == nil && !res.Truncated {
			f["firewalld_active"] = strings.TrimSpace(string(res.Stdout)) == "active"
		}
		// The default zone decides what an unlisted connection meets ("trusted" lets all in).
		if b, err := fs.ReadFile(d.FS, "etc/firewalld/firewalld.conf"); err == nil {
			if m := regexp.MustCompile(`(?m)^\s*DefaultZone\s*=\s*([a-z0-9_-]{1,32})\s*$`).FindSubmatch(b); m != nil {
				f["firewalld_zone"] = string(m[1])
			}
		}
	}
	if out, err := run(ctx, d, "iptables-rules"); err == nil {
		f["firewall"] = parseIptables(out)
	}
	if out, err := run(ctx, d, "ip6tables-rules"); err == nil {
		f["firewall6"] = parseIptables(out)
	}
	switch b, err := fs.ReadFile(d.FS, "proc/net/if_inet6"); {
	case err == nil:
		f["ipv6_public"] = hasPublicIPv6(b)
	case errors.Is(err, fs.ErrNotExist):
		f["ipv6_public"] = false // IPv6 is disabled in the kernel
	}
	if out, err := run(ctx, d, "listening"); err == nil {
		ports := parseListening(out)
		if !hasPlesk(d) {
			f["port_programs"] = withOwners(d.FS, ports)
		}
		f["listening"] = ports
	}
	for _, unit := range []string{"ssh", "sshd"} {
		// A server under heavy attack writes more than one command may return:
		// what was read is kept, and said to be a minimum.
		if res, err := d.Run.Run(ctx, "ssh-journal", unit); err == nil && len(res.Stdout) > 0 && (res.ExitCode == 0 || res.Truncated) {
			failed, sources, pwd, key := parseSSHJournal(res.Stdout)
			f["ssh_failed_partial"] = res.Truncated
			f["ssh_failed_24h"], f["ssh_failed_sources_24h"] = failed, sources
			f["ssh_password_logins_24h"], f["ssh_key_logins_24h"] = pwd, key
			break
		}
	}
	if bans := recentBans(ctx, d); bans != nil {
		f["fail2ban_bans_24h"] = bans
	}
	antivirus(ctx, d, f)
	if len(errs) > 0 {
		return f, errors.New(strings.Join(errs, "; "))
	}
	return f, nil
}

func parseSshd(b []byte) (map[string]any, error) {
	kv := map[string]string{}
	for _, l := range strings.Split(string(b), "\n") {
		if k, v, ok := strings.Cut(strings.TrimSpace(l), " "); ok {
			if _, seen := kv[k]; !seen {
				kv[k] = v
			}
		}
	}
	port, err := strconv.Atoi(kv["port"])
	if err != nil || kv["permitrootlogin"] == "" {
		return nil, errors.New("unexpected sshd -T output")
	}
	tries, _ := strconv.Atoi(kv["maxauthtries"])
	return map[string]any{
		"port":              port,
		"permit_root_login": kv["permitrootlogin"],
		"password_auth":     kv["passwordauthentication"] == "yes",
		"kbd_interactive":   kv["kbdinteractiveauthentication"] == "yes",
		"pubkey_auth":       kv["pubkeyauthentication"] == "yes",
		"max_auth_tries":    tries,
		"x11_forwarding":    kv["x11forwarding"] == "yes",
		"weak_algorithms":   toAny(weakSSHAlgorithms(kv)),
	}, nil
}

// weakSSH names algorithms that SSH hardening guides ask to disable and that
// current OpenSSH no longer offers by default: CBC, RC4, 3DES, Blowfish and
// CAST ciphers, MD5 and RIPEMD MACs, SHA-1 key exchanges. hmac-sha1 and
// umac-64, still offered by default, are left out: flagging every server
// would hide the real findings.
var weakSSH = regexp.MustCompile(`^(.*-cbc|arcfour.*|3des.*|blowfish.*|cast128.*|hmac-md5.*|hmac-ripemd160.*|diffie-hellman-group1-sha1|diffie-hellman-group14-sha1|diffie-hellman-group-exchange-sha1)$`)

// weakSSHAlgorithms lists the weak algorithms the server offers, by their
// OpenSSH names (kept only when they look like one).
func weakSSHAlgorithms(kv map[string]string) []string {
	out := []string{}
	for _, key := range []string{"ciphers", "macs", "kexalgorithms"} {
		for _, a := range strings.Split(kv[key], ",") {
			// "name@openssh.com" looks like an e-mail address to the privacy check: keep the name.
			a, _, _ = strings.Cut(strings.TrimSpace(a), "@")
			if len(a) < 64 && regexp.MustCompile(`^[a-z0-9.+-]+$`).MatchString(a) && weakSSH.MatchString(a) {
				out = append(out, a)
			}
		}
	}
	sort.Strings(out)
	return out
}

func countKeys(b []byte) int {
	n := 0
	for _, l := range strings.Split(string(b), "\n") {
		l = strings.TrimSpace(l)
		if l != "" && !strings.HasPrefix(l, "#") {
			n++
		}
	}
	return n
}

// parsePasswd counts extra UID 0 accounts and accounts with a login shell.
func parsePasswd(b []byte) (uid0Extra, shells int) {
	for _, l := range strings.Split(string(b), "\n") {
		p := strings.Split(l, ":")
		if len(p) < 7 {
			continue
		}
		if p[2] == "0" && p[0] != "root" {
			uid0Extra++
		}
		if sh := p[6]; strings.HasSuffix(sh, "sh") && !strings.Contains(sh, "nologin") && !strings.Contains(sh, "chrootsh") {
			shells++
		}
	}
	return
}

var numRe = regexp.MustCompile(`(\d+)`)

// fail2banSockets are the control sockets of a running Fail2ban server.
var fail2banSockets = []string{"run/fail2ban/fail2ban.sock", "var/run/fail2ban/fail2ban.sock"}

// fail2ban reports the Fail2ban settings. It returns nil (unknown) unless
// the answer is clear: inactive only when the client is not installed, or
// when it fails while no control socket exists (server not running).
func fail2ban(ctx context.Context, d collect.Deps) map[string]any {
	res, err := d.Run.Run(ctx, "f2b-status")
	switch {
	case errors.Is(err, runner.ErrNotFound):
		return map[string]any{"active": false}
	case err != nil || res.Truncated:
		return nil // timeout or failure: unknown
	case res.ExitCode != 0:
		for _, s := range fail2banSockets {
			if _, err := fs.Lstat(d.FS, s); !errors.Is(err, fs.ErrNotExist) {
				return nil // a server may be running: unknown
			}
		}
		return map[string]any{"active": false}
	}
	out := res.Stdout
	fb := map[string]any{"active": true}
	var jails []string
	for _, l := range strings.Split(string(out), "\n") {
		if _, list, ok := strings.Cut(l, "Jail list:"); ok {
			for _, j := range strings.Split(list, ",") {
				if j = strings.TrimSpace(j); j != "" {
					jails = append(jails, j)
				}
			}
		}
	}
	fb["jails_count"], fb["recidive"] = len(jails), contains(jails, "recidive")
	// Whether a robot guessing passwords is stopped on each door (jail names of
	// Plesk, then of the distributions).
	fb["guards_smtp"] = contains(jails, "plesk-postfix") || contains(jails, "postfix-sasl") || contains(jails, "postfix")
	fb["guards_imap"] = contains(jails, "plesk-dovecot") || contains(jails, "dovecot")
	fb["guards_panel"] = contains(jails, "plesk-panel")
	get := func(jail, attr string) (int, bool) {
		out, err := run(ctx, d, "f2b-get", jail, attr)
		if err != nil {
			return 0, false
		}
		v, err := strconv.Atoi(strings.TrimSpace(string(out)))
		return v, err == nil
	}
	if out, err := run(ctx, d, "ip-ban"); err == nil {
		for _, l := range strings.Split(string(out), "\n") {
			// A value that cannot be read is left out (unknown), never written as 0.
			v, err := strconv.Atoi(numRe.FindString(l))
			if err != nil {
				continue
			}
			switch {
			case strings.HasPrefix(l, "IP address ban period"):
				fb["ban_s"] = v
			case strings.HasPrefix(l, "Time interval for detection"):
				fb["window_s"] = v
			case strings.HasPrefix(l, "The maximum number of failed"):
				fb["max_retry"] = v
			}
		}
	} else {
		for _, j := range []string{"ssh", "sshd"} {
			if v, ok := get(j, "bantime"); ok {
				fb["ban_s"] = v
				if w, ok := get(j, "findtime"); ok {
					fb["window_s"] = w
				}
				if r, ok := get(j, "maxretry"); ok {
					fb["max_retry"] = r
				}
				break
			}
		}
	}
	if v, ok := get("recidive", "bantime"); ok {
		fb["recidive_ban_s"] = v
	}
	return fb
}

// parseIptables reports the INPUT policy and the filtering rules that are
// not Fail2ban jumps or bans.
func parseIptables(b []byte) map[string]any {
	policy, rules := "unknown", 0
	for _, l := range strings.Split(string(b), "\n") {
		switch {
		case strings.HasPrefix(l, "-P INPUT "):
			policy = strings.TrimSpace(strings.TrimPrefix(l, "-P INPUT "))
		case strings.HasPrefix(l, "-A INPUT ") && !strings.Contains(l, "-j f2b-"):
			rules++
		}
	}
	return map[string]any{"input_policy": policy, "filtering_rules": rules}
}

// hasPublicIPv6 tells whether an interface has an address of global scope
// that is not private (fc00::/7), from /proc/net/if_inet6: address,
// interface number, prefix length, scope (00: global), flags, name.
func hasPublicIPv6(b []byte) bool {
	for _, l := range strings.Split(string(b), "\n") {
		fl := strings.Fields(l)
		if len(fl) >= 4 && fl[3] == "00" && !strings.HasPrefix(fl[0], "fc") && !strings.HasPrefix(fl[0], "fd") {
			return true
		}
	}
	return false
}

// parseListening lists listening sockets as protocol, port and scope
// ("public" or "local"); addresses never leave the server.
func parseListening(b []byte) []any {
	seen := map[string]bool{}
	type sock struct {
		proto, scope string
		port         int
	}
	var socks []sock
	for _, l := range strings.Split(string(b), "\n") {
		fl := strings.Fields(l)
		if len(fl) < 5 || (fl[0] != "tcp" && fl[0] != "udp") {
			continue
		}
		local := fl[4]
		i := strings.LastIndex(local, ":")
		if i < 0 {
			continue
		}
		port, err := strconv.Atoi(local[i+1:])
		if err != nil {
			continue
		}
		s := sock{proto: fl[0], port: port, scope: scope(local[:i])}
		key := fmt.Sprintf("%s/%d/%s", s.proto, s.port, s.scope)
		if !seen[key] {
			seen[key] = true
			socks = append(socks, s)
		}
	}
	sort.Slice(socks, func(i, j int) bool {
		if socks[i].proto != socks[j].proto {
			return socks[i].proto < socks[j].proto
		}
		return socks[i].port < socks[j].port
	})
	out := []any{}
	for _, s := range socks {
		out = append(out, map[string]any{"proto": s.proto, "port": s.port, "scope": s.scope})
	}
	return out
}

func scope(host string) string {
	host = strings.Trim(host, "[]")
	if i := strings.Index(host, "%"); i >= 0 {
		host = host[:i]
	}
	if host == "*" || host == "" {
		return "public"
	}
	a, err := netip.ParseAddr(host)
	if err != nil || a.IsLoopback() || a.IsLinkLocalUnicast() {
		return "local"
	}
	return "public"
}

// The name in the middle is typed by the visitor: only both ends are trusted.
var sshLoginRe = regexp.MustCompile(`^(Failed|Accepted) (password|publickey|keyboard-interactive(?:/\w+)?) for .* from ([0-9A-Fa-f:.]+) port \d+ ssh2(?:: [\w-]+ SHA256:[\w+/=]+)?$`)

// parseSSHJournal counts failed and successful logins; source addresses are
// reduced to their /24 or /48 network before counting.
func parseSSHJournal(b []byte) (failed, sources, passwordLogins, keyLogins int) {
	nets := map[string]bool{}
	for _, l := range strings.Split(string(b), "\n") {
		m := sshLoginRe.FindStringSubmatch(l)
		if m == nil {
			continue
		}
		// "keyboard-interactive/pam" asks for the password too, through PAM.
		typed := m[2] != "publickey"
		switch {
		case m[1] == "Failed" && typed:
			failed++
			nets[privacy.TruncateIP(m[3])] = true
		case m[1] == "Accepted" && typed:
			passwordLogins++
		case m[1] == "Accepted":
			keyLogins++
		}
	}
	return failed, len(nets), passwordLogins, keyLogins
}

func contains(xs []string, v string) bool {
	for _, x := range xs {
		if x == v {
			return true
		}
	}
	return false
}

// imunifyCleaned are the statuses of a detection that is no longer on the
// site. Source: Imunify malware statuses (A VERIFIER on a server that
// cleaned a file); any other status counts as still there.
var imunifyCleaned = map[string]bool{"cleanup_done": true, "cleanup_removed": true, "restored_from_backup": true}

// activeMalware counts the detections of "imunify-antivirus malware
// malicious list --json" that are still on the server. Without a list of
// items it falls back to "malicious_count".
func activeMalware(b []byte) (int, bool) {
	var m struct {
		MaliciousCount *int `json:"malicious_count"`
		MaxCount       int  `json:"max_count"` // detections in all, when the list is cut to one page
		Items          *[]struct {
			Status string `json:"status"`
		} `json:"items"`
	}
	if json.Unmarshal(b, &m) != nil {
		return 0, false
	}
	if m.Items == nil {
		if m.MaliciousCount == nil {
			return 0, false
		}
		return *m.MaliciousCount, true
	}
	n := 0
	for _, it := range *m.Items {
		if !imunifyCleaned[it.Status] {
			n++
		}
	}
	if rest := m.MaxCount - len(*m.Items); rest > 0 {
		n += rest // not listed: counted as still there
	}
	return n, true
}

// antivirus reads the malware scanner of the server: ImunifyAV or Imunify360.
// ImunifyAV also installs "imunify360-agent" as a link to its own command
// (seen on the lab), so the product is read from the license of the list,
// not from the command name. "antivirus" is "none" only when neither command
// is installed; a scanner that is installed but cannot be read leaves
// "malicious_files_count" out (unknown).
func antivirus(ctx context.Context, d collect.Deps, f map[string]any) {
	for _, av := range []struct{ name, version, list, scans, config string }{
		{"imunify-av", "imunify-version", "imunify-malicious", "imunify-scans", "imunify-config"},
		{"imunify360", "imunify360-version", "imunify360-malicious", "imunify360-scans", "imunify360-config"},
	} {
		out, err := run(ctx, d, av.version)
		if errors.Is(err, runner.ErrNotFound) {
			continue
		}
		f["antivirus"] = av.name
		if err == nil {
			f["imunify_version"] = strings.TrimSpace(string(out))
		}
		if out, err := run(ctx, d, av.list); err == nil {
			if n, ok := activeMalware(out); ok {
				f["malicious_files_count"] = n
				if n > 0 {
					f["malicious_files"], f["malicious_logs_count"] = malwareDetails(d.FS, out)
				}
			}
			if v := imunifyAnswerVersion(out); v != "" && f["imunify_version"] == nil {
				f["imunify_version"] = v
			}
			if p := imunifyProduct(out); p != "" {
				f["antivirus"] = p
			}
		}
		f["antivirus_scan"] = antivirusScan(ctx, d, av.scans, av.config, time.Now())
		return
	}
	f["antivirus"] = "none"
}

// imunifyProduct reads the product from the license of a malware list:
// "imunifyAV" (seen on the lab) or a type naming Imunify360 (A VERIFIER).
func imunifyProduct(b []byte) string {
	var m struct {
		License struct {
			Type string `json:"license_type"`
		} `json:"license"`
	}
	if json.Unmarshal(b, &m) != nil || m.License.Type == "" {
		return ""
	}
	if strings.Contains(strings.ToLower(m.License.Type), "360") {
		return "imunify360"
	}
	return "imunify-av"
}
