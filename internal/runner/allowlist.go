package runner

import (
	"regexp"
	"sort"
	"time"
)

// DomainPattern matches a lowercase host name with at least two labels.
// dnfTempDir is the private folder the agent makes for fresh dnf lists.
var dnfTempDir = regexp.MustCompile(`^/tmp/infra-audit-dnf-[0-9]{1,20}$`)

var DomainPattern = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$`)

var (
	tokenPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)
	unitPattern  = regexp.MustCompile(`^(ssh|sshd)$`)
	pleskFile    = regexp.MustCompile(`^/usr/lib(64)?/plesk-9\.0/[a-z][a-z/-]{0,60}$`)
)

// localMailDomains lists the names whose mail Plesk delivers on this server.
const localMailDomains = "select lower(ld.name) from domains ld join DomainServices ls on ls.dom_id = ld.id and ls.type = 'mail' and ls.status = 0 " +
	"union select lower(la.name) from domain_aliases la join DomainServices ls on ls.dom_id = la.dom_id and ls.type = 'mail' and ls.status = 0 where la.mail = 'true'"

const (
	plesk   = "/usr/sbin/plesk"
	sqlite3 = "/usr/bin/sqlite3"
	wptDB   = "file:/usr/local/psa/var/modules/wp-toolkit/wp-toolkit.sqlite3?mode=ro"
)

// pmmDumpQuery asks pmmcli for the server-level dumps in the default local storage.
var pmmDumpQuery = []byte(`<?xml version="1.0"?><dump-list-query><dumps-storage-credentials storage-type="local"><root-dir>/var/lib/psa/dumps</root-dir></dumps-storage-credentials><object-specification type="server" guid="" name=""/></dump-list-query>`)

func p(id string, args ...string) Spec { return Spec{ID: id, Path: plesk, Args: args} }

// dbQueries only read; they run through Plesk or, without it, through the
// client of the database as root on the local socket (never a remote server).
var dbQueries = map[string]string{ // #nosec G101 -- these queries count accounts without a password, they hold no secret
	"db-version":               "select version()",
	"db-status":                "show global status",
	"db-variables":             "show global variables where Variable_name in ('slow_query_log','innodb_buffer_pool_size','max_connections','innodb_flush_log_at_trx_commit','key_buffer_size','aria_pagecache_buffer_size','innodb_log_buffer_size','query_cache_size','sort_buffer_size','read_buffer_size','read_rnd_buffer_size','join_buffer_size','thread_stack','binlog_cache_size')",
	"db-engines":               "select engine, count(*) from information_schema.tables where table_schema not in ('mysql','sys','information_schema','performance_schema') group by engine",
	"db-empty-passwords":       "select count(*) from mysql.user where authentication_string = '' and coalesce(Password, '') = '' and plugin not in ('unix_socket','auth_socket','mysql_no_login') and user not in ('mariadb.sys','mysql.sys','mysql.session','mysql.infoschema')",
	"db-empty-passwords-mysql": "select count(*) from mysql.user where authentication_string = '' and plugin not in ('unix_socket','auth_socket','mysql_no_login') and user not in ('mariadb.sys','mysql.sys','mysql.session','mysql.infoschema')",
}

func localQueries() []Spec {
	var out []Spec
	for _, client := range []string{"mariadb", "mysql"} {
		for id, sql := range dbQueries {
			out = append(out, Spec{ID: client + "-" + id, Path: "/usr/bin/" + client, Args: []string{"--protocol=socket", "--host=localhost", "--connect-timeout=10", "-Ne", sql}})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// Allowlist returns every command the agent may run. All of them only read.
// Sources: see the project's list of validated data sources.
func Allowlist() []Spec {
	return append(localQueries(), []Spec{
		// System
		{ID: "uname-r", Path: "/usr/bin/uname", Args: []string{"-r"}},
		// man systemd-detect-virt: prints the virtualization type, or "none" (exit 1).
		{ID: "detect-virt", Path: "/usr/bin/systemd-detect-virt"},
		{ID: "failed-units", Path: "/usr/bin/systemctl", Args: []string{"--failed", "--no-legend", "--plain"}},
		{ID: "unit-enabled", Path: "/usr/bin/systemctl", Args: []string{"is-enabled", "{}"}, ExtraPattern: tokenPattern},
		{ID: "ntp-synced", Path: "/usr/bin/timedatectl", Args: []string{"show", "-p", "NTPSynchronized"}},
		{ID: "df-blocks", Path: "/usr/bin/df", Args: []string{"-P", "-k"}},
		{ID: "df-inodes", Path: "/usr/bin/df", Args: []string{"-P", "-i"}},
		{ID: "apt-simulate", Path: "/usr/bin/apt-get", Args: []string{"-s", "-o", "Debug::NoLocking=1", "dist-upgrade"}, Timeout: 120 * time.Second},
		// Security
		{ID: "sshd-config", Path: "/usr/sbin/sshd", Args: []string{"-T"}},
		{ID: "f2b-status", Path: "/usr/bin/fail2ban-client", Args: []string{"status"}},
		{ID: "f2b-get", Path: "/usr/bin/fail2ban-client", Args: []string{"get", "{}", "{}"}, ExtraPattern: tokenPattern},
		// Counts only: addresses banned in the last 24 hours, then those banned again by "recidive".
		{ID: "f2b-bans", Path: sqlite3, Args: []string{"-readonly", "-csv", "file:/var/lib/fail2ban/fail2ban.sqlite3?mode=ro",
			"select count(distinct case when jail <> 'recidive' then ip end), count(distinct case when jail = 'recidive' then ip end) from bans where timeofban > strftime('%s', 'now') - 86400"}},
		{ID: "iptables-rules", Path: "/usr/sbin/iptables", Args: []string{"-S"}},
		{ID: "ip6tables-rules", Path: "/usr/sbin/ip6tables", Args: []string{"-S"}},
		{ID: "listening", Path: "/usr/bin/ss", Args: []string{"-tulnH"}},
		{ID: "ssh-journal", Path: "/usr/bin/journalctl", Args: []string{"--since", "-24h", "--no-pager", "-q", "-o", "cat", "-u", "{}"}, ExtraPattern: unitPattern},
		// Red Hat family (man dnf, man needs-restarting, man rpm); formats seen
		// on AlmaLinux 8 and 9. "-C" reads the local cache only: nothing is downloaded.
		{ID: "dnf-security", Path: "/usr/bin/dnf", Args: []string{"-C", "-q", "updateinfo", "list", "--security"}, Timeout: 120 * time.Second},
		{ID: "dnf-check-update", Path: "/usr/bin/dnf", Args: []string{"-C", "-q", "check-update"}, Timeout: 120 * time.Second},
		// The same with fresh lists downloaded into a private folder of the agent
		// (deleted after): the cache of the server is not refreshed by the audit.
		{ID: "dnf-check-update-fresh", Path: "/usr/bin/dnf", Args: []string{"-q", "--noplugins", "--setopt=system_cachedir={}", "--setopt=cachedir={}", "--setopt=logdir={}", "--setopt=persistdir={}", "--setopt=skip_if_unavailable=True", "check-update"}, ExtraPattern: dnfTempDir, Timeout: 600 * time.Second},
		{ID: "dnf-security-fresh", Path: "/usr/bin/dnf", Args: []string{"-q", "--noplugins", "--setopt=system_cachedir={}", "--setopt=cachedir={}", "--setopt=logdir={}", "--setopt=persistdir={}", "--setopt=skip_if_unavailable=True", "updateinfo", "list", "--security"}, ExtraPattern: dnfTempDir, Timeout: 300 * time.Second},
		{ID: "needs-restarting", Path: "/usr/bin/needs-restarting", Args: []string{"-r"}},
		{ID: "unit-active", Path: "/usr/bin/systemctl", Args: []string{"is-active", "{}"}, ExtraPattern: tokenPattern},
		// One line per package: name, epoch:version-release, vendor (man rpm, "--queryformat").
		{ID: "rpm-packages", Path: "/usr/bin/rpm", Args: []string{"-qa", "--queryformat", `%{NAME}\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}\t%{VENDOR}\n`}, Timeout: 120 * time.Second},
		{ID: "rpm-verify", Path: "/usr/bin/rpm", Args: []string{"-Va"}, Timeout: 600 * time.Second},
		// Package that owns a program of Plesk (man dpkg-query, man rpm).
		{ID: "rpm-owner", Path: "/usr/bin/rpm", Args: []string{"-qf", "--queryformat", `%{NAME}\n`, "{}"}, ExtraPattern: pleskFile},
		{ID: "dpkg-owner", Path: "/usr/bin/dpkg", Args: []string{"-S", "{}"}, ExtraPattern: pleskFile},
		{ID: "dpkg-verify", Path: "/usr/bin/dpkg", Args: []string{"-V"}, Timeout: 600 * time.Second},
		{ID: "imunify-version", Path: "/usr/bin/imunify-antivirus", Args: []string{"version"}, Timeout: 60 * time.Second},
		{ID: "imunify-malicious", Path: "/usr/bin/imunify-antivirus", Args: []string{"malware", "malicious", "list", "--json", "--limit", "500"}, Timeout: 60 * time.Second},
		{ID: "imunify-scans", Path: "/usr/bin/imunify-antivirus", Args: []string{"malware", "on-demand", "list", "--json", "--limit", "500"}, Timeout: 60 * time.Second},
		{ID: "imunify-config", Path: "/usr/bin/imunify-antivirus", Args: []string{"config", "show", "--json"}, Timeout: 60 * time.Second},
		// Imunify360 has the same read-only commands under another name (A VERIFIER on a server with Imunify360).
		{ID: "imunify360-version", Path: "/usr/bin/imunify360-agent", Args: []string{"version"}, Timeout: 60 * time.Second},
		{ID: "imunify360-malicious", Path: "/usr/bin/imunify360-agent", Args: []string{"malware", "malicious", "list", "--json", "--limit", "500"}, Timeout: 60 * time.Second},
		{ID: "imunify360-scans", Path: "/usr/bin/imunify360-agent", Args: []string{"malware", "on-demand", "list", "--json", "--limit", "500"}, Timeout: 60 * time.Second},
		{ID: "imunify360-config", Path: "/usr/bin/imunify360-agent", Args: []string{"config", "show", "--json"}, Timeout: 60 * time.Second},
		// State of a Pacemaker cluster (man crm_mon): prints once and exits.
		{ID: "cluster-status", Path: "/usr/sbin/crm_mon", Args: []string{"-1", "--output-as=xml"}, Timeout: 30 * time.Second},
		// Plesk
		p("plesk-version", "version"),
		p("license", "bin", "keyinfo", "--list"),
		p("extensions", "bin", "extension", "--list"),
		p("extension-versions", "db", "-Ne", "select name, version from Modules"),
		p("server-pref", "bin", "server_pref", "--show"),
		p("waf", "bin", "server_pref", "--show-web-app-firewall"),
		p("ip-ban", "bin", "ip_ban", "--info"),
		p("advisor-rating", "ext", "advisor", "--rating", "-format", "json"),
		p("advisor-list", "ext", "advisor", "--advice-list", "-format", "json"),
		p("mfa-accounts", "ext", "mfa", "accounts", "--json"),
		// Tools & Settings > Restrict Administrative Access: the policy (misc) and
		// the number of networks listed (cp_access); never the addresses.
		p("admin-access", "db", "-Ne", "select coalesce((select val from misc where param = 'access_policy'), 'allow'), (select count(*) from cp_access where type = 'allow'), (select count(*) from cp_access where type = 'deny')"),
		// Never "repair mysql": even with -n it creates and drops a test database and user.
		{ID: "repair-db", Path: plesk, Args: []string{"repair", "db", "-n"}, Timeout: 300 * time.Second},
		{ID: "repair-fs", Path: plesk, Args: []string{"repair", "fs", "-n"}, Timeout: 300 * time.Second},
		{ID: "repair-sysusers", Path: plesk, Args: []string{"repair", "sysusers", "-n"}, Timeout: 300 * time.Second},
		{ID: "repair-ftp", Path: plesk, Args: []string{"repair", "ftp", "-n"}, Timeout: 300 * time.Second},
		// Web and PHP
		p("php-handlers", "bin", "php_handler", "--list"),
		{ID: "php-usage", Path: plesk, Args: []string{"bin", "php_handler", "--get-usage", "-id", "{}"}, ExtraPattern: tokenPattern},
		p("domains", "bin", "domain", "--list"),
		{ID: "site-info", Path: plesk, Args: []string{"bin", "site", "--info", "{}"}, ExtraPattern: DomainPattern},
		p("http3", "bin", "http3_pref", "--status"),
		p("perf-info", "ext", "performance-booster", "info"),
		p("perf-db", "ext", "performance-booster", "db:list-settings"),
		p("node-list", "ext", "nodejs", "--list"),
		{ID: "node-info", Path: plesk, Args: []string{"ext", "nodejs", "--info", "-domain", "{}"}, ExtraPattern: DomainPattern},
		// WordPress
		p("wpt-list", "ext", "wp-toolkit", "--list", "-format", "json"),
		// CSV, not -json: the sqlite3 of AlmaLinux 8 (3.26) has no JSON output.
		{ID: "wpt-props", Path: sqlite3, Args: []string{"-readonly", "-csv", wptDB,
			"select instanceId, name, value from InstanceProperties where name in ('securityCheckersStatus','securityRiskCache','statisticsVulnerabilitiesActive','amountOfPluginsWithUpdates','amountOfThemesWithUpdates','isInfected')"}},
		// Mail
		p("mail-options", "bin", "mailserver", "--info", "options"),
		p("mail-spf", "bin", "mailserver", "--info", "spf"),
		p("greylisting", "bin", "grey_listing", "--info-server"),
		p("spamassassin", "bin", "spamassassin", "--info-server"),
		{ID: "mail-queue", Path: "/usr/sbin/postqueue", Args: []string{"-j"}},
		{ID: "postfix-tls", Path: "/usr/sbin/postconf", Args: []string{"smtpd_tls_protocols", "smtpd_tls_auth_only"}},
		{ID: "dovecot-config", Path: "/usr/bin/doveconf", Args: []string{"-n"}},
		{ID: "doveconf-auth", Path: "/usr/bin/doveconf", Args: []string{"auth_mechanisms"}},
		{ID: "postconf-access", Path: "/usr/sbin/postconf", Args: []string{"inet_interfaces", "mynetworks", "smtpd_relay_restrictions", "smtpd_recipient_restrictions"}},
		{ID: "postconf-helo", Path: "/usr/sbin/postconf", Args: []string{"smtp_helo_name", "smtp_bind_address", "myhostname"}},
		// Domains whose mail is delivered on this server: hosted here with the mail
		// service on. For any other one, the mail leaves for its own mail server.
		p("mail-domains", "db", "-Ne", localMailDomains),
		// Mailboxes forwarding outside the server (domain and count only).
		p("mail-forwards", "db", "-Ne", "select d.name, count(distinct m.id) from mail m join domains d on d.id = m.dom_id join mail_redir r on r.mn_id = m.id where m.mail_group = 'true' and lower(substring_index(r.address, '@', -1)) not in ("+localMailDomains+") group by d.name"),
		// Databases
		p("db-version", "db", "-Ne", dbQueries["db-version"]),
		p("db-status", "db", "-Ne", dbQueries["db-status"]),
		p("db-variables", "db", "-Ne", dbQueries["db-variables"]),
		p("db-engines", "db", "-Ne", dbQueries["db-engines"]),
		// Before MariaDB 10.4 the password is in the column Password, not in authentication_string.
		// MySQL 5.7 and later have no such column: the second query is for them.
		p("db-empty-passwords", "db", "-Ne", dbQueries["db-empty-passwords"]),
		p("db-empty-passwords-mysql", "db", "-Ne", dbQueries["db-empty-passwords-mysql"]),
		// Backups
		p("backup-schedules", "bin", "scheduled-backup", "--list"),
		// Date of the last successful backup for each storage, kept by Plesk itself:
		// the remote storage is never contacted. Only dates are read, no credentials.
		p("backup-last", "db", "-Ne", "select param, value from BackupsSettings where type = 'server' and param like 'backup%last_backup_time'"),
		p("backup-other-levels", "db", "-Ne", "select count(*) from BackupsScheduled where active = 'true' and obj_type <> 'server'"),
		p("backup-other-last", "db", "-Ne", "select date(max(last)) from BackupsScheduled where active = 'true' and obj_type <> 'server'"),
		{ID: "pmm-dumps", Path: "/usr/local/psa/admin/bin/pmmcli", Args: []string{"--get-dumps-list"}, Stdin: pmmDumpQuery, Timeout: 120 * time.Second},
	}...)
}
