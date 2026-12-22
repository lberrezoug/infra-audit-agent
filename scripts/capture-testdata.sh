#!/usr/bin/env bash
# Runs on a LAB server only: records the output of every allowlisted command
# into ./capture, so collectors can be tested offline. Anonymize before use.
set -u
OUT=${1:-./capture}; mkdir -p "$OUT/cmd" "$OUT/files"
P=/usr/sbin/plesk
c() { local id=$1; shift; timeout 300 "$@" >"$OUT/cmd/$id.txt" 2>/dev/null </dev/null; echo "$?" >"$OUT/cmd/$id.rc"; }
c uname-r uname -r
c failed-units systemctl --failed --no-legend --plain
c unit-enabled_unattended-upgrades systemctl is-enabled unattended-upgrades
c ntp-synced timedatectl show -p NTPSynchronized
c df-blocks df -P -k
c df-inodes df -P -i
c apt-simulate apt-get -s -o Debug::NoLocking=1 dist-upgrade
c sshd-config sshd -T
c f2b-status fail2ban-client status
for j in ssh recidive plesk-postfix plesk-panel; do for a in bantime findtime maxretry; do c "f2b-get_${j}_$a" fail2ban-client get "$j" "$a"; done; done
c iptables-rules iptables -S
c listening ss -tulnH
c ssh-journal_ssh journalctl --since -24h --no-pager -q -o cat -u ssh
c f2b-bans sqlite3 -readonly -csv 'file:/var/lib/fail2ban/fail2ban.sqlite3?mode=ro' "select count(distinct case when jail <> 'recidive' then ip end), count(distinct case when jail = 'recidive' then ip end) from bans where timeofban > strftime('%s', 'now') - 86400"
c imunify-version imunify-antivirus version
c imunify-malicious imunify-antivirus malware malicious list --json --limit 500
c imunify-scans imunify-antivirus malware on-demand list --json --limit 500
# imunify-config is written by hand: the real answer holds the contacts of the administrator.
c plesk-version $P version
c license $P bin keyinfo --list
c extensions $P bin extension --list
c extension-versions $P db -Ne "select name, version from Modules"
c server-pref $P bin server_pref --show
c waf $P bin server_pref --show-web-app-firewall
c ip-ban $P bin ip_ban --info
c advisor-rating $P ext advisor --rating -format json
c advisor-list $P ext advisor --advice-list -format json
c mfa-accounts $P ext mfa accounts --json
for a in db fs sysusers ftp; do c "repair-$a" $P repair $a -n; done
c php-handlers $P bin php_handler --list
for h in $($P bin php_handler --list | awk 'NR>1{print $1}'); do c "php-usage_$h" $P bin php_handler --get-usage -id "$h"; done
c domains $P bin domain --list
for d in $($P bin domain --list); do c "site-info_$d" $P bin site --info "$d"; done
c http3 $P bin http3_pref --status
c perf-info $P ext performance-booster info
c perf-db $P ext performance-booster db:list-settings
c node-list $P ext nodejs --list
for d in $($P ext nodejs --list 2>/dev/null | awk 'NR>1{print $1}'); do c "node-info_$d" $P ext nodejs --info -domain "$d"; done
c wpt-list $P ext wp-toolkit --list -format json
c wpt-props sqlite3 -readonly -json "file:/usr/local/psa/var/modules/wp-toolkit/wp-toolkit.sqlite3?mode=ro" "select instanceId, name, value from InstanceProperties where name in ('securityCheckersStatus','securityRiskCache','statisticsVulnerabilitiesCountFoundActive','amountOfPluginsWithUpdates','amountOfThemesWithUpdates','isInfected')"
c wpt-core-checksums_1 $P ext wp-toolkit --wp-cli -instance-id 1 -- core verify-checksums
c wpt-plugin-checksums_1 $P ext wp-toolkit --wp-cli -instance-id 1 -- plugin verify-checksums --all
c mail-options $P bin mailserver --info options
c mail-spf $P bin mailserver --info spf
c greylisting $P bin grey_listing --info-server
c spamassassin $P bin spamassassin --info-server
c mail-queue postqueue -j
c postfix-tls postconf smtpd_tls_protocols smtpd_tls_auth_only
c dovecot-config doveconf -n
c doveconf-auth doveconf auth_mechanisms
c postconf-helo postconf smtp_helo_name smtp_bind_address myhostname
c db-version $P db -Ne "select version()"
c db-status $P db -Ne "show global status"
c db-variables $P db -Ne "show global variables where Variable_name in ('slow_query_log','innodb_buffer_pool_size','max_connections','innodb_flush_log_at_trx_commit')"
c db-engines $P db -Ne "select engine, count(*) from information_schema.tables where table_schema not in ('mysql','sys','information_schema','performance_schema') group by engine"
c db-empty-passwords $P db -Ne "select count(*) from mysql.user where authentication_string = '' and coalesce(Password, '') = '' and plugin not in ('unix_socket','auth_socket','mysql_no_login')"
c backup-schedules $P bin scheduled-backup --list
echo '<?xml version="1.0"?><dump-list-query><dumps-storage-credentials storage-type="local"><root-dir>/var/lib/psa/dumps</root-dir></dumps-storage-credentials><object-specification type="server" guid="" name=""/></dump-list-query>' | /usr/local/psa/admin/bin/pmmcli --get-dumps-list >"$OUT/cmd/pmm-dumps.txt" 2>/dev/null
for f in /etc/os-release /etc/debian_version /proc/meminfo /proc/uptime /proc/loadavg /etc/passwd /etc/nginx/nginx.conf /var/run/reboot-required /root/.ssh/authorized_keys; do [ -e "$f" ] && { mkdir -p "$OUT/files$(dirname $f)"; cp "$f" "$OUT/files$f"; }; done
mkdir -p "$OUT/files/boot"; ls /boot > "$OUT/files/boot.list"
for f in /opt/plesk/php/*/etc/php.ini /opt/plesk/php/*/etc/php-fpm.d/*.conf /var/www/vhosts/system/*/conf/nginx.conf; do mkdir -p "$OUT/files$(dirname $f)"; cp "$f" "$OUT/files$f"; done
nproc > "$OUT/files/nproc"
