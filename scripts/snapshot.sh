#!/usr/bin/env bash
# Read-only picture of a TEST server, to prove what an audit changes.
# Usage, from the workstation (nothing is written on the server):
#   ssh root@lab 'bash -s files'    < scripts/snapshot.sh > files.txt
#   ssh root@lab 'bash -s settings' < scripts/snapshot.sh > settings.txt
# "files" runs no Plesk command, so it cannot hide an effect of the agent.
# File contents never leave the server, only their SHA-256.
set -uo pipefail
export LC_ALL=C

# every local disk, not only the one holding /
mounts() { findmnt -rno TARGET -t ext2,ext3,ext4,xfs,btrfs | sort -u; }

files() {
  local disks
  mapfile -t disks < <(mounts)
  # type mode owner size mtime path, then "sha256  path" for regular files
  find "${disks[@]}" -xdev \( -path /proc -o -path /sys -o -path /dev -o -path /run \) -prune -o \
    -printf 'F\t%p\t%y\t%m\t%u:%g\t%s\t%T@\t%l\n'
  find "${disks[@]}" -xdev \( -path /proc -o -path /sys -o -path /dev -o -path /run \) -prune -o -type f -print0 |
    xargs -0 -r -P 4 -n 200 sha256sum -- 2>/dev/null | sed -E 's/^\\?([0-9a-f]{64})  (.*)$/H\t\2\t\1/'
  MYSQL_PWD="$(cat /etc/psa/.psa.shadow)"; export MYSQL_PWD
  mariadb -uadmin -Ne "select concat(table_schema,'.',table_name) from information_schema.tables where table_type='BASE TABLE' and table_schema not in ('information_schema','performance_schema','sys')" |
    while IFS= read -r t; do
      mariadb -uadmin -Ne "checksum table \`${t%%.*}\`.\`${t#*.}\`" </dev/null | sed 's/^/T\t/'
    done
  # a restarted service has a new start time; a reloaded one keeps it
  systemctl list-units --type=service --state=running --no-legend --plain | awk '{print $1}' |
    while read -r u; do printf 'S\t%s\t%s\n' "$u" "$(systemctl show -p ActiveEnterTimestamp -p NRestarts -p MainPID --value "$u" </dev/null | paste -sd' ')"; done
  ps -eo user:32,args --no-headers | grep -vE '\[|snapshot|sha256sum|bash -s|ps -eo|sort|uniq' | sort | uniq -c | sed 's/^/P\t/'
}

part() { local n="$1"; shift; "$@" 2>&1 </dev/null | sed "s|^|$n\t|"; }

settings() {
  part server_pref plesk bin server_pref --show
  part waf plesk bin server_pref --show-web-app-firewall
  part ip_ban plesk bin ip_ban --info
  part ip_ban_jails plesk bin ip_ban --jails
  part mail_options plesk bin mailserver --info options
  part mail_spf plesk bin mailserver --info spf
  part greylisting plesk bin grey_listing --info-server
  part spamassassin plesk bin spamassassin --info-server
  part extensions plesk bin extension --list
  part php_handlers plesk bin php_handler --list
  part backups plesk bin scheduled-backup --list
  part perf_db plesk ext performance-booster db:list-settings
  local d
  for d in $(plesk bin site --list </dev/null); do
    part "site:$d" plesk bin site --info "$d"
    part "php:$d" plesk bin site --show-php-settings "$d"
  done
  part db_variables plesk db -Ne "show global variables"
  part packages dpkg-query -W -f '${Package} ${Version} ${Status}\n'
  part unit_files systemctl list-unit-files --no-legend --plain
  part timers systemctl list-timers --all --no-legend --plain -o json
  part accounts cut -d: -f1,3,4,6,7 /etc/passwd
  part groups cat /etc/group
  part ports ss -tulnH
  part iptables iptables-save
  part ip6tables ip6tables-save
  part sshd sshd -T
  part sysctl sysctl -a
}

case "${1:-}" in
  files) files ;;
  settings) settings ;;
  *) echo "usage: snapshot.sh files|settings" >&2; exit 2 ;;
esac
