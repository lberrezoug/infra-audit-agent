#!/usr/bin/env bash
# One line per second: epoch, 1-minute load, busy and I/O-wait CPU ticks, total
# CPU ticks, available memory (kB), sectors read and written, then the number of
# processes of the agent and their summed memory (kB). Reads /proc only.
# Usage: ssh root@lab 'bash -s 180' < scripts/sample-load.sh > load.tsv
set -u
export LC_ALL=C
end=$(( $(date +%s) + ${1:-120} ))
while [ "$(date +%s)" -lt "$end" ]; do
  read -r load _ < /proc/loadavg
  cpu="$(awk '/^cpu /{t=0; for(i=2;i<=9;i++)t+=$i; print t-$5-$6, $6, t}' /proc/stat)"
  mem="$(awk '/^MemAvailable/{print $2}' /proc/meminfo)"
  disk="$(awk '$3 ~ /^(sd[a-z]+|vd[a-z]+|xvd[a-z]+|nvme[0-9]+n[0-9]+)$/{r+=$6; w+=$10} END{print r+0, w+0}' /proc/diskstats)"
  tree="$(ps -eo pid=,ppid=,rss=,args= | awk '
    {pp[$1]=$2; rss[$1]=$3; if ($4 ~ /(^|\/)agent$/ && $5 == "audit") root=$1}
    END {for (p in pp) {q=p; while (q in pp && q != root && q > 1) q=pp[q]; if (root && q == root) {n++; s+=rss[p]}} print n+0, s+0}')"
  echo "$(date +%s) $load $cpu $mem $disk $tree"
  sleep 1
done
