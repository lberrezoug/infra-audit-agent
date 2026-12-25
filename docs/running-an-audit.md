# Running an audit

The agent is a single static binary. In audit mode it reads the server, writes one JSON file and
sends nothing over the network. Run it as root, because most Plesk commands require it.

```bash
install -d -m 700 /root/audit
cp agent /root/audit/agent
/root/audit/agent audit --out /root/audit/audit.json --deep
```

- `--out` must name a file that does not exist yet; it is created with mode 0600.
- `--deep` adds slower integrity checks: altered system packages (`dpkg -V`) and a scan of website files for web shells and PHP hidden in images.
- `--only system,security` runs selected collectors; unknown names are reported, and the audit stops
  when none of the names is known.
- Run the audit while the sites have visitors. With `pm = ondemand` (the Plesk default) a quiet site has
  no PHP worker to measure; the agent looks at the workers every 5 seconds during the whole audit, so a
  site measured once at any moment counts. A site never seen is estimated on the platform.
- Exit codes: 0 written, 1 file error, 2 usage error, 3 refused because personal data or a secret
  was found (the JSON paths are printed, never the values), 4 stopped because the audit exceeded its
  time limit (17 minutes, 24 hours with `--deep`, which reads every website file; no file is left).

## What it runs

Only the commands of `internal/runner/allowlist.go`, without a shell, with a time limit and low
priority. Files are read directly (os-release, /proc, nginx and PHP configuration, `.env` limited to
`APP_ENV` and `APP_DEBUG`). The mail logs (`/var/log/maillog*`, rotations included) are read in place,
at most 500 MB, and reduced to counters per hosted domain: no login, address, recipient or subject
leaves the server. Certificates, exposed files and response headers are checked by connecting to
the address each site is served on, from the server itself: about twenty bounded GET requests per
hosted site (2 KB read at most, no redirect followed). A file counts as exposed only when its content
is recognised, and that content never leaves the server. For Laravel and Node.js applications the
lock files (`composer.lock`, `package-lock.json`) are read and only the names and versions of public
packages are reported; private packages are counted, never named. Known vulnerabilities are looked up
on the platform, in its own copy of the public databases.

Backups are never restored, opened or tested: the agent reads their list, their result and their date.
For a remote storage (FTP, cloud) it reads the date of the last successful copy kept by Plesk, without
contacting that storage and without reading its credentials.

## What changes on the server

No setting, package, account, scheduled task or file of a site is changed, no service is restarted and
no address other than those of the server itself is contacted. This was checked on a test server by comparing every local
disk before and after an audit, and by tracing every write, connection and SQL statement.

The tools the agent runs leave their usual traces, the same as when an administrator uses Plesk:

- logs: Plesk (`panel.log`, `repair.log`, `rc_actions.log`, `PMM/`), APT (`eipp.log.xz`), Imunify, the sites
  and the web application firewall (the probes ask for files such as `/.env`);
- caches: Plesk Advisor rating, WP Toolkit database and one lock file, package cache of APT;
- usage counters in the Plesk database (number of commands run) and its record of the Fail2ban state;
- ImunifyAV, when installed, sleeps between its tasks: asking for its results wakes its service for
  a few minutes, and it writes its own generated files again with the same content.

Fail2ban ignores the addresses of the server itself by default (`ignoreself`), so the probes do not
ban anyone. `plesk installer` and `plesk repair mysql` are never run: the first rewrites the APT
sources, the second creates and drops a test database and user even with `-n`.

A server name holding an address (`x.192-0-2-1.plesk.page`) is written `x.x-x-x-x.plesk.page`.

## Afterwards

Copy `audit.json` away, then remove the directory:

```bash
rm -r /root/audit
```

The logs, caches and counters listed above belong to Plesk and stay; nothing of the agent does.

Measured on a 4-CPU test server with 5 sites and `--deep`: 2 to 3 minutes (the longer figure with an empty disk
cache), 120 MB of memory, 19 % of the processors on average; the sites answered as fast as without
the audit.

To repeat these measurements on a test server: `scripts/snapshot.sh` (picture of the server, to
compare before and after) and `scripts/sample-load.sh` (load every second).
