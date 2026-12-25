# BERREZOUG Infrastructure Audit Agent

**A read-only audit agent for Linux servers and Plesk.** It runs once, looks at the server, and
produces a single JSON document of facts. It changes nothing on the server and installs nothing.

The agent is the part of BERREZOUG Infrastructure Audit that runs on the
audited server. The JSON document goes to the BERREZOUG Infrastructure Audit platform, which scores it and writes the audit
report: either sent by the agent itself (`run`), or written to a file and imported by hand (`audit`). The code is public so that anyone responsible for a server can read exactly what
runs on it before allowing it.

## Guarantees

- **Read-only.** No setting, package, account, scheduled task or website file is changed, and no
  service is restarted. This is checked on a test server by comparing the disks before and after an
  audit and by tracing every write, connection and SQL statement.
- **Only the audit leaves the server, and only to the platform you name.** With `audit`, nothing is
  sent: the file stays on the server until you copy it. With `run`, the same document is sent once, over
  HTTPS, to the platform given on the command line, and nowhere else. Both modes also connect to the
  websites hosted on the server itself (see [Network](#network)).
- **Nothing is left behind.** With a one-shot code, `run` keeps its key in memory only, writes the
  audit in a private temporary directory, then removes that directory and its own binary; only its
  progress log, `/root/infra-audit.log`, stays for the administrator to read and delete. With a
  permanent code, the agent stays (see [Permanent agent](#permanent-agent)) until
  `infra-audit-agent uninstall`, which removes every file it wrote.
- **No personal data, no secret.** E-mail addresses, logins, mail subjects, passwords, keys and
  tokens are never written. Before the file is written, a privacy filter checks every value; if
  anything looks like personal data or a secret, the value is hidden (or the file refused) and the agent prints only
  where it was found, never the value.
- **A fixed list of commands.** Only the commands of
  [`internal/runner/allowlist.go`](internal/runner/allowlist.go) can run: no shell, a time limit for
  each command, low CPU and disk priority, and 17 minutes at most for the whole audit. With `--deep`, the scan of website files runs last and reads them all: a few minutes to several hours on a large server, 24 hours at most.
- **Backups are never restored or opened.** The agent reads their list, their date and their result.

## What it checks

The agent first takes a short **inventory** of the server: physical or virtual machine, system family
(Debian/Ubuntu or Red Hat), software that manages part of the server (Plesk, Docker, Imunify, Fail2ban,
cloud-init...), main services and local firewall tools. It then runs the **audit modules** that apply:

| Module | Sections | Runs when |
|---|---|---|
| `system` | `system`, `security`, `hardening`, `integrity` | always |
| `software` | `software` | always |
| `plesk` | `plesk` | Plesk is installed |
| `backups` | `backups` | always (*) |
| `mail` | `mail` | Postfix is installed (*) |
| `database` | `database` | MariaDB or MySQL is installed (*) |
| `services` | `dns`, `ha`, `logs` | Always |
| `sites` | `wordpress`, `apps`, `exposure`, `web` | Plesk, nginx or Apache is installed (*) |

(*) Not when a control panel other than Plesk manages the server (cPanel, DirectAdmin, ISPConfig, HestiaCP,
Zimbra): it writes these settings its own way, and the agent leaves them alone.

| Area | Examples |
|---|---|
| System | OS version, pending security updates, reboot required, disks, memory, time sync, failed services |
| Security | SSH settings and weak algorithms, firewall, Fail2ban, extra root accounts, recent SSH keys, suspicious scheduled tasks, ImunifyAV or Imunify360: date and size of the last full scan, schedule, detections (signature, site, log or not; never the path); refused SSH and panel logins and addresses banned by Fail2ban in the last 24 hours (counters only) |
| Software | names and versions of the installed system packages and which ones come from another repository, so that the platform can compare them with the public lists of vulnerabilities; versions of the main services; number of Docker containers (never their names or content) |
| Hardening | accounts without password, sudo without password, kernel network and memory settings, SELinux or AppArmor, `/tmp` options, `/etc/ld.so.preload`, programs run or set-user-ID files in temporary folders, persistent logs, auditd (counts and flags only) |
| Integrity (`--deep`) | altered system packages, web shells, PHP hidden in images or placed in upload, image and style folders of websites |
| Plesk | version, license, automatic updates, two-factor authentication of administrators, restriction of the panel to some networks (policy and number of networks, never the addresses), ModSecurity, Advisor |
| Websites | PHP versions and settings, certificates, HTTPS redirect, exposed files, security headers |
| Applications | WordPress (through WP Toolkit), Laravel and Node.js: versions, debug mode, public package versions |
| Mail | SPF, DKIM, DMARC, antispam and mail antivirus running (fixed program names: ClamAV, Dr.Web, Kaspersky, SpamAssassin, Rspamd, Amavis), sending limits, open relay, queue, signs of a stolen mailbox, refused logins of the last 24 hours, mail sent by the sites (counters only) |
| Database | MariaDB version, memory settings, accounts without a password, slow query log |
| DNS | Zones held by BIND (name, primary or secondary), who may use the server as a resolver, zones that anyone may copy, number of secondary servers (never their addresses or keys) |
| High availability | Plesk high availability and Pacemaker: number of nodes, nodes online, quorum, fencing (never the names of the nodes) |
| Error logs | Web server, PHP and database errors of the last 7 days, counted by kind and by site; no line, address or page is copied |
| Backups | schedules, date and result of the last backup, remote copy |

### Without a control panel

The websites are read from the settings of nginx and Apache (name, HTTPS, redirect, certificate; with
`--deep`, the files of their folders), the mail server from `postconf`, and the database on its local
socket as `root`, with the same read-only queries. For backups, the agent looks for known tools, scheduled
tasks and the age of the latest archive in the usual folders; it opens none of them. What only a control
panel knows (mailboxes, subscriptions, WordPress details) is left out, and the inside of Docker containers
is not checked.

## Requirements

- Linux on x86-64, run as `root` (most Plesk commands require it).
- Tested on Ubuntu 24.04 with Plesk Obsidian 18.0. On the Red Hat family (AlmaLinux, Rocky, CentOS
  Stream), updates are read with `dnf` from its local cache (`dnf -C`: nothing is downloaded), changed
  system files with `rpm -Va`, the reboot need with `needs-restarting -r` and firewalld with
  `systemctl is-active`; these formats were checked on AlmaLinux 8 and 9.
- A missing fact is written as unknown, it never stops the audit.

## Usage

### Sent to a BERREZOUG Infrastructure Audit platform

The platform shows a one-line command, with a one-time install code (valid 24 hours):

```bash
curl -fsSL https://<platform>/install | AUDIT_CODE=XXXX-XXXX-XXXX-XXXX sh
```

The script of the platform downloads the published release from GitHub, checks it, then runs
`AUDIT_CODE=<code> /root/infra-audit-agent run --platform https://<platform>`. The code is given in the
environment, never in an address or an argument.

`run` goes on in the background (a new session, out of the terminal): closing the SSH session, by
mistake or after a network cut, stops nothing. The command shows the enrollment, then returns;
`tail -f /root/infra-audit.log` follows the progress (time of each step, sites read during the
deep scan, start and end time, duration). One audit runs at a time. `--foreground` keeps it attached
to the terminal. A deep audit reads every file of every website, however long it takes.

1. The checksum check stops a modified binary before it runs. The platform takes the checksum from the
   release's `SHA256SUMS`, after checking its signature (see [docs/releases.md](docs/releases.md)).
2. The agent makes an Ed25519 key in memory and enrolls it with the code; the code is then spent.
3. It runs the audit, then sends the document gzip-compressed and signed with that key (HTTP message
   signatures, RFC 9421, over the method, the URL and the `Content-Digest` of the body).
4. It removes its temporary directory and its binary. If the platform cannot be reached, the audit is
   kept in `/root/infra-audit.json` (mode 0600) for an import by hand.

The server needs outbound HTTPS to github.com and to the platform; no port is opened.

### Permanent agent

When the code was made for permanent monitoring, the platform says so at enrollment and `run`
installs the agent instead of removing it (root and systemd are needed):

| Path | Content |
|---|---|
| `/usr/local/lib/infra-audit/infra-audit-agent` | the binary (link: `/usr/local/sbin/infra-audit-agent`) |
| `/etc/infra-audit/agent.key` (0600) | the private key of the server, made on the server, never sent |
| `/etc/infra-audit/agent.json` (0600) | address of the platform, key identifier, rhythm |
| `/var/lib/infra-audit/` (0700) | state, lock and `outbox/`, the audits waiting to be sent |
| `/etc/systemd/system/infra-audit-agent.{service,timer}` | the timer |

The timer starts `infra-audit-agent tick` every 5 minutes, at low priority with a ceiling on memory,
processor and duration. Each pass:

1. sends a heartbeat when due (every 5, 15, 30 or 60 minutes): the agent version, the number of
   audits waiting, the times of the last and next audits; nothing about the server. The answer
   carries the rhythm and the orders. The platform can only ask for an audit (with or without the deep
   checks) or for the removal: it cannot make the agent run anything else.
2. runs the full audit when its time has come (daily, every 2 or 3 days, weekly or monthly, at a time
   drawn once in the window chosen on the platform, in server time), and the deep checks weekly,
   monthly or on request. The audit is written in the outbox first.
3. sends what waits in the outbox, oldest first, signed like a one-shot audit; a file is removed only
   once the platform acknowledges it. During a network cut audits wait 48 hours at most (20 files,
   100 MB). An audit the platform refuses, or too large to be sent, is removed.

4. installs a newer release when the platform names one: the agent builds the GitHub addresses
   itself, checks the signature of the release's `SHA256SUMS` with the release key built into the
   binary (as in [Releases](#releases)), then the checksum of the binary, and replaces itself. It never
   goes back to an older version; a failed update is tried again after 1 hour, 6 hours, then daily.

If the platform answers that the key is revoked (with a valid signature check on its side), the agent
removes itself. A plain refusal (clock, network, server error) changes nothing.

```bash
infra-audit-agent uninstall
```

stops the timer and removes the binary, the key, the settings, the outbox and the units. It works
without network; the platform is told when it answers.

### Written to a file

Build the binary (see [Development](#development)), copy it to the server, then:

```bash
install -d -m 700 /root/audit
cp agent-linux-amd64 /root/audit/agent
/root/audit/agent audit --out /root/audit/audit.json --deep
```

| Option | Meaning |
|---|---|
| `--out FILE` | File to write. It must not exist yet; it is created with mode 0600. |
| `--deep` | Adds the slower integrity checks (`dpkg -V`, scan of website files). |
| `--only a,b` | Runs only these collectors: `system`, `security`, `hardening`, `integrity`, `plesk`, `web`, `mail`, `database`, `backups`, `apps`, `exposure`, `wordpress`, `dns`, `ha`, `logs`, `software`. |

`agent version` prints the version. `agent run` takes `--platform`, the code in `AUDIT_CODE` (or `--code`, visible to
other local users in `ps`) and, for tests, `--keep` (the binary is not removed). The binary is removed
even when the enrollment fails: download it again with a new code.

| Exit code | Meaning |
|---|---|
| 0 | File written |
| 1 | File error |
| 2 | Usage error |
| 3 | Refused: personal data or a secret was found (paths printed, never values) |
| 4 | Stopped: the audit exceeded its time limit (no file is left) |
| 5 | `run`: enrollment refused or the platform could not be reached (nothing was audited) |
| 6 | `run`: the audit could not be sent (kept in `/root/infra-audit.json`) |

`agent tick` is the pass started by the timer of a permanent agent, `agent uninstall` removes it.

Run the audit while the websites have visitors: PHP workers are measured every 5 seconds during the
whole audit, and a site that never runs PHP during that time cannot be measured.

### Removing it

Copy `audit.json` away, then:

```bash
rm -r /root/audit
```

Nothing else of the agent remains on the server.

## Effect on the server

Measured on a 4-CPU test server with 5 websites and `--deep`: 2 to 3 minutes, 120 MB of memory,
19 % of the processors on average. The websites answered as fast as without the audit.

The tools the agent runs leave their usual traces, as when an administrator uses Plesk: Plesk, APT,
DNF and Imunify logs, Plesk and WP Toolkit caches, Plesk usage counters, and website and firewall logs
for the probes described below. The details are in
[docs/running-an-audit.md](docs/running-an-audit.md).

### Network

To check certificates, exposed files and response headers, the agent connects to each hosted website
on the address it is served from, on the server itself: about twenty GET requests per site, 2 KB read
at most, no redirect followed. A file counts as exposed only when its content is recognised, and that
content is never written. Fail2ban ignores the server's own addresses by default, so these requests
ban no one.

## Output

One JSON document, versioned by `schema_version`, with the inventory, the modules that ran, and one
section per collector. Each section has a status (`ok`, `unknown`, `not_applicable`) and its facts.
The inventory only holds fixed names chosen by the agent, plus the system name and version. Examples:

- mail logs are reduced to counters per hosted domain;
- for Laravel and Node.js applications, only the names and versions of public packages are listed;
  private packages are counted, never named;
- known vulnerabilities are not looked up by the agent: the platform compares the versions with its
  own copy of the public databases.

## Development

Everything runs in Docker; nothing is installed on the host.

```bash
./dev.sh test    # tests
./dev.sh vet     # go vet
./dev.sh fmt     # gofmt
./dev.sh build   # static binary in dist/agent-linux-amd64
```

`./security-check.sh` runs before every release: gofmt, go vet, tests with the race detector,
staticcheck, gosec, govulncheck against a local copy of the Go vulnerability database, and gitleaks.
Tool versions are pinned.

Test data in `testdata/` comes from a test server and is anonymised with `scripts/anonymize.py`.

## Releases

Each version is built by GitHub Actions and published with `SHA256SUMS`; its signature, made with an
Ed25519 key that never leaves the maintainer's machine, is in `signatures/vX.Y.Z/`. Public key: [docs/release-key.pub.pem](docs/release-key.pub.pem).
How to check a release: [docs/releases.md](docs/releases.md).

## Security

Please report vulnerabilities privately through GitHub (**Security › Report a vulnerability**), not in a
public issue.

## License

[Apache License 2.0](LICENSE).
