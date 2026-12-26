# HostAudit Agent

**A read-only audit agent for Linux servers: VPS or dedicated, with or without a control panel.**

It looks at how a server is configured and maintained (system, security, websites, mail, databases,
backups) and writes the facts in one JSON document. It changes no setting and restarts no service.

The agent is one half of **HostAudit**, a service by
[BERREZOUG IT Consulting](https://berrezoug-itconsulting.dz). The other half is the platform, which scores the
facts, explains each problem and gives the steps to correct it. The code of the agent is public so that
anyone responsible for a server can read exactly what runs on it before allowing it.

## What it is for

1. **Audit** the server, once or on a schedule.
2. **Harden** its configuration, with sourced corrections written for that server.
3. **Update** the components it runs, starting with those that have known vulnerabilities.
4. **Follow** it over time, when the agent is installed permanently.

The agent does the audit and sends signs of life. The corrections are applied by a person.

It audits the server and what it hosts. It does not audit the network around it (routers, switches,
office workstations), and it is not a penetration test.

## Guarantees

- **Read-only.** No setting, package, account, scheduled task or website file is changed.
- **A fixed list of commands.** Only those of [`internal/runner/allowlist.go`](internal/runner/allowlist.go) can
  run: no shell, a time limit for each, low CPU and disk priority. The platform cannot add one.
- **No personal data, no secret.** Addresses, logins, mail subjects, passwords and keys are never written. A
  privacy filter checks every value before the document is saved.
- **One destination.** The document goes over HTTPS, signed, to the platform named on the command line. It can
  also stay in a file, with nothing sent.
- **Nothing hidden.** A one-shot audit removes the agent when it ends; only its progress log stays. A
  permanent agent leaves with one command. What could not be read is written as unknown, never as good.

The normal traces of the tools it runs, and the measured load, are described in
[docs/running-an-audit.md](docs/running-an-audit.md).

## What it checks today

| Area | Plesk | No control panel |
|---|---|---|
| System: updates, end of support, disks, memory, failed services | Yes | Yes |
| Security: SSH, firewall, Fail2ban, accounts, hardening, integrity | Yes | Yes |
| Installed packages, compared with public vulnerability lists | Yes | Yes |
| Websites: certificates and HTTPS (nginx, Apache) | Yes | Yes, with old TLS versions and automatic renewal |
| Settings of nginx and Apache: folder lists, status pages, folders served too widely | No | Yes |
| Program, account and service behind each open port | No | Yes |
| MariaDB and MySQL | Yes | Yes |
| Mail: SPF, DKIM, DMARC, open relay, queue, stolen mailboxes | Yes | Partly |
| DNS, high availability, error logs | Yes | Partly |
| Backups: schedule, age, remote copy | Yes | Partly |
| Exposed files and security headers | Yes | Yes |
| PHP and PHP-FPM settings | Yes | Yes |
| HAProxy, Varnish, Caddy, lighttpd, OpenLiteSpeed | No | Version only |
| WordPress, Laravel, Node.js | Yes | Planned |
| Docker | Number of containers | Number of containers |

When another control panel manages the server (cPanel, DirectAdmin, ISPConfig, HestiaCP, Zimbra), the parts it
configures its own way are left out.

The full list, section by section, is in [docs/reference.md](docs/reference.md).

## Roadmap

In this order; nothing below is available yet.

1. **Servers without a control panel**, the rest of the chain of a web application: Laravel, WordPress and other PHP applications;
   Docker, Traefik and Caddy; Node.js, Python and Java; PostgreSQL, Redis, MongoDB and Memcached; background jobs,
   administration tools and secrets left readable.
2. **Assisted corrections**: the agent shows what it would change, and does nothing without a "yes" typed on the
   server itself. It saves the previous state, checks the result and goes back if it fails. The permanent
   agent stays read-only.
3. **cPanel**.

## Requirements

- Linux on x86-64, run as `root`; systemd for the permanent agent.
- Checked on Debian 12 and 13, Ubuntu 24.04, AlmaLinux 8 and 9, Rocky Linux 9, and on Plesk Obsidian.
- Outbound HTTPS to github.com and to the platform. No port is opened.

## Usage

**With a platform.** It gives a one-line command with a code that works once:

```bash
curl -fsSL https://<platform>/install | AUDIT_CODE=XXXX-XXXX-XXXX-XXXX sh
```

The script downloads the published release, checks it, then starts the audit in the background. Depending on
the code, the agent then removes itself or stays to follow the server.

**Without a platform.** The document stays on the server:

```bash
./dev.sh build
install -d -m 700 /root/audit
cp dist/agent-linux-amd64 /root/audit/agent   # on the server
/root/audit/agent audit --out /root/audit/audit.json
```

**To remove a permanent agent**, even without network:

```bash
hostaudit-agent uninstall
```

Options, exit codes, files written by the permanent agent and the way it updates itself:
[docs/reference.md](docs/reference.md).

## Development

Everything runs in Docker; nothing is installed on the host.

```bash
./dev.sh test           # tests
./dev.sh vet            # go vet
./dev.sh fmt            # gofmt
./dev.sh build          # static binary in dist/agent-linux-amd64
./security-check.sh     # before every release: race detector, staticcheck, gosec, govulncheck, gitleaks
```

Test data comes from a test server and is anonymised.

## Releases and security

Each version is built by GitHub Actions and signed with a key that never leaves the maintainer's machine. How to
check one: [docs/releases.md](docs/releases.md).

Please report a vulnerability privately, through **Security › Report a vulnerability** on GitHub, never in a
public issue.

## How it is made

HostAudit is designed, directed and published by [lberrezoug](https://github.com/lberrezoug), and vibe coded with
Claude, the AI assistant of Anthropic. Every version is tested and goes through a security review before it is published.

## License

[Apache License 2.0](LICENSE).
