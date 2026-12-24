package main

import (
	"bufio"
	"fmt"
	"io"
	"io/fs"
	"strings"
	"sync"
	"time"

	"agent/internal/collect"
	"agent/internal/inventory"
	"agent/internal/report"
)

// labels say, in plain words, what each collector reads.
var labels = map[string]string{
	"system":    "system, updates and resources",
	"security":  "access and protection settings",
	"integrity": "integrity of system files and websites",
	"hardening": "accounts, kernel settings and system protections",
	"plesk":     "Plesk panel and license",
	"web":       "websites, PHP and certificates",
	"mail":      "mail settings and mail logs (counters only)",
	"database":  "database settings",
	"backups":   "backup schedules and results",
	"apps":      "Laravel and Node.js applications",
	"exposure":  "what the Internet sees of the websites",
	"wordpress": "WordPress sites",
	"software":  "installed packages and their versions",
	"dns":       "DNS zones",
	"ha":        "high availability",
	"logs":      "error logs (counters only)",
}

// stepLog prints one line per step: the time, what is read, then how it
// ended. A long step may print details in between (Detail); its end is then
// printed on a line of its own.
type stepLog struct {
	mu    sync.Mutex
	w     io.Writer
	now   func() time.Time
	open  bool // a step line waits for its end
	label string
	step  string
}

// progress prints the steps on w with the local time of the server.
func progress(w io.Writer) *stepLog { return &stepLog{w: w, now: time.Now} }

// Step is collect.Deps.Progress.
func (l *stepLog) Step(step, total int, name string, done bool, status report.Status, took time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	label := labels[name]
	if label == "" {
		label = name
	}
	if !done {
		l.step, l.label = fmt.Sprintf("[%2d/%d]", step, total), label
		fmt.Fprintf(l.w, "%s %s Reading %s ... ", l.now().Format("15:04:05"), l.step, label)
		l.open = true
		return
	}
	if !l.open {
		fmt.Fprintf(l.w, "%s %s End of %s: ", l.now().Format("15:04:05"), l.step, label)
	}
	l.open = false
	switch status {
	case report.StatusOK:
		fmt.Fprintf(l.w, "done (%s)\n", took.Round(time.Second))
	case report.StatusNotApplicable:
		fmt.Fprintln(l.w, "not present on this server")
	default:
		fmt.Fprintln(l.w, "partly unreadable (reported as unknown)")
	}
}

// Detail is collect.Deps.Detail: a line of progress inside a long step.
func (l *stepLog) Detail(msg string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.open {
		fmt.Fprintln(l.w)
		l.open = false
	}
	fmt.Fprintf(l.w, "%s         %s\n", l.now().Format("15:04:05"), msg)
}

// announce says that nothing is changed, what the inventory found and which
// audit modules run. Every name printed is a fixed name chosen by the agent,
// except the system name, kept short and printable by the inventory.
func announce(w io.Writer, inv inventory.Inventory, mods []collect.Module, version string) {
	fmt.Fprintf(w, "BERREZOUG Infrastructure Audit Agent %s - read only: nothing is changed on this server.\n", version)
	name := inv.OS.Name
	if name == "" {
		name = "unknown system"
	}
	found := []string{name}
	switch inv.Machine.Kind {
	case "virtual":
		found = append(found, "virtual machine ("+inv.Machine.Type+")")
	case "container":
		found = append(found, "container ("+inv.Machine.Type+")")
	case "physical":
		found = append(found, "physical machine")
	}
	for _, m := range inv.Managers {
		found = append(found, displayName(m))
	}
	for _, s := range []string{"mariadb", "postfix"} {
		if inv.Has(s) {
			found = append(found, displayName(s))
		}
	}
	fmt.Fprintf(w, "Detected: %s\n", strings.Join(found, ", "))
	var run, skip []string
	for _, m := range mods {
		if ok, _ := m.Applies(inv); ok {
			run = append(run, m.Name)
		} else {
			skip = append(skip, m.Name)
		}
	}
	line := "Audit modules: " + strings.Join(run, ", ")
	if len(skip) > 0 {
		line += " (not needed here: " + strings.Join(skip, ", ") + ")"
	}
	fmt.Fprintln(w, line)
}

// displayName gives the usual spelling of an inventory name.
func displayName(n string) string {
	names := map[string]string{"plesk": "Plesk", "cpanel": "cPanel", "directadmin": "DirectAdmin", "webmin": "Webmin", "ispconfig": "ISPConfig",
		"hestiacp": "HestiaCP", "docker": "Docker", "podman": "Podman", "kubernetes": "Kubernetes", "kernelcare": "KernelCare",
		"imunify360": "Imunify360", "imunifyav": "ImunifyAV", "crowdsec": "CrowdSec", "fail2ban": "Fail2ban", "wazuh": "Wazuh",
		"cloud-init": "cloud-init", "puppet": "Puppet", "chef": "Chef", "salt": "Salt", "proxmox": "Proxmox", "zimbra": "Zimbra",
		"cloudlinux": "CloudLinux", "mariadb": "MariaDB/MySQL", "postfix": "Postfix"}
	if v, ok := names[n]; ok {
		return v
	}
	return n
}

// announceEnv is the announcement without an inventory (tests, --only of
// collectors given directly).
func announceEnv(w io.Writer, fsys fs.FS, env collect.Env, version string) {
	fmt.Fprintf(w, "BERREZOUG Infrastructure Audit Agent %s - read only: nothing is changed on this server.\n", version)
	found := []string{osName(fsys)}
	for _, x := range []struct {
		ok   bool
		name string
	}{{env.HasPlesk, "Plesk"}, {env.HasMariaDB, "MariaDB/MySQL"}, {env.HasPostfix, "Postfix"}} {
		if x.ok {
			found = append(found, x.name)
		}
	}
	fmt.Fprintf(w, "Detected: %s\n", strings.Join(found, ", "))
}

// osName reads PRETTY_NAME of os-release, kept to printable ASCII.
func osName(fsys fs.FS) string {
	f, err := fsys.Open("etc/os-release")
	if err != nil {
		return "unknown system"
	}
	defer f.Close()
	sc := bufio.NewScanner(io.LimitReader(f, 64<<10))
	for sc.Scan() {
		if v, ok := strings.CutPrefix(sc.Text(), "PRETTY_NAME="); ok {
			v = strings.Map(func(r rune) rune {
				if r < 0x20 || r > 0x7e {
					return -1
				}
				return r
			}, strings.Trim(v, `"'`))
			if len(v) > 60 {
				v = v[:60]
			}
			if v != "" {
				return v
			}
		}
	}
	return "unknown system"
}
