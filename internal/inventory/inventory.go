// Package inventory is the first, light step of an audit: what the machine
// is, which system family it runs, which software manages parts of it, and
// which services are present. It only looks at file names, a few small
// system files and one read-only command (systemd-detect-virt), so that the
// audit modules can be chosen from it. Values are fixed names chosen by the
// agent, never text copied from the server (except the system name and
// version, kept short and printable).
package inventory

import (
	"bufio"
	"context"
	"io"
	"io/fs"
	"path"
	"sort"
	"strings"

	"agent/internal/runner"
)

// Family of the operating system.
const (
	FamilyDebian = "debian" // Debian, Ubuntu
	FamilyRHEL   = "rhel"   // Red Hat Enterprise Linux, AlmaLinux, Rocky, CentOS, CloudLinux
	FamilyOther  = "other"
)

// Inventory is what the first step found.
type Inventory struct {
	Machine   Machine  `json:"machine"`
	OS        OS       `json:"os"`
	Managers  []string `json:"managers"`  // software that manages part of the server (see Managers)
	Services  []string `json:"services"`  // main services present (see Services)
	Firewalls []string `json:"firewalls"` // local firewall tools present (not whether they filter)
	MAC       MAC      `json:"mac"`       // mandatory access control
}

// Machine says whether the system runs on a virtual machine or a container.
type Machine struct {
	Kind string `json:"kind"` // "physical", "virtual", "container" or "unknown"
	Type string `json:"type"` // systemd-detect-virt name (kvm, vmware, lxc...), "" when unknown
}

// OS identifies the system from /etc/os-release.
type OS struct {
	ID      string `json:"id"`
	Version string `json:"version"`
	Name    string `json:"name"`
	Family  string `json:"family"`
}

// MAC reports SELinux and AppArmor.
type MAC struct {
	SELinux  string `json:"selinux"`  // "enforcing", "permissive", "absent"
	AppArmor bool   `json:"apparmor"` // the kernel module is loaded
}

// Has reports whether a manager or a service is in the inventory.
func (i Inventory) Has(name string) bool {
	for _, n := range i.Managers {
		if n == name {
			return true
		}
	}
	for _, n := range i.Services {
		if n == name {
			return true
		}
	}
	return false
}

// OtherPanel tells whether a control panel other than Plesk manages the server
// (Webmin edits the usual files: it hides nothing).
func (i Inventory) OtherPanel() bool {
	for _, n := range []string{"cpanel", "directadmin", "ispconfig", "hestiacp", "zimbra"} {
		if i.Has(n) {
			return true
		}
	}
	return false
}

// OtherPanelOn is OtherPanel read from the files alone.
func OtherPanelOn(fsys fs.FS) bool {
	return Inventory{Managers: present(fsys, managers)}.OtherPanel()
}

// probe is one name and the paths that show it is installed.
type probe struct {
	name  string
	paths []string
}

// Managers: software that manages part of the server itself, so that the
// audit never proposes a system change that would break it (EXP-19).
// Paths are those installed by each product; the ones marked A VERIFIER
// still have to be checked on a real installation.
var managers = []probe{
	{"plesk", []string{"usr/sbin/plesk"}},                          // the command the audit runs (a removed Plesk can leave /usr/local/psa)
	{"cpanel", []string{"usr/local/cpanel/version"}},               // A VERIFIER
	{"directadmin", []string{"usr/local/directadmin/directadmin"}}, // A VERIFIER
	{"webmin", []string{"etc/webmin/miniserv.conf"}},               // A VERIFIER
	{"ispconfig", []string{"usr/local/ispconfig/interface"}},       // A VERIFIER
	{"hestiacp", []string{"usr/local/hestia/bin"}},                 // A VERIFIER
	{"docker", []string{"usr/bin/dockerd"}},
	{"podman", []string{"usr/bin/podman"}},
	{"kubernetes", []string{"usr/local/bin/k3s", "usr/bin/kubelet"}}, // A VERIFIER
	{"kernelcare", []string{"usr/bin/kcarectl"}},
	{"imunifyav", []string{"usr/bin/imunify-antivirus"}},
	{"crowdsec", []string{"usr/bin/crowdsec"}},
	{"fail2ban", []string{"usr/bin/fail2ban-server"}},
	{"wazuh", []string{"var/ossec/bin/wazuh-control"}}, // A VERIFIER
	{"cloud-init", []string{"usr/bin/cloud-init"}},
	{"puppet", []string{"opt/puppetlabs/bin/puppet"}}, // A VERIFIER
	{"chef", []string{"opt/chef/bin/chef-client"}},    // A VERIFIER
	{"salt", []string{"usr/bin/salt-minion"}},         // A VERIFIER
	{"proxmox", []string{"usr/bin/pveversion"}},       // A VERIFIER
	{"zimbra", []string{"opt/zimbra/bin/zmcontrol"}},  // A VERIFIER
}

// Services: main services, by their program.
var services = []probe{
	{"mariadb", []string{"usr/sbin/mariadbd", "usr/sbin/mysqld", "usr/libexec/mariadbd", "usr/libexec/mysqld"}},
	{"postgresql", []string{"usr/lib/postgresql", "usr/bin/postgres"}},
	{"postfix", []string{"usr/sbin/postfix"}},
	{"dovecot", []string{"usr/sbin/dovecot"}},
	{"nginx", []string{"usr/sbin/nginx"}},
	{"apache", []string{"usr/sbin/apache2", "usr/sbin/httpd"}},
	{"named", []string{"usr/sbin/named"}},
	{"proftpd", []string{"usr/sbin/proftpd"}},
	{"sshd", []string{"usr/sbin/sshd"}},
}

// Local firewall tools present on the disk.
var firewalls = []probe{
	{"firewalld", []string{"usr/sbin/firewalld"}},
	{"nftables", []string{"usr/sbin/nft"}},
	{"iptables", []string{"usr/sbin/iptables"}},
	{"ufw", []string{"usr/sbin/ufw"}},
	{"csf", []string{"usr/sbin/csf"}}, // A VERIFIER
}

// Take reads the inventory. A missing file or command leaves the value
// "unknown" or out of the lists: the inventory never fails.
func Take(ctx context.Context, fsys fs.FS, run runner.Runner) Inventory {
	inv := Inventory{
		Machine:   machine(ctx, run),
		OS:        readOS(fsys),
		Managers:  present(fsys, managers),
		Services:  present(fsys, services),
		Firewalls: present(fsys, firewalls),
		MAC:       readMAC(fsys),
	}
	if inv.OS.Family == FamilyOther {
		if _, err := fs.Stat(fsys, "etc/debian_version"); err == nil {
			inv.OS.Family = FamilyDebian
		}
	}
	if imunify360(fsys) {
		inv.Managers = append(inv.Managers, "imunify360")
	}
	if inv.OS.ID == "cloudlinux" {
		inv.Managers = append(inv.Managers, "cloudlinux")
	}
	sort.Strings(inv.Managers)
	return inv
}

// imunify360 reports an Imunify360 command that is not the link ImunifyAV
// installs under the same name (seen on the lab).
func imunify360(fsys fs.FS) bool {
	info, err := fs.Lstat(fsys, "usr/bin/imunify360-agent")
	if err != nil {
		return false
	}
	if info.Mode()&fs.ModeSymlink == 0 {
		return true
	}
	target, err := fs.ReadLink(fsys, "usr/bin/imunify360-agent")
	return err == nil && path.Base(target) != "imunify-antivirus"
}

func present(fsys fs.FS, probes []probe) []string {
	out := []string{}
	for _, p := range probes {
		for _, path := range p.paths {
			if _, err := fs.Stat(fsys, path); err == nil {
				out = append(out, p.name)
				break
			}
		}
	}
	sort.Strings(out)
	return out
}

// machine asks systemd-detect-virt. It prints "none" and exits with 1 on a
// physical machine; with --container it only looks for containers.
func machine(ctx context.Context, run runner.Runner) Machine {
	if run == nil {
		return Machine{Kind: "unknown"}
	}
	res, err := run.Run(ctx, "detect-virt")
	if err != nil || res.Truncated {
		return Machine{Kind: "unknown"}
	}
	name := strings.TrimSpace(string(res.Stdout))
	switch {
	case name == "none":
		return Machine{Kind: "physical"}
	case res.ExitCode != 0 || !virtName(name):
		return Machine{Kind: "unknown"}
	case containerNames[name]:
		return Machine{Kind: "container", Type: name}
	default:
		return Machine{Kind: "virtual", Type: name}
	}
}

// containerNames are the container types systemd-detect-virt can print.
var containerNames = map[string]bool{"openvz": true, "lxc": true, "lxc-libvirt": true, "systemd-nspawn": true, "docker": true, "podman": true, "rkt": true, "wsl": true, "proot": true, "pouch": true}

// virtName accepts the short lowercase identifiers systemd-detect-virt prints.
func virtName(s string) bool {
	if s == "" || len(s) > 32 {
		return false
	}
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == '_') {
			return false
		}
	}
	return true
}

// readOS reads ID, ID_LIKE, VERSION_ID and PRETTY_NAME of /etc/os-release.
func readOS(fsys fs.FS) OS {
	os := OS{Family: FamilyOther}
	f, err := fsys.Open("etc/os-release")
	if err != nil {
		return os
	}
	defer f.Close()
	kv := map[string]string{}
	sc := bufio.NewScanner(io.LimitReader(f, 64<<10))
	for sc.Scan() {
		if k, v, ok := strings.Cut(sc.Text(), "="); ok {
			kv[k] = printable(strings.Trim(v, `"'`), 60)
		}
	}
	os.ID, os.Version, os.Name = strings.ToLower(kv["ID"]), kv["VERSION_ID"], kv["PRETTY_NAME"]
	words := strings.Fields(strings.ToLower(os.ID + " " + kv["ID_LIKE"]))
	for _, w := range words {
		switch w {
		case "debian", "ubuntu":
			os.Family = FamilyDebian
		case "rhel", "fedora", "centos":
			os.Family = FamilyRHEL
		}
		if os.Family != FamilyOther {
			break
		}
	}
	return os
}

func readMAC(fsys fs.FS) MAC {
	m := MAC{SELinux: "absent"}
	if b, err := fs.ReadFile(fsys, "sys/fs/selinux/enforce"); err == nil {
		m.SELinux = "permissive"
		if strings.TrimSpace(string(b)) == "1" {
			m.SELinux = "enforcing"
		}
	}
	if _, err := fs.Stat(fsys, "sys/kernel/security/apparmor"); err == nil {
		m.AppArmor = true
	}
	return m
}

// printable keeps printable ASCII and cuts the text to n bytes.
func printable(s string, n int) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r > 0x7e {
			return -1
		}
		return r
	}, s)
	if len(s) > n {
		s = s[:n]
	}
	return s
}
