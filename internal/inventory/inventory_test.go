package inventory

import (
	"context"
	"io/fs"
	"testing"
	"testing/fstest"

	"agent/internal/runner"
)

func virt(out string, code int) runner.Runner {
	return runner.NewFake(map[string]runner.Result{"detect-virt": {Stdout: []byte(out + "\n"), ExitCode: code}})
}

func TestTakeAlmaLinuxWithPlesk(t *testing.T) {
	fsys := fstest.MapFS{
		"etc/os-release":            {Data: []byte("NAME=\"AlmaLinux\"\nVERSION_ID=\"8.10\"\nID=\"almalinux\"\nID_LIKE=\"rhel centos fedora\"\nPRETTY_NAME=\"AlmaLinux 8.10 (Cerulean Leopard)\"\n")},
		"usr/sbin/plesk":            {},
		"usr/bin/imunify-antivirus": {},
		"usr/bin/imunify360-agent":  {Mode: fs.ModeSymlink, Data: []byte("/usr/bin/imunify-antivirus")},
		"usr/bin/fail2ban-server":   {},
		"usr/sbin/mariadbd":         {},
		"usr/sbin/postfix":          {},
		"usr/sbin/httpd":            {},
		"usr/sbin/firewalld":        {},
		"usr/sbin/nft":              {},
		"sys/fs/selinux/enforce":    {Data: []byte("0")},
	}
	inv := Take(context.Background(), fsys, virt("kvm", 0))

	if inv.OS.Family != FamilyRHEL || inv.OS.ID != "almalinux" || inv.OS.Version != "8.10" || inv.OS.Name != "AlmaLinux 8.10 (Cerulean Leopard)" {
		t.Errorf("os = %+v", inv.OS)
	}
	if inv.Machine != (Machine{Kind: "virtual", Type: "kvm"}) {
		t.Errorf("machine = %+v", inv.Machine)
	}
	if !inv.Has("plesk") || !inv.Has("imunifyav") || !inv.Has("fail2ban") || !inv.Has("mariadb") || !inv.Has("apache") || inv.Has("docker") || inv.Has("imunify360") {
		t.Errorf("managers = %v, services = %v", inv.Managers, inv.Services)
	}
	if len(inv.Firewalls) != 2 || inv.MAC.SELinux != "permissive" || inv.MAC.AppArmor {
		t.Errorf("firewalls = %v, mac = %+v", inv.Firewalls, inv.MAC)
	}
}

func TestTakeUbuntuAndUnknowns(t *testing.T) {
	fsys := fstest.MapFS{
		"etc/os-release":               {Data: []byte("ID=ubuntu\nID_LIKE=debian\nVERSION_ID=\"24.04\"\nPRETTY_NAME=\"Ubuntu 24.04.1 LTS\"\n")},
		"usr/bin/dockerd":              {},
		"usr/bin/imunify360-agent":     {},
		"sys/kernel/security/apparmor": {Mode: 0o755 | 1<<31},
	}
	inv := Take(context.Background(), fsys, virt("none", 1))
	if inv.OS.Family != FamilyDebian || inv.Machine.Kind != "physical" || !inv.Has("docker") || !inv.MAC.AppArmor || inv.MAC.SELinux != "absent" || !inv.Has("imunify360") {
		t.Errorf("inventory = %+v", inv)
	}
	if got := Take(context.Background(), fstest.MapFS{}, nil); got.Machine.Kind != "unknown" || got.OS.Family != FamilyOther || got.Managers == nil {
		t.Errorf("empty = %+v", got)
	}
}

func TestMachine(t *testing.T) {
	cases := []struct {
		out  string
		code int
		want Machine
	}{
		{"lxc", 0, Machine{Kind: "container", Type: "lxc"}},
		{"vmware", 0, Machine{Kind: "virtual", Type: "vmware"}},
		{"none", 1, Machine{Kind: "physical"}},
		{"kvm", 2, Machine{Kind: "unknown"}},
		{"<script>", 0, Machine{Kind: "unknown"}},
		{"", 0, Machine{Kind: "unknown"}},
	}
	for _, c := range cases {
		if got := machine(context.Background(), virt(c.out, c.code)); got != c.want {
			t.Errorf("%q/%d: %+v", c.out, c.code, got)
		}
	}
	if got := machine(context.Background(), runner.NewFake(nil)); got.Kind != "unknown" {
		t.Errorf("missing command: %+v", got)
	}
}

func TestCloudLinuxIsAManagerAndNamesArePrintable(t *testing.T) {
	fsys := fstest.MapFS{"etc/os-release": {Data: []byte("ID=\"cloudlinux\"\nID_LIKE=\"rhel fedora centos\"\nPRETTY_NAME=\"Cloud\x1b[31mLinux\xe9 8\"\n")}}
	inv := Take(context.Background(), fsys, nil)
	if !inv.Has("cloudlinux") || inv.OS.Family != FamilyRHEL || inv.OS.Name != "Cloud[31mLinux 8" {
		t.Errorf("inventory = %+v", inv)
	}
}

func TestImunify360LinkTargetAndDebianVersion(t *testing.T) {
	fsys := fstest.MapFS{
		"usr/bin/imunify360-agent": {Mode: fs.ModeSymlink, Data: []byte("/opt/imunify360/venv/bin/imunify360-agent")},
		"etc/debian_version":       {Data: []byte("12.5")},
		"usr/local/psa/version":    {Data: []byte("18.0")},
	}
	inv := Take(context.Background(), fsys, nil)
	if !inv.Has("imunify360") || inv.OS.Family != FamilyDebian || inv.Has("plesk") {
		t.Errorf("inventory = %+v", inv)
	}
}
