package collectors

import (
	"context"
	"io/fs"
	"testing"
	"testing/fstest"
	"time"

	"agent/internal/collect"
	"agent/internal/runner"
)

// Outputs seen on AlmaLinux 8 (container, 2026-12-18).
const (
	almaSecurity = `ALSA-2026:102194 Moderate/Sec.  curl-7.61.1-34.el8_10.21.x86_64
ALSA-2026:113918 Important/Sec. dbus-1:1.12.8-29.el8_10.x86_64
ALSA-2026:113918 Important/Sec. dbus-common-1:1.12.8-29.el8_10.noarch
ALSA-2026:100671 Important/Sec. expat-2.5.0-10.el8_10.x86_64
ALSA-2026:114262 Important/Sec. expat-2.5.0-12.el8_10.x86_64
`
	almaCheckUpdate = `
curl.x86_64                             7.61.1-34.el8_10.21               baseos
dbus.x86_64                             1:1.12.8-29.el8_10                baseos
dbus-common.noarch                      1:1.12.8-29.el8_10                baseos
expat.x86_64                            2.5.0-12.el8_10                   baseos
Obsoleting Packages
grub2-tools.x86_64                      1:2.02-158.el8_10                 baseos
    grub2-tools.x86_64                  1:2.02-156.el8_10                 @System
`
	almaRpmVerify = `S.5....T.    /etc/dnf/vars/infra
.M.......    /
missing     /boot
.M.......  c /etc/machine-id
......G..  g /var/run/utmp
S.5....T.    /usr/bin/which
S.5....T.  c /etc/ssh/sshd_config
`
)

func TestDnfCounts(t *testing.T) {
	if n := countDnfSecurity([]byte(almaSecurity)); n != 4 {
		t.Errorf("security packages = %d, want 4 (expat once)", n)
	}
	if n := countDnfUpdates([]byte(almaCheckUpdate)); n != 4 {
		t.Errorf("updates = %d, want 4", n)
	}
	wrapped := "\nplesk-php83-a-very-long-extension-name.x86_64\n                                        8.3.14-1.el8              plesk-php\ncurl.x86_64   7.61.1-34.el8_10.21   baseos\n"
	if n := countDnfUpdates([]byte(wrapped)); n != 2 {
		t.Errorf("wrapped updates = %d, want 2", n)
	}
}

func rhelDeps(t *testing.T, out map[string]runner.Result, files fstest.MapFS) collect.Deps {
	t.Helper()
	base := fstest.MapFS{
		"etc/os-release": {Data: []byte("ID=\"almalinux\"\nID_LIKE=\"rhel centos fedora\"\nVERSION_ID=\"8.10\"\n")},
		"usr/bin/dnf":    {},
		"var/cache/dnf/baseos-a4ba83fa826b3b88/repodata/repomd.xml": {ModTime: time.Now().Add(-5 * time.Hour)},
		"usr/bin/rpm": {},
	}
	for k, v := range files {
		base[k] = v
	}
	return collect.Deps{Run: runner.NewFake(out), FS: base}
}

func TestSystemOnAlmaLinux(t *testing.T) {
	d := rhelDeps(t, map[string]runner.Result{
		"dnf-check-update": {Stdout: []byte(almaCheckUpdate), ExitCode: 100},
		"dnf-security":     {Stdout: []byte(almaSecurity)},
		"needs-restarting": {Stdout: []byte("Core libraries or services have been updated since boot-up:\n  * kernel\n\nReboot is required to fully utilize these updates.\n"), ExitCode: 1},
		"unit-enabled dnf-automatic-install.timer": {Stdout: []byte("disabled\n"), ExitCode: 1},
		"unit-enabled dnf-automatic.timer":         {Stdout: []byte("enabled\n")},
	}, fstest.MapFS{"etc/dnf/automatic.conf": {Data: []byte("[commands]\nupgrade_type = security\napply_updates = yes\n")}})
	f, _ := System{}.Collect(context.Background(), d)
	if f["updates_total"] != 4 || f["updates_security"] != 4 || f["reboot_required"] != true || f["auto_updates_enabled"] != true {
		t.Errorf("facts = %v", f)
	}

	// No cache: dnf -C fails; nothing is guessed.
	d = rhelDeps(t, map[string]runner.Result{
		"dnf-check-update": {Stdout: []byte("Error: Cache-only enabled but no cache for 'baseos'\n"), ExitCode: 1},
		"dnf-security":     {Stdout: []byte("Error: Cache-only enabled but no cache for 'baseos'\n"), ExitCode: 1},
		"needs-restarting": {Stdout: []byte("No core libraries or services have been updated since boot-up.\nReboot should not be necessary.\n")},
	}, nil)
	f, _ = System{}.Collect(context.Background(), d)
	_, total := f["updates_total"]
	_, sec := f["updates_security"]
	_, auto := f["auto_updates_enabled"]
	if total || sec || auto || f["reboot_required"] != false {
		t.Errorf("facts without cache = %v", f)
	}
}

func TestRpmVerifyUsesTheDpkgFormat(t *testing.T) {
	f := parseDpkgVerify(fstest.MapFS{}, []byte(almaRpmVerify), nil)
	if f["altered_system"] != 1 || f["altered_other"] != 1 || f["conffiles_changed"] != 1 || f["missing"] != 1 {
		t.Errorf("rpm -Va = %v", f)
	}
	d := rhelDeps(t, map[string]runner.Result{"rpm-verify": {Stdout: []byte(almaRpmVerify), ExitCode: 1}}, nil)
	if got := packageFacts(context.Background(), d); got["status"] != "ok" || got["altered_system"] != 1 {
		t.Errorf("packageFacts = %v", got)
	}
}

func TestFirewalldAndApacheOnRedHat(t *testing.T) {
	fsys := fstest.MapFS{"etc/httpd/conf.modules.d/00-mpm.conf": {Data: []byte("#LoadModule mpm_prefork_module modules/mod_mpm_prefork.so\nLoadModule mpm_event_module modules/mod_mpm_event.so\n")}}
	if m := apacheMPM(fsys); m == nil || m["mpm"] != "event" {
		t.Errorf("mpm = %v", m)
	}
	d := labDeps(t)
	lab := d.Run
	d.FS = overlay{d.FS, fstest.MapFS{"usr/sbin/firewalld": {}}}
	d.Run = runnerFunc(func(ctx context.Context, id string, args ...string) (runner.Result, error) {
		if id == "unit-active" {
			return runner.Result{Stdout: []byte("active\n")}, nil
		}
		return lab.Run(ctx, id, args...)
	})
	f, _ := Security{}.Collect(context.Background(), d)
	if f["firewalld_active"] != true {
		t.Errorf("firewalld_active = %v", f["firewalld_active"])
	}
}

// overlay answers from extra first, then from base.
type overlay struct {
	base  fs.FS
	extra fstest.MapFS
}

func (o overlay) Open(name string) (fs.File, error) {
	if f, err := o.extra.Open(name); err == nil {
		return f, nil
	}
	return o.base.Open(name)
}

func TestOldDnfCacheLeavesUpdatesUnknown(t *testing.T) {
	d := rhelDeps(t, map[string]runner.Result{
		"dnf-check-update": {ExitCode: 0},
		"dnf-security":     {},
	}, fstest.MapFS{"var/cache/dnf/baseos-a4ba83fa826b3b88/repodata/repomd.xml": {ModTime: time.Now().Add(-10 * 24 * time.Hour)}})
	f, _ := System{}.Collect(context.Background(), d)
	_, total := f["updates_total"]
	if total || f["updates_cache_age_h"] == nil || f["updates_cache_age_h"].(int) < 239 {
		t.Errorf("facts = %v", f)
	}
}

func TestFirewalldZone(t *testing.T) {
	d := labDeps(t)
	lab := d.Run
	d.FS = overlay{d.FS, fstest.MapFS{"usr/sbin/firewalld": {}, "etc/firewalld/firewalld.conf": {Data: []byte("# comment\nDefaultZone=public\n")}}}
	d.Run = runnerFunc(func(ctx context.Context, id string, args ...string) (runner.Result, error) {
		if id == "unit-active" {
			return runner.Result{Stdout: []byte("inactive\n"), ExitCode: 3}, nil
		}
		return lab.Run(ctx, id, args...)
	})
	f, _ := Security{}.Collect(context.Background(), d)
	if f["firewalld_active"] != false || f["firewalld_zone"] != "public" {
		t.Errorf("firewalld = %v %v", f["firewalld_active"], f["firewalld_zone"])
	}
}
