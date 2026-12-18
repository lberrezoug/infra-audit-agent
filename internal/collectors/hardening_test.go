package collectors

import (
	"context"
	"io/fs"
	"testing"
	"testing/fstest"

	"agent/internal/collect"
	"agent/internal/runner"
)

func TestHardening(t *testing.T) {
	fsys := fstest.MapFS{
		"etc/shadow":                         {Data: []byte("root:$6$x:19000:0:99999:7:::\nnopass::19000:0:99999:7:::\nlocked:!:19000::::::\nstar:*:19000::::::\n")},
		"etc/sudoers":                        {Data: []byte("root ALL=(ALL:ALL) ALL\n# x ALL=(ALL) NOPASSWD: ALL\n%admin ALL=(ALL) NOPASSWD:ALL # admins\n#1001 ALL=(ALL) \\\n  NOPASSWD: SETENV: ALL\nops ALL=(ALL) nopasswd: ALL\n")},
		"etc/sudoers.d/90-cloud-init-users":  {Data: []byte("ubuntu ALL=(ALL) NOPASSWD:ALL\n")},
		"etc/sudoers.d/README":               {Data: []byte("x ALL=(ALL) NOPASSWD: ALL\n")}, // counted: no dot in the name
		"etc/sudoers.d/old.bak":              {Data: []byte("y ALL=(ALL) NOPASSWD: ALL\n")}, // skipped by sudo: a dot
		"etc/sudoers.d/backup~":              {Data: []byte("z ALL=(ALL) NOPASSWD: ALL\n")},
		"etc/ld.so.preload":                  {Data: []byte("# comment\n/lib/x86_64-linux-gnu/libhide.so\n")},
		"proc/sys/net/ipv4/tcp_syncookies":   {Data: []byte("1\n")},
		"proc/sys/kernel/randomize_va_space": {Data: []byte("2\n")},
		"proc/1/mounts":                      {Data: []byte("tmpfs /tmp tmpfs rw,nosuid,nodev 0 0\ntmpfs /dev/shm tmpfs rw,nosuid,nodev,noexec 0 0\n")},
		"sys/fs/selinux/enforce":             {Data: []byte("1")},
		"proc/123/exe":                       {Mode: fs.ModeSymlink, Data: []byte("/tmp/.x/miner (deleted)")},
		"proc/124/exe":                       {Mode: fs.ModeSymlink, Data: []byte("/usr/sbin/nginx")},
		"proc/self":                          {Mode: fs.ModeSymlink, Data: []byte("124")},
		"tmp/kit":                            {Mode: 0o755 | fs.ModeSetuid},
		"tmp/plain":                          {Mode: 0o644},
		"var/log/journal/abc":                {Mode: fs.ModeDir},
	}
	d := collect.Deps{FS: fsys, Run: runner.NewFake(map[string]runner.Result{"unit-active auditd": {Stdout: []byte("active\n")}})}
	f, err := Hardening{}.Collect(context.Background(), d)
	if err != nil {
		t.Fatal(err)
	}
	if f["accounts_empty_password"] != 1 || f["sudo_nopasswd_all"] != 4 || f["ld_preload_entries"] != 1 || f["processes_from_tmp"] != 1 || f["suid_in_tmp"] != 1 {
		t.Errorf("counts = %v", f)
	}
	sc := f["sysctl"].(map[string]any)
	if sc["net.ipv4.tcp_syncookies"] != 1 || sc["kernel.randomize_va_space"] != 2 || len(sc) != 2 {
		t.Errorf("sysctl = %v", sc)
	}
	m := f["mounts"].(map[string]any)
	if m["tmp"].(map[string]any)["noexec"] != false || m["dev/shm"].(map[string]any)["noexec"] != true {
		t.Errorf("mounts = %v", m)
	}
	if f["mac"].(map[string]any)["selinux"] != "enforcing" || f["journal_persistent"] != true || f["auditd_active"] != true || f["rsyslog"] != false {
		t.Errorf("facts = %v", f)
	}
}

func TestHardeningWithoutShadowSaysSo(t *testing.T) {
	f, err := Hardening{}.Collect(context.Background(), collect.Deps{FS: fstest.MapFS{}, Run: runner.NewFake(nil)})
	if _, ok := f["accounts_empty_password"]; ok || err == nil {
		t.Errorf("facts = %v, err = %v", f, err)
	}
}

func TestWeakSSHAlgorithms(t *testing.T) {
	kv := map[string]string{"ciphers": "chacha20-poly1305@openssh.com,aes256-cbc", "macs": "hmac-sha2-256,hmac-sha1-etm@openssh.com,umac-64@openssh.com", "kexalgorithms": "curve25519-sha256,diffie-hellman-group14-sha1"}
	got := weakSSHAlgorithms(kv)
	if len(got) != 2 || got[0] != "aes256-cbc" || got[1] != "diffie-hellman-group14-sha1" {
		t.Errorf("weak = %v", got)
	}
}
