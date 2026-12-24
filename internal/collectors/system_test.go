package collectors

import (
	"context"
	"testing"
	"testing/fstest"

	"agent/internal/privacy"
)

func TestSystemFromLab(t *testing.T) {
	f, err := System{}.Collect(context.Background(), labDeps(t))
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]any{
		"os_id": "ubuntu", "os_version": "24.04", "kernel_running": "6.8.0-48-generic",
		"kernel_latest_installed": "6.8.0-155-generic", "reboot_required": true, "cpus": 4,
		"mem_total_mb": 7941, "mem_used_mb": 1295, "swap_total_mb": 0, "ntp_synced": true, "auto_updates_enabled": true,
		"updates_total": 0,
	}
	for k, v := range want {
		if f[k] != v {
			t.Errorf("%s = %v, want %v", k, f[k], v)
		}
	}
	if units, _ := f["failed_units"].([]any); len(units) != 0 {
		t.Errorf("failed_units = %v", units)
	}
	disks := f["disks"].([]any)
	if len(disks) != 3 || disks[0].(map[string]any)["mount"] != "/" || disks[0].(map[string]any)["used_pct"] != 14 || disks[0].(map[string]any)["inodes_used_pct"] != 4 {
		t.Errorf("disks = %v", disks)
	}
}

func TestParseAptSimulation(t *testing.T) {
	total, byOrigin, security := parseAptSimulation(lab(t, "apt-simulate-pending"))
	if total != 1 || security != 1 || byOrigin["Ubuntu"] != 1 {
		t.Fatalf("total=%d security=%d origins=%v", total, security, byOrigin)
	}
}

func TestParseFailedUnits(t *testing.T) {
	got := parseFailedUnits([]byte("nginx.service loaded failed failed A high performance web server\nfoo.timer loaded failed failed x\n"))
	if len(got) != 2 || got[0] != "nginx.service" {
		t.Fatalf("got %v", got)
	}
}

func TestFailedUnitsOfAUserAreNotAnAddress(t *testing.T) {
	got := parseFailedUnits([]byte("user@1000.service loaded failed failed x\nbackup@site.example.service loaded failed failed x\n"))
	if len(got) != 2 || got[0] != "user@.service" || got[1] != "backup@.service" || privacy.Leaks("failed_units", got[0]) {
		t.Fatalf("got %v", got)
	}
}

func TestLatestKernel(t *testing.T) {
	if got := latestKernel([]string{"vmlinuz-6.8.0-9-generic", "vmlinuz-6.8.0-48-generic", "vmlinuz.old"}); got != "6.8.0-48-generic" {
		t.Fatalf("got %q", got)
	}
}

func TestSystemUnexpectedOutputIsError(t *testing.T) {
	if _, err := parseOSRelease([]byte("garbage")); err == nil {
		t.Fatal("want error")
	}
}

func TestCPUsComeFromProcCPUInfo(t *testing.T) {
	d := labDeps(t)
	m := d.FS.(fstest.MapFS)
	m["nproc"] = &fstest.MapFile{Data: []byte("8\n")}
	m["proc/cpuinfo"] = &fstest.MapFile{Data: []byte("processor\t: 0\nmodel name\t: x\n\nprocessor\t: 1\nmodel name\t: x\n")}
	f, err := System{}.Collect(context.Background(), d)
	if err != nil || f["cpus"] != 2 {
		t.Fatalf("cpus = %v, err %v", f["cpus"], err)
	}
}
