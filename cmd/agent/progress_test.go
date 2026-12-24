package main

import (
	"agent/internal/collectors"
	"agent/internal/inventory"
	"bytes"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"agent/internal/collect"
	"agent/internal/report"
)

func TestProgressSaysWhatIsReadAndHowItEnded(t *testing.T) {
	var b bytes.Buffer
	l := progress(&b)
	l.now = func() time.Time { return time.Date(2026, 12, 21, 14, 3, 5, 0, time.Local) }
	l.Step(1, 3, "mail", false, "", 0)
	l.Step(1, 3, "mail", true, report.StatusOK, 2*time.Second)
	l.Step(2, 3, "plesk", false, "", 0)
	l.Step(2, 3, "plesk", true, report.StatusNotApplicable, 0)
	l.Step(3, 3, "integrity", false, "", 0)
	l.Detail("websites: 1/2 read")
	l.Step(3, 3, "integrity", true, report.StatusOK, time.Hour+90*time.Second)
	want := "14:03:05 [ 1/3] Reading mail settings and mail logs (counters only) ... done (2s)\n" +
		"14:03:05 [ 2/3] Reading Plesk panel and license ... not present on this server\n" +
		"14:03:05 [ 3/3] Reading integrity of system files and websites ... \n" +
		"14:03:05         websites: 1/2 read\n" +
		"14:03:05 [ 3/3] End of integrity of system files and websites: done (1h1m30s)\n"
	if b.String() != want {
		t.Fatalf("got:\n%s", b.String())
	}
}

func TestAnnounceTellsReadOnlyAndWhatWasFound(t *testing.T) {
	var b bytes.Buffer
	fsys := fstest.MapFS{"etc/os-release": {Data: []byte("NAME=x\nPRETTY_NAME=\"AlmaLinux 9.5 (Teal Serval)\x1b[31m\"\n")}}
	announceEnv(&b, fsys, collect.Env{HasPlesk: true, HasPostfix: true}, "1.1.0")
	out := b.String()
	if !strings.Contains(out, "read only: nothing is changed") || !strings.Contains(out, "Detected: AlmaLinux 9.5 (Teal Serval)[31m, Plesk, Postfix") {
		t.Fatalf("got:\n%s", out)
	}
	b.Reset()
	announceEnv(&b, fstest.MapFS{}, collect.Env{}, "1.1.0")
	if !strings.Contains(b.String(), "Detected: unknown system") {
		t.Fatalf("got:\n%s", b.String())
	}
}

func TestAnnounceInventoryAndModules(t *testing.T) {
	var b strings.Builder
	inv := inventory.Inventory{OS: inventory.OS{Name: "AlmaLinux 8.10"}, Machine: inventory.Machine{Kind: "virtual", Type: "kvm"},
		Managers: []string{"imunifyav", "plesk"}, Services: []string{"mariadb", "postfix"}}
	announce(&b, inv, collectors.Modules(), "1.3.0")
	want := "Detected: AlmaLinux 8.10, virtual machine (kvm), ImunifyAV, Plesk, MariaDB/MySQL, Postfix\nAudit modules: system, software, plesk, backups, mail, database, services, sites\n"
	if !strings.Contains(b.String(), want) || !strings.Contains(b.String(), "read only") {
		t.Errorf("got %q", b.String())
	}
	b.Reset()
	announce(&b, inventory.Inventory{}, collectors.Modules(), "1.3.0")
	if !strings.Contains(b.String(), "Detected: unknown system\nAudit modules: system, software, backups, services (not needed here: plesk, mail, database, sites)") {
		t.Errorf("got %q", b.String())
	}
}
