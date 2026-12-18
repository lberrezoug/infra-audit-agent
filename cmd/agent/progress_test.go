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
	p := progress(&b)
	p(1, 3, "mail", false, "", 0)
	p(1, 3, "mail", true, report.StatusOK, 2*time.Second)
	p(2, 3, "plesk", false, "", 0)
	p(2, 3, "plesk", true, report.StatusNotApplicable, 0)
	p(3, 3, "web", false, "", 0)
	p(3, 3, "web", true, report.StatusUnknown, 0)
	want := "[ 1/3] Reading mail settings and mail logs (counters only) ... done (2s)\n" +
		"[ 2/3] Reading Plesk panel and license ... not present on this server\n" +
		"[ 3/3] Reading websites, PHP and certificates ... partly unreadable (reported as unknown)\n"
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
	want := "Detected: AlmaLinux 8.10, virtual machine (kvm), ImunifyAV, Plesk, MariaDB/MySQL, Postfix\nAudit modules: system, plesk, mail, database, sites\n"
	if !strings.Contains(b.String(), want) || !strings.Contains(b.String(), "read only") {
		t.Errorf("got %q", b.String())
	}
	b.Reset()
	announce(&b, inventory.Inventory{}, collectors.Modules(), "1.3.0")
	if !strings.Contains(b.String(), "Detected: unknown system\nAudit modules: system (not needed here: plesk, mail, database, sites)") {
		t.Errorf("got %q", b.String())
	}
}
