package collectors

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"strings"
	"syscall"
	"testing"
	"testing/fstest"
	"time"

	"agent/internal/collect"
	"agent/internal/runner"
)

func TestSetUserIDFilesAreSaidEvenInAFolderTooLarge(t *testing.T) {
	m := fstest.MapFS{"tmp/a": {Mode: 0o755 | fs.ModeSetuid}}
	for i := range 20001 {
		m[fmt.Sprintf("tmp/z%d", i)] = &fstest.MapFile{}
	}
	if n, whole := suidInTmp(context.Background(), m); n != 1 || whole {
		t.Fatalf("%d %v", n, whole)
	}
	delete(m, "tmp/a")
	f, err := Hardening{}.Collect(context.Background(), collect.Deps{FS: m, Run: runner.NewFake(nil)})
	var p *collect.PartialError
	if _, ok := f["suid_in_tmp"]; ok || !errors.As(err, &p) || !strings.Contains(fmt.Sprint(p.Notes), "temporary folders") {
		t.Fatalf("suid_in_tmp = %v, err %v", f["suid_in_tmp"], err)
	}
}

func TestOnlyTheRealRenewalJobIsExcused(t *testing.T) {
	for line, want := range map[string]bool{
		`0 3 * * * "/root/.acme.sh"/acme.sh --cron --home "/root/.acme.sh" > /dev/null`: false,
		`0 3 * * * /home/bob/.acme.sh/acme.sh --cron`:                                   false,
		`0 3 * * * root /root/.acme.sh/acme.sh --cron`:                                  false,
		`* * * * * /tmp/x/.acme.sh/acme.sh --cron`:                                      true,
		`* * * * * /tmp/evil;/root/.acme.sh/acme.sh --cron`:                             true,
		`* * * * * /dev/shm/.acme.sh/acme.sh --cron`:                                    true,
		`* * * * * /root/.acme.sh/acme.sh --cron; /tmp/evil`:                            true,
		`* * * * * /home/bob/x/.acme.sh/acme.sh --cron`:                                 true,
	} {
		if got := suspiciousCron(line); got != want {
			t.Errorf("%s: %v, want %v", line, got, want)
		}
	}
}

func TestAProgramOfACustomerIsNotAMailFilter(t *testing.T) {
	m := fstest.MapFS{}
	add := func(pid, name string, uid uint32) {
		m["proc/"+pid] = &fstest.MapFile{Mode: fs.ModeDir | 0o555, Sys: &syscall.Stat_t{Uid: uid}}
		m["proc/"+pid+"/comm"] = &fstest.MapFile{Data: []byte(name + "\n")}
		exe := map[string]string{"clamd": "/usr/bin/su", "spamd": "/usr/bin/perl"}[name]
		m["proc/"+pid+"/exe"] = &fstest.MapFile{Mode: fs.ModeSymlink, Data: []byte(exe)}
	}
	add("3", "clamd", 0) // "su" started under this name
	add("1", "clamd", 10001)
	add("2", "spamd", 30)
	av, spam, ok := mailScanners(m)
	if !ok || len(av) != 0 || fmt.Sprint(spam) != "[spamassassin]" {
		t.Fatalf("%v %v %v", av, spam, ok)
	}
}

func TestOnlyAFileOfRootIsALog(t *testing.T) {
	const file = "var/www/vhosts/shop.example/logs/access_log"
	list := []byte(`{"items": [{"status": "found", "file": "/` + file + `", "type": "SMW-1"}]}`)
	for name, c := range map[string]struct {
		file *fstest.MapFile
		logs int
	}{
		"written by root":     {&fstest.MapFile{Mode: 0o644, Sys: &syscall.Stat_t{Uid: 0}}, 1},
		"left by the site":    {&fstest.MapFile{Mode: 0o644, Sys: &syscall.Stat_t{Uid: 10001}}, 0},
		"writable by anybody": {&fstest.MapFile{Mode: 0o666, Sys: &syscall.Stat_t{Uid: 0}}, 0},
		"a link":              {&fstest.MapFile{Mode: fs.ModeSymlink, Data: []byte("x"), Sys: &syscall.Stat_t{Uid: 0}}, 0},
	} {
		if _, logs := malwareDetails(fstest.MapFS{file: c.file}, list); logs != c.logs {
			t.Errorf("%s: %d logs, want %d", name, logs, c.logs)
		}
	}
	// The site replaced its folder by a link to one where root wrote a file of the same name.
	m := fstest.MapFS{"var/www/vhosts/shop.example/logs": {Mode: fs.ModeSymlink, Data: []byte("../../../log/x")}, "var/log/x/access_log": {Mode: 0o644, Sys: &syscall.Stat_t{}}}
	if _, logs := malwareDetails(m, list); logs != 0 {
		t.Error("a folder replaced by a link is followed")
	}
}

func TestAnAddressCannotForgeAnError(t *testing.T) {
	const at = "2026/12/25 10:00:00 [error] 8#8: *20 "
	kinds := func(line string) string {
		s := &logScan{rows: map[logKey]*logCount{}}
		s.add(line, "", time.Now(), webKinds)
		for k := range s.rows {
			return k.kind
		}
		return ""
	}
	for line, want := range map[string]string{
		at + `open() "/var/www/x/PHP message: PHP Fatal error: x" failed (36: File name too long), client: 1.2.3.4`:                               "",
		at + `open() "/var/www/x/No space left on device" failed (36: File name too long)`:                                                        "",
		at + `open() "/x" failed (28: No space left on device)" failed (2: No such file or directory)`:                                            "",
		at + `open() "/x" failed (2: No such file or directory), client: 1.2.3.4, request: "GET / failed (28: No space left on device) HTTP/1.1"`: "",
		at + `open() "/x, client: No space left on device" failed (2: No such file or directory), client: 1.2.3.4`:                                "missing_file",
		at + `open() "/var/www/x/a.html" failed (28: No space left on device), client: 1.2.3.4`:                                                   "disk_full",
		at + `open() "/var/www/x/a.png" failed (2: No such file or directory)`:                                                                    "missing_file",
		at + `directory index of "/var/www/PHP message: PHP Fatal error: x/" is forbidden`:                                                        "",
		at + `"/var/www/PHP message: PHP Fatal error: x/index.html" is not found (20: Not a directory)`:                                           "",
		"[Fri Dec 25 10:00:00.1 2026] [core:error] [pid 1] (36)File name too long: AH00036: access to /PHP message: PHP Fatal error: failed":      "",
		at + `FastCGI sent in stderr: "PHP message: PHP Fatal error:  Uncaught Error: x" while reading response header from upstream`:             "php_fatal",
		at + `pwritev() "/var/lib/nginx/body/1" failed (28: No space left on device)`:                                                             "disk_full",
	} {
		if got := kinds(line); got != want {
			t.Errorf("%s: %q, want %q", line, got, want)
		}
	}
}

func TestAnUploadsFolderNotSearchedIsSaid(t *testing.T) {
	root := "var/www/vhosts/a.test/httpdocs"
	linked := fstest.MapFS{root + "/wp-content/uploads": {Mode: fs.ModeSymlink, Data: []byte("/elsewhere")}}
	if uploadsMissing(linked, "/"+root) || !uploadsMissing(fstest.MapFS{root + "/x": {}}, "/"+root) {
		t.Fatal("a link is not a missing folder")
	}
	w := map[string]any{}
	addUploads(w, 0, 0, false)
	if w["uploads_unreadable"] != 1 || w["php_in_uploads"] != nil {
		t.Errorf("%v", w)
	}
	w = map[string]any{}
	addUploads(w, 3, 1, false) // found before the search was cut: certain
	if w["php_in_uploads"] != 3 {
		t.Errorf("%v", w)
	}
}
