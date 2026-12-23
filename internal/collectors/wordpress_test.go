package collectors

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
	"testing/fstest"

	"agent/internal/collect"
	"agent/internal/privacy"
	"agent/internal/report"
	"agent/internal/runner"
	"agent/internal/safefs"
)

func TestWordPressFromLab(t *testing.T) {
	d := labDeps(t)
	d.Deep = true
	f, err := WordPress{}.Collect(context.Background(), d)
	if err != nil {
		t.Fatal(err)
	}
	inst := f["instances"].([]any)
	if len(inst) != 1 {
		t.Fatalf("instances = %v", inst)
	}
	w := inst[0].(map[string]any)
	for k, v := range map[string]any{
		"domain": "lab-wp.test", "version": "6.4.15", "outdated": true, "risk_score": 3.0,
		"vulnerabilities_open": 3, "plugins_with_updates": 1, "themes_with_updates": 3,
		"measures_resolved": 8, "measures_unresolved": 11, "measures_inapplicable": 1,
		"infected": false,
	} {
		if w[k] != v {
			t.Errorf("%s = %v, want %v", k, w[k], v)
		}
	}
	status := map[string]any{}
	for _, it := range w["security_measures"].([]any) {
		e := it.(map[string]any)
		status[e["measure"].(string)] = e["status"]
	}
	if m := status; m["secureXmlRpc"] != "unresolved" || m["secureConfig"] != "resolved" {
		t.Errorf("measures = %v", m)
	}
	if _, ok := w["name"]; ok {
		t.Error("site title must not be exported")
	}
}

func TestPHPFilesInUploads(t *testing.T) {
	fsys := fstest.MapFS{
		"var/www/vhosts/a.test/httpdocs/wp-content/uploads/2026/x.php":  {},
		"var/www/vhosts/a.test/httpdocs/wp-content/uploads/2026/x.jpg":  {},
		"var/www/vhosts/a.test/httpdocs/wp-content/uploads/y.PHtml":     {},
		"var/www/vhosts/a.test/httpdocs/wp-content/plugins/z/index.php": {},
	}
	fsys["var/www/vhosts/a.test/httpdocs/wp-content/uploads/z.pht"] = &fstest.MapFile{}
	fsys["var/www/vhosts/a.test/httpdocs/wp-content/uploads/z.php5"] = &fstest.MapFile{}
	if n, unreadable, ok := phpInUploads(context.Background(), fsys, "/var/www/vhosts/a.test/httpdocs"); n != 4 || unreadable != 0 || !ok {
		t.Fatalf("got %d %d %v", n, unreadable, ok)
	}
}

func TestUploadsSymlinkIsNotFollowed(t *testing.T) {
	fsys := fstest.MapFS{
		"etc/evil.php": {},
		"var/www/vhosts/a.test/httpdocs/wp-content/uploads": {Data: []byte("/etc"), Mode: fs.ModeSymlink},
	}
	if _, _, ok := phpInUploads(context.Background(), fsys, "/var/www/vhosts/a.test/httpdocs"); ok {
		t.Fatal("a symlinked uploads directory must not be walked")
	}
}

func TestWordPressNotApplicableWithoutPlesk(t *testing.T) {
	if (WordPress{}).Applies(collect.Env{}) {
		t.Fatal("must not apply")
	}
}

func TestWordPressHostileStringsDoNotBlockTheReport(t *testing.T) {
	d := labDeps(t)
	d.Run = overrideRunner{base: d.Run, out: map[string]runner.Result{
		"wpt-list": {Stdout: []byte(`[{"id":1,"siteUrl":"https://10.0.0.9/blog-10.0.0.1/","version":"6.4.15x10.0.0.2","fullPath":""}]`)},
	}}
	f, err := WordPress{}.Collect(context.Background(), d)
	if err != nil {
		t.Fatal(err)
	}
	w := f["instances"].([]any)[0].(map[string]any)
	if w["path"] != hiddenText || w["domain"] != hiddenText {
		t.Errorf("path = %v, domain = %v, want %q", w["path"], w["domain"], hiddenText)
	}
	if v, ok := w["version"]; ok {
		t.Errorf("version = %v, want absent", v)
	}
	if bad := privacy.Check(report.Document{Sections: map[string]report.Section{"wordpress": {Facts: f}}}); len(bad) > 0 {
		t.Errorf("privacy check refuses %v", bad)
	}
}

func TestUnreadableUploadsDirectoryIsNotClean(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads every directory")
	}
	dir := t.TempDir()
	up := filepath.Join(dir, "var/www/vhosts/a.test/httpdocs/wp-content/uploads")
	if err := os.MkdirAll(filepath.Join(up, "locked"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(up, "locked"), 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(filepath.Join(up, "locked"), 0o700) })
	n, unreadable, ok := phpInUploads(context.Background(), safefs.NewRoot(dir), "/var/www/vhosts/a.test/httpdocs")
	if n != 0 || unreadable != 1 || !ok {
		t.Fatalf("got %d %d %v", n, unreadable, ok)
	}
	w := map[string]any{}
	addUploads(w, n, unreadable, ok)
	if _, found := w["php_in_uploads"]; found || w["uploads_unreadable"] != 1 {
		t.Errorf("facts %v", w)
	}
}

func TestWordPressSaysWhyTheMeasuresAreMissing(t *testing.T) {
	d := labDeps(t)
	d.Run = runner.NewFake(map[string]runner.Result{"wpt-list": {Stdout: []byte(`[]`)}, "wpt-props": {ExitCode: 1}})
	_, err := WordPress{}.Collect(context.Background(), d)
	var p *collect.PartialError
	if !errors.As(err, &p) || len(p.Notes) != 1 {
		t.Fatalf("err %v", err)
	}
}

func TestOpenVulnerabilities(t *testing.T) {
	for in, want := range map[string]any{
		`{"CVE-1":["WF-1","WF-2"],"WF-3":[]}`: 2, `{}`: 0, `[]`: 0, `null`: nil, `not json`: nil, `12`: nil,
	} {
		w := map[string]any{}
		addProps(w, map[string]string{"statisticsVulnerabilitiesActive": in})
		if got := w["vulnerabilities_open"]; got != want {
			t.Errorf("%s: %v, want %v", in, got, want)
		}
	}
	w := map[string]any{}
	addProps(w, map[string]string{"statisticsVulnerabilitiesCountFoundActive": "20"})
	if len(w) != 0 {
		t.Errorf("the counter of all those ever found must not be used: %v", w)
	}
}
