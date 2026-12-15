package collectors

import (
	"context"
	"testing"

	"agent/internal/collect"
	"agent/internal/runner"
)

func TestPleskFromLab(t *testing.T) {
	f, err := Plesk{}.Collect(context.Background(), labDeps(t))
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range map[string]any{
		"version":         "18.0.82.6",
		"license_edition": "web admin se edition", "license_expires": "2026-12-21",
		"autoupdates": true, "autoupdates_third_party": true, "ssl_protocols": "TLSv1.2 TLSv1.3",
		"mfa_accounts_total": 1, "mfa_accounts_enabled": 0, "mfa_admins_without": 1,
	} {
		if f[k] != v {
			t.Errorf("%s = %v, want %v", k, f[k], v)
		}
	}
	if r := f["advisor_rating"].(map[string]any); r["relative"] != 62 || r["current"] != 2830 {
		t.Errorf("advisor_rating = %v", r)
	}
	items := f["advisor_items"].([]any)
	if len(items) < 20 || items[0].(map[string]any)["code"] != "Imunify360" {
		t.Errorf("advisor_items = %v", items)
	}
	if w := f["waf"].(map[string]any); w["engine"] != "on" || w["rule_set"] != "comodo_free" {
		t.Errorf("waf = %v", w)
	}
	exts := f["extensions"].([]any)
	if len(exts) < 10 {
		t.Errorf("extensions = %v", exts)
	}
	rep := f["repair_checks"].([]any)
	if len(rep) != 4 || rep[0].(map[string]any)["errors"] != 0 {
		t.Errorf("repair_checks = %v", rep)
	}
	if _, ok := f["autoupdates_email_notification"]; ok {
		t.Error("e-mail setting must not be exported")
	}
}

func TestPleskNotApplicableWithoutPlesk(t *testing.T) {
	if (Plesk{}).Applies(collect.Env{}) {
		t.Fatal("must not apply without Plesk")
	}
}

func TestParsePleskVersionUnexpected(t *testing.T) {
	if _, err := parsePleskVersion([]byte("Plesk is not installed")); err == nil {
		t.Fatal("want error")
	}
}

func TestRepairCheckNotReadIsListedWithoutErrors(t *testing.T) {
	checks := repairChecks(context.Background(), collect.Deps{Run: runner.NewFake(map[string]runner.Result{
		"repair-db":       {Stdout: []byte("Error messages: 0; Warnings: 1; Errors resolved: 0\n")},
		"repair-fs":       {Stdout: []byte("Error messages: 2; Warnings: 0; Errors resolved: 0\n"), ExitCode: 1},
		"repair-sysusers": {Stdout: []byte("something else\n"), ExitCode: 1},
	})})
	if len(checks) != 4 {
		t.Fatalf("every aspect must be listed: %v", checks)
	}
	want := []any{0, 2, nil, nil} // ftp: the command could not run
	for i, w := range want {
		if got := checks[i].(map[string]any)["errors"]; got != w {
			t.Errorf("%v: errors = %v, want %v", checks[i], got, w)
		}
	}
}
