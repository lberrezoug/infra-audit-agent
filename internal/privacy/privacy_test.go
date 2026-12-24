package privacy

import (
	"encoding/json"
	"strings"
	"testing"

	"agent/internal/report"
)

func doc(facts map[string]any) report.Document {
	return report.Document{Sections: map[string]report.Section{"s": {Status: report.StatusOK, Facts: facts}}}
}

func TestTruncateIPv4(t *testing.T) {
	if got := TruncateIP("203.0.113.77"); got != "203.0.113.0/24" {
		t.Fatalf("got %q", got)
	}
}

func TestTruncateIPv6(t *testing.T) {
	if got := TruncateIP("2001:db8:abcd:12::1"); got != "2001:db8:abcd::/48" {
		t.Fatalf("got %q", got)
	}
}

func TestTruncateInvalidIsEmpty(t *testing.T) {
	if got := TruncateIP("nope"); got != "" {
		t.Fatalf("got %q", got)
	}
}

func TestCheckFindsEmailInNestedList(t *testing.T) {
	got := Check(doc(map[string]any{"items": []any{map[string]any{"note": "contact a.b@example.com now"}}}))
	if len(got) != 1 || got[0] != "sections.s.facts.items[0].note" {
		t.Fatalf("got %v", got)
	}
}

func TestCheckFindsFullIPAddress(t *testing.T) {
	got := Check(doc(map[string]any{"peer": "198.51.100.23", "net": "198.51.100.0/24"}))
	if len(got) != 1 || got[0] != "sections.s.facts.peer" {
		t.Fatalf("got %v", got)
	}
}

func TestCheckAllowsVersionNumbers(t *testing.T) {
	if got := Check(doc(map[string]any{"version": "18.0.82.5", "extensions": []any{map[string]any{"version": "1.2.3.4"}}})); len(got) != 0 {
		t.Fatalf("got %v", got)
	}
}

func TestCheckFindsPrivateKey(t *testing.T) {
	if got := Check(doc(map[string]any{"x": "-----BEGIN OPENSSH PRIVATE KEY-----"})); len(got) != 1 {
		t.Fatalf("got %v", got)
	}
}

func TestCheckFindsSecretLikeKey(t *testing.T) {
	for _, k := range []string{"db_password", "api_token", "client_secret", "license_key_id", "passwd"} {
		if got := Check(doc(map[string]any{k: "x"})); len(got) != 1 {
			t.Errorf("%s: got %v", k, got)
		}
	}
}

func TestCheckAcceptsDomainsAndCounts(t *testing.T) {
	if got := Check(doc(map[string]any{"domain": "lab-wp.test", "root_keys_count": 1, "listening": []any{"0.0.0.0:443"}})); len(got) != 0 {
		t.Fatalf("got %v", got)
	}
}

func TestCheckAllowsSecretLikeKeysWithCountsOrFlags(t *testing.T) {
	got := Check(doc(map[string]any{"password_auth": true, "users_without_password": 1, "ssh_password_logins_24h": 0, "nested": map[string]any{"token_count": 2}}))
	if len(got) != 0 {
		t.Fatalf("got %v", got)
	}
}

func TestCheckScansMapKeys(t *testing.T) {
	got := Check(doc(map[string]any{"causes": map[string]any{"rejected for jean@client.fr": 1}}))
	if len(got) != 1 {
		t.Fatalf("got %v", got)
	}
}

func TestCheckFindsAddressForms(t *testing.T) {
	for _, v := range []string{"203.0.113.7/32", "203.0.113.7/24", "ip_203.0.113.7", "host ip-203-0-113-7.example.net", "::abcd:1:2", "2001:db8::7/128"} {
		if got := Check(doc(map[string]any{"x": v})); len(got) != 1 {
			t.Errorf("%q not flagged", v)
		}
	}
	for _, v := range []string{"203.0.113.0/24", "2001:db8:abcd::/48", "0.0.0.0", "127.0.0.1:3306", "TLSv1.2 TLSv1.3", "15:02:09"} {
		if got := Check(doc(map[string]any{"x": v})); len(got) != 0 {
			t.Errorf("%q flagged", v)
		}
	}
}

func TestVersionKeyOnlyExemptsVersionStrings(t *testing.T) {
	if got := Check(doc(map[string]any{"imunify_version": "8.12.1 from 203.0.113.7"})); len(got) != 1 {
		t.Fatalf("got %v", got)
	}
}

func TestLeaks(t *testing.T) {
	tests := []struct {
		name, key, value string
		want             bool
	}{
		{"plain word", "name", "lodash", false},
		{"dotted address", "name", "10.0.0.1", true},
		{"address inside a path", "path", "var/www/vhosts/1.2.3.4/app", true},
		{"dashed address", "path", "host-10-0-0-1", true},
		{"e-mail", "path", "a@example.com", true},
		{"version under a version key", "version", "18.0.82.5", false},
		{"version under another key", "name", "18.0.82.5", true},
		{"text under a secret key", "api_key", "x", true},
		{"empty text under a secret key", "api_key", "", false},
		{"loopback", "name", "127.0.0.1", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := Leaks(tt.key, tt.value); got != tt.want {
				t.Errorf("Leaks(%q, %q) = %v, want %v", tt.key, tt.value, got, tt.want)
			}
		})
	}
}

func TestLeaksAgreesWithCheck(t *testing.T) {
	for _, v := range []string{"10.0.0.1", "lodash", "a@example.com", "2001:db8::1", "18.0.82.5"} {
		for _, k := range []string{"name", "version", "password"} {
			flagged := len(Check(doc(map[string]any{k: v}))) > 0
			if Leaks(k, v) != flagged {
				t.Errorf("Leaks(%q, %q) = %v, Check flags %v", k, v, !flagged, flagged)
			}
		}
	}
}

func TestMaskHostsHidesAddressesInsideHostNames(t *testing.T) {
	// Plesk gives every new server a name such as "x.41-223-236-18.plesk.page".
	d, err := MaskHosts(doc(map[string]any{
		"sites": []any{
			map[string]any{"domain": "shop.41-223-236-18.plesk.page", "www_root": "41-223-236-19.example.dz/httpdocs"},
			map[string]any{"domain": "1.2.3.4.example.com", "count": int64(9007199254740993)},
		},
		"names":   []string{"a.10-0-0-1.example.com", "plain.example.com"},
		"version": "18.0.82.5-ubuntu",
	}))
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(d)
	for _, want := range []string{`"shop.x-x-x-x.plesk.page"`, `"x-x-x-x.example.dz/httpdocs"`, `"x.x.x.x.example.com"`,
		`"a.x-x-x-x.example.com"`, `"plain.example.com"`, `"18.0.82.5-ubuntu"`, `9007199254740993`} {
		if !strings.Contains(string(b), want) {
			t.Errorf("%s not found in %s", want, b)
		}
	}
	if bad := Check(d); len(bad) != 0 {
		t.Errorf("still refused: %v", bad)
	}
}

func TestMaskHostsLeavesRealLeaksToCheck(t *testing.T) {
	for _, v := range []string{"84.17.236.18", "84-17-236-18", "jo@84-17-236-18.example.com", "ban 84.17.236.18 now"} {
		d, err := MaskHosts(doc(map[string]any{"x": v}))
		if err != nil || len(Check(d)) == 0 {
			t.Errorf("%q must still be refused (%v)", v, err)
		}
	}
}

func TestRedactHidesOnlyWhatCheckRefuses(t *testing.T) {
	d, hidden, err := Redact(report.Document{Sections: map[string]report.Section{
		"web":  {Facts: map[string]any{"issuer": "a@b.com", "list": []any{"ok", "192.0.2.10"}, "api_key": "abc", "a@b.com": 1, "days": 12}, Notes: []string{"see a@b.com"}},
		"good": {Facts: map[string]any{"n": 1.5}},
	}})
	if err != nil || len(Check(d)) != 0 || len(hidden) != 5 {
		t.Fatalf("hidden %v, left %v, %v", hidden, Check(d), err)
	}
	for _, p := range hidden {
		if strings.Contains(p, "@") {
			t.Errorf("a path holds the value: %s", p)
		}
	}
	b, _ := json.Marshal(d.Sections["web"].Facts)
	if string(b) != `{"days":12,"issuer":"(hidden)","list":["ok","(hidden)"]}` {
		t.Errorf("%s", b)
	}
	if len(d.Sections["good"].Notes) != 0 || len(d.Sections["web"].Notes) != 2 {
		t.Errorf("notes: %+v", d.Sections)
	}
}
