package collectors

import (
	"context"
	"strings"
	"testing"
	"testing/fstest"
	"time"
)

func TestSieveRedirectDomains(t *testing.T) {
	tests := []struct {
		name   string
		script string
		want   []string
		ok     bool
	}{
		{"plain", `redirect "x@evil.example";`, []string{"evil.example"}, true},
		{"hash inside the address", `redirect "a#@evil.example";`, []string{"evil.example"}, true},
		{"copy tag and upper case", `REDIRECT :copy "x@Evil.Example";`, []string{"evil.example"}, true},
		{"line comment", "# redirect \"x@evil.example\";\nkeep;", nil, true},
		{"block comment", "/* redirect \"x@evil.example\";\n */ keep;", nil, true},
		{"comment marks inside strings", `if header :contains "subject" ["/*", "#"] { redirect "x@evil.example"; }`, []string{"evil.example"}, true},
		{"escaped quote", `redirect "a\"@b.example\"@evil.example";`, []string{"evil.example"}, true},
		{"multi-line string", "redirect text: # note\nx@evil.example\n.\n;", []string{"evil.example"}, true},
		{"multi-line string with dot stuffing", "redirect text:\r\n..x@evil.example\r\n.\r\n;", []string{"evil.example"}, true},
		{"word in a string is not a command", `require "fileinto"; fileinto "redirect"; keep;`, nil, true},
		{"several redirects", "redirect \"a@one.example\";\nredirect \"b@two.example\";", []string{"one.example", "two.example"}, true},
		{"unterminated string", `redirect "x@evil.example`, nil, false},
		{"unterminated comment", "keep; /* redirect \"x@evil.example\";", nil, false},
		{"unterminated multi-line string", "redirect text:\nx@evil.example\n", nil, false},
		{"redirect without target", "redirect;", nil, false},
		{"target in a variable", `set "a" "x@evil.example"; redirect "${a}";`, nil, false},
		{"domain in a variable", `redirect "x@${d}"; redirect "y@evil.example";`, []string{"evil.example"}, false},
		{"redirect not ended", `redirect "x@evil.example"`, nil, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, ok := sieveRedirects(tt.script)
			if ok != tt.ok || strings.Join(got, ",") != strings.Join(tt.want, ",") {
				t.Errorf("sieveRedirects() = %v, %v; want %v, %v", got, ok, tt.want, tt.ok)
			}
		})
	}
}

func TestUnparsableSieveIsPartial(t *testing.T) {
	d := forwardDeps(t, "b.example\n", false)
	d.FS.(fstest.MapFS)["var/qmail/mailnames/b.example/jo/sieve/a.sieve"] = &fstest.MapFile{Data: []byte("redirect \"x@evil.example")}
	f, _ := Mail{}.Collect(context.Background(), d)
	if fw := f["forwarding"].(map[string]any); fw["status"] != "partial" {
		t.Errorf("forwarding = %v", fw)
	}
}

func TestSieveHashInAddressIsExternal(t *testing.T) {
	d := forwardDeps(t, "b.example\n", false)
	d.FS.(fstest.MapFS)["var/qmail/mailnames/b.example/jo/sieve/a.sieve"] = &fstest.MapFile{Data: []byte(`redirect "a#@evil.example";`)}
	f, _ := Mail{}.Collect(context.Background(), d)
	if fw := f["forwarding"].(map[string]any); fw["sieve_external"] != 1 {
		t.Errorf("forwarding = %v", fw)
	}
}

// A mailbox owner controls the script: a 1 MiB script must be read in linear time.
func TestSieveRedirectsHugeScriptIsFast(t *testing.T) {
	script := strings.Repeat("a;", 1<<19)
	start := time.Now()
	if _, ok := sieveRedirects(script); !ok {
		t.Fatal("a long but valid script must be readable")
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("1 MiB script took %v", d)
	}
}

func TestSieveVariableTargetIsPartialAndKeepsKnownTargets(t *testing.T) {
	d := forwardDeps(t, "b.example\n", false)
	d.FS.(fstest.MapFS)["var/qmail/mailnames/b.example/jo/sieve/a.sieve"] = &fstest.MapFile{Data: []byte(`redirect "${a}"; redirect "y@evil.example";`)}
	f, _ := Mail{}.Collect(context.Background(), d)
	if fw := f["forwarding"].(map[string]any); fw["status"] != "partial" || fw["sieve_external"] != 1 {
		t.Errorf("forwarding = %v", fw)
	}
}

// Pigeonhole accepts a tag right after the command (checked with sievec).
func TestSieveTagWithoutSpace(t *testing.T) {
	got, ok := sieveRedirects("require \"copy\";\nredirect:copy \"x@evil.example\";")
	if !ok || len(got) != 1 || got[0] != "evil.example" {
		t.Errorf("got %v, %v", got, ok)
	}
}
