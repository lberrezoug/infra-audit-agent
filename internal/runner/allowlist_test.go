package runner

import (
	"regexp"
	"strings"
	"testing"
)

var forbiddenArg = regexp.MustCompile(`^(apply|--?update.*|--?set.*|--enable.*|--disable.*|--install.*|--uninstall|--remove.*|--clean.*|--updates-info|--apply-recommendations|--run|--start|--stop|--restart|db:apply-settings|db:revert-settings|revert|-y|--create|--delete|--ban|--unban|installer|--wp-cli)$`)

var dnfFolderOpt = regexp.MustCompile(`^--setopt=(system_cachedir|cachedir|logdir|persistdir)=\{\}$`)

func TestDnfFolderOnlyInTheAgentTemp(t *testing.T) {
	for _, bad := range []string{"/var/cache/dnf", "/tmp/infra-audit-dnf-1/../../etc", "/tmp/x", "-x"} {
		if dnfTempDir.MatchString(bad) {
			t.Errorf("%q accepted", bad)
		}
	}
	if !dnfTempDir.MatchString("/tmp/infra-audit-dnf-123456") {
		t.Fatal("agent folder refused")
	}
}

func TestAllowlistHasNoForbiddenCommand(t *testing.T) {
	seen := map[string]bool{}
	for _, s := range Allowlist() {
		if seen[s.ID] {
			t.Errorf("duplicate id %s", s.ID)
		}
		seen[s.ID] = true
		if !strings.HasPrefix(s.Path, "/") {
			t.Errorf("%s: path must be absolute", s.ID)
		}
		for i, a := range s.Args {
			// The one exception: dnf told to keep its lists in the private folder of
			// the agent (checked by dnfTempDir), never a setting of the server.
			if s.Path == "/usr/bin/dnf" && (dnfFolderOpt.MatchString(a) || a == "--setopt=skip_if_unavailable=True") && s.ExtraPattern == dnfTempDir {
				continue
			}
			if forbiddenArg.MatchString(a) {
				t.Errorf("%s: forbidden argument %q", s.ID, a)
			}
			if a == "repair" {
				// "repair mysql -n" creates then drops a database and a user (traced on the
				// lab, 2026-12-11); "web" rewrites files.
				if i+1 >= len(s.Args) || !regexp.MustCompile(`^(db|fs|sysusers|ftp)$`).MatchString(s.Args[i+1]) {
					t.Errorf("%s: repair aspect not allowed", s.ID)
				}
				if !contains(s.Args, "-n") {
					t.Errorf("%s: repair must run with -n", s.ID)
				}
			}
			if strings.Contains(a, ";") && !strings.HasPrefix(strings.ToLower(strings.TrimSpace(a)), "select") && !strings.HasPrefix(strings.ToLower(a), "show") {
				t.Errorf("%s: suspicious argument %q", s.ID, a)
			}
		}
		for _, a := range s.Args {
			low := strings.ToLower(a)
			if strings.Contains(low, "insert ") || strings.Contains(low, "update ") || strings.Contains(low, "delete ") || strings.Contains(low, "drop ") || strings.Contains(low, "alter ") {
				t.Errorf("%s: SQL must be read-only: %q", s.ID, a)
			}
		}
	}
	for _, id := range []string{"plesk-version", "advisor-rating", "sshd-config", "wpt-props", "pmm-dumps", "repair-db", "doveconf-auth", "postconf-helo", "server-pref"} {
		if !seen[id] {
			t.Errorf("missing expected id %s", id)
		}
	}
}

func TestDomainPatternRejectsInjection(t *testing.T) {
	for _, bad := range []string{"-o", "a;b", "x y", "lab-wp.test/..", "localhost", "a..b"} {
		if DomainPattern.MatchString(bad) {
			t.Errorf("accepted %q", bad)
		}
	}
	for _, good := range []string{"lab-wp.test", "laravel.lab-php.test", "xn--bcher-kva.example"} {
		if !DomainPattern.MatchString(good) {
			t.Errorf("rejected %q", good)
		}
	}
}

func contains(xs []string, v string) bool {
	for _, x := range xs {
		if x == v {
			return true
		}
	}
	return false
}
