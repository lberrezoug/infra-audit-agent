package collectors

import (
	"context"
	"encoding/json"
	"errors"
	"regexp"
	"strconv"
	"strings"
	"time"

	"agent/internal/collect"
)

// Plesk reports the panel itself: version, license, extensions, Advisor,
// web application firewall, MFA and the read-only repair checks. The latest
// release is compared on the platform: "plesk installer list" rewrites the
// APT sources, so the agent never runs it.
type Plesk struct{}

func (Plesk) Name() string               { return "plesk" }
func (Plesk) Applies(e collect.Env) bool { return e.HasPlesk }

var repairAspects = []string{"db", "fs", "sysusers", "ftp"}

func (Plesk) Collect(ctx context.Context, d collect.Deps) (map[string]any, error) {
	f := map[string]any{}
	out, err := run(ctx, d, "plesk-version")
	if err != nil {
		return f, err
	}
	v, err := parsePleskVersion(out)
	if err != nil {
		return f, err
	}
	f["version"] = v
	if out, err := run(ctx, d, "license"); err == nil {
		kv := colonPairs(out)
		f["license_edition"] = kv["edition-name"]
		if d := kv["lim_date"]; len(d) == 8 {
			f["license_expires"] = d[:4] + "-" + d[4:6] + "-" + d[6:]
		}
	}
	if out, err := run(ctx, d, "extension-versions"); err == nil {
		var exts []any
		for _, l := range strings.Split(string(out), "\n") {
			if name, ver, ok := strings.Cut(l, "\t"); ok {
				exts = append(exts, map[string]any{"name": name, "version": strings.TrimSpace(ver)})
			}
		}
		f["extensions"] = exts
	}
	if out, err := run(ctx, d, "server-pref"); err == nil {
		kv := colonPairs(out)
		f["autoupdates"] = kv["autoupdates"] == "true"
		f["autoupdates_third_party"] = kv["autoupdates-third-party"] == "true"
		f["ssl_protocols"] = kv["ssl-protocols"]
	}
	if out, err := run(ctx, d, "waf"); err == nil {
		s := sections(out)
		f["waf"] = map[string]any{"engine": s["waf-rule-engine"], "web_server": s["waf-web-server"], "rule_set": s["waf-rule-set"], "update_period": s["waf-rule-set-update-period"], "preset": s["waf-config-preset"]}
	}
	if at := panelAttempts(ctx, d.FS, time.Now()); at != nil {
		f["login_attempts_24h"] = at
	}
	if out, err := run(ctx, d, "advisor-rating"); err == nil {
		var r struct {
			Total, Current, Relative int
			Level                    string
		}
		if json.Unmarshal(out, &r) == nil {
			f["advisor_rating"] = map[string]any{"total": r.Total, "current": r.Current, "relative": r.Relative, "level": r.Level}
		}
	}
	if out, err := run(ctx, d, "advisor-list"); err == nil {
		var items []struct{ Code, IsApplicable, IsBlackListed string }
		if json.Unmarshal(out, &items) == nil {
			var list []any
			for _, it := range items {
				list = append(list, map[string]any{"code": it.Code, "applicable": it.IsApplicable == "true", "blacklisted": it.IsBlackListed == "true"})
			}
			f["advisor_items"] = list
		}
	}
	if out, err := run(ctx, d, "mfa-accounts"); err == nil {
		var accs []struct {
			Type    string
			Enabled bool
		}
		if json.Unmarshal(out, &accs) == nil {
			on, adminsOff := 0, 0
			for _, a := range accs {
				if a.Enabled {
					on++
				} else if a.Type == "admin" {
					adminsOff++
				}
			}
			f["mfa_accounts_total"], f["mfa_accounts_enabled"], f["mfa_admins_without"] = len(accs), on, adminsOff
		}
	}
	if out, err := run(ctx, d, "admin-access"); err == nil {
		if a, ok := adminAccess(out); ok {
			f["admin_access"] = a
		}
	}
	f["repair_checks"] = repairChecks(ctx, d)
	return f, nil
}

// repairChecks returns the outcome of every read-only repair check. One that
// could not be read is listed without "errors": it must not look clean. The
// summary counts whatever the exit code.
func repairChecks(ctx context.Context, d collect.Deps) []any {
	checks := make([]any, 0, len(repairAspects))
	for _, a := range repairAspects {
		c := map[string]any{"aspect": a}
		out, _ := run(ctx, d, "repair-"+a) // no output without a summary
		if e, w, ok := parseRepairSummary(out); ok {
			c["errors"], c["warnings"] = e, w
		}
		checks = append(checks, c)
	}
	return checks
}

var pleskVersionRe = regexp.MustCompile(`Product version:\s+Plesk \w+ (\d+\.\d+\.\d+(\.\d+)?)`)

func parsePleskVersion(b []byte) (string, error) {
	m := pleskVersionRe.FindSubmatch(b)
	if m == nil {
		return "", errors.New("unexpected plesk version output")
	}
	return string(m[1]), nil
}

// The summary is the last line of its form: the lines above may name files,
// whose names are chosen by the hosted sites.
var repairRe = regexp.MustCompile(`(?m)^Error messages: (\d+); Warnings: (\d+)`)

func parseRepairSummary(b []byte) (errs, warns int, ok bool) {
	all := repairRe.FindAllSubmatch(b, -1)
	if all == nil {
		return 0, 0, false
	}
	m := all[len(all)-1]
	errs, _ = strconv.Atoi(string(m[1]))
	warns, _ = strconv.Atoi(string(m[2]))
	return errs, warns, true
}

// colonPairs parses "key: value" or "key:<tab>value" lines.
func colonPairs(b []byte) map[string]string {
	m := map[string]string{}
	for _, l := range strings.Split(string(b), "\n") {
		if k, v, ok := strings.Cut(l, ":"); ok {
			m[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}
	return m
}

// sections parses "[name]" headers each followed by one value line.
func sections(b []byte) map[string]string {
	m, cur := map[string]string{}, ""
	for _, l := range strings.Split(string(b), "\n") {
		l = strings.TrimSpace(l)
		switch {
		case strings.HasPrefix(l, "[") && strings.HasSuffix(l, "]"):
			cur = strings.Trim(l, "[]")
		case cur != "" && l != "":
			m[cur], cur = l, ""
		}
	}
	return m
}

// adminAccess reads the restriction of the panel to some networks: policy
// "deny" with networks allowed is a real restriction ("restricted"); policy
// "allow" only blocks the networks listed.
func adminAccess(out []byte) (map[string]any, bool) {
	fields := strings.Fields(strings.TrimSpace(string(out)))
	if len(fields) != 3 || (fields[0] != "allow" && fields[0] != "deny") {
		return nil, false
	}
	allow, err1 := strconv.Atoi(fields[1])
	deny, err2 := strconv.Atoi(fields[2])
	if err1 != nil || err2 != nil {
		return nil, false
	}
	return map[string]any{"policy": fields[0], "allowed_networks": allow, "denied_networks": deny,
		"restricted": fields[0] == "deny" && allow > 0}, true
}
