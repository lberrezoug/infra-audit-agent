package collectors

import (
	"context"
	"encoding/json"
	"io/fs"
	"path"
	"regexp"
	"strings"
	"syscall"
	"time"

	"agent/internal/collect"
	"agent/internal/runner"
	"agent/internal/safefs"
)

// everySite is the path of a scan of all the sites (seen on two Plesk servers).
const everySite = "/var/www/vhosts/*"

// maxMalwareItems bounds the detections described in the document; the count
// stays complete.
const maxMalwareItems = 50

// siteLogRe matches a log of a site kept by Plesk (access_log.processed,
// error_log, proxy_access_ssl_log.1.gz...), directly in its logs folder or in
// the one of a subdomain. The name must be the one of a log: any other file in
// that folder is not excused.
var siteLogRe = regexp.MustCompile(`^/var/www/vhosts/(?:system/)?([^/]+)/logs/(?:[^/]+/)?(?:proxy_)?(?:access|error)(?:_ssl)?_log(?:\.(?:processed|webstat|stat|gz|\d+))*$`)

var (
	vhostRe     = regexp.MustCompile(`^/var/www/vhosts/(?:system/)?([^/]+)/`)
	signatureRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$`)
)

// writtenByRoot is true for a regular file that only root can write, as the logs
// of a site are on Plesk (their folder belongs to the site, the files do not): a
// file of the customer under the same name is not a log, nor one reached through a
// folder replaced by a link.
func writtenByRoot(fsys fs.FS, name string) bool {
	name = strings.TrimPrefix(name, "/")
	if !safefs.IsRealDir(fsys, path.Dir(name)) {
		return false
	}
	info, err := fs.Lstat(fsys, name)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o022 != 0 {
		return false
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && st.Uid == 0
}

type malwareItem struct {
	Status string `json:"status"`
	File   string `json:"file"`
	Type   string `json:"type"`
}

// malwareDetails says what each detection still on the server is: the name of
// the signature, the site, and whether the file is only a log (a request of an
// attacker written by the web server, nothing that runs). The path stays on the
// server.
func malwareDetails(fsys fs.FS, b []byte) (items []any, inLogs int) {
	var m struct {
		Items []malwareItem `json:"items"`
	}
	items = []any{}
	if json.Unmarshal(b, &m) != nil {
		return items, 0
	}
	for _, it := range m.Items {
		if imunifyCleaned[it.Status] {
			continue
		}
		place := "other"
		if path.Clean(it.File) == it.File && siteLogRe.MatchString(it.File) && writtenByRoot(fsys, it.File) {
			place = "log"
			inLogs++
		} else if vhostRe.MatchString(it.File) {
			place = "site"
		}
		if len(items) == maxMalwareItems {
			continue
		}
		out := map[string]any{"place": place}
		if signatureRe.MatchString(it.Type) {
			out["signature"] = it.Type
		}
		if v := vhostRe.FindStringSubmatch(it.File); v != nil {
			if d := strings.ToLower(v[1]); runner.DomainPattern.MatchString(d) {
				out["domain"] = d
			}
		}
		items = append(items, out)
	}
	return items, inLogs
}

// lastFullScan reads "malware on-demand list --json": the scan of every site
// ("/var/www/vhosts/*"), or the scheduled one, which Imunify runs site by site
// ("background"). A scan of one folder asked by hand says nothing about the
// other sites and is left out. "scan_status" is "stopped" for a finished scan
// too: only "completed" without "error" counts. ok is false when the answer
// cannot be read.
func lastFullScan(b []byte, now time.Time) (map[string]any, bool) {
	var m struct {
		Items *[]struct {
			Path      string `json:"path"`
			Type      string `json:"scan_type"`
			Resource  string `json:"resource_type"`
			Completed *int64 `json:"completed"`
			Error     any    `json:"error"`
			Files     int    `json:"total_resources"`
		} `json:"items"`
	}
	if json.Unmarshal(b, &m) != nil || m.Items == nil {
		return nil, false
	}
	var last int64
	files, whole := 0, false
	done := func(i int) bool {
		it := (*m.Items)[i]
		return it.Completed != nil && *it.Completed > 0 && it.Error == nil && (it.Resource == "" || it.Resource == "file") &&
			(it.Type == "background" || it.Path == everySite)
	}
	for i, it := range *m.Items {
		if done(i) && *it.Completed > last {
			last, files, whole = *it.Completed, it.Files, it.Path == everySite
		}
	}
	if last == 0 {
		return map[string]any{"read": true, "done": false}, true
	}
	if !whole { // the sites of the same scheduled scan
		files = 0
		for i, it := range *m.Items {
			if done(i) && it.Path != everySite && last-*it.Completed < 24*3600 {
				files += it.Files
			}
		}
	}
	at := time.Unix(last, 0).UTC()
	age := int(now.Sub(at).Hours() / 24)
	return map[string]any{"read": true, "done": true, "last_at": at.Format(time.RFC3339), "age_days": max(0, age), "files": files}, true
}

// scanSchedule reads only the schedule of "config show --json": the rest (the
// contacts of the administrator) never leaves this function.
func scanSchedule(b []byte) string {
	var m struct {
		Items struct {
			Schedule struct {
				Interval string `json:"interval"`
			} `json:"MALWARE_SCAN_SCHEDULE"`
		} `json:"items"`
	}
	if json.Unmarshal(b, &m) != nil {
		return ""
	}
	switch i := m.Items.Schedule.Interval; i {
	case "none", "day", "week", "month":
		return i
	}
	return ""
}

// antivirusScan says whether the scanner really looked at the sites: a scanner
// that never ran also answers "0 malicious file".
func antivirusScan(ctx context.Context, d collect.Deps, scans, schedule string, now time.Time) map[string]any {
	facts := map[string]any{"read": false}
	if out, err := run(ctx, d, scans); err == nil {
		if s, ok := lastFullScan(out, now); ok {
			facts = s
		}
	}
	if out, err := run(ctx, d, schedule); err == nil {
		if i := scanSchedule(out); i != "" {
			facts["schedule"] = i
		}
	}
	return facts
}

// imunifyAnswerVersion reads the version written in every JSON answer, for
// when "version" itself did not answer in time.
func imunifyAnswerVersion(b []byte) string {
	var m struct {
		Version string `json:"version"`
	}
	if json.Unmarshal(b, &m) != nil || !signatureRe.MatchString(m.Version) {
		return ""
	}
	return m.Version
}
