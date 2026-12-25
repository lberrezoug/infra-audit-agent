package collectors

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"io/fs"
	"net/url"
	"path"
	"sort"
	"strconv"
	"strings"

	"agent/internal/collect"
	"agent/internal/safefs"
	"agent/internal/scan"
)

// WordPress reports every WP Toolkit instance: version, security measures,
// risk score and PHP files hidden in uploads.
type WordPress struct{}

func (WordPress) Name() string               { return "wordpress" }
func (WordPress) Applies(e collect.Env) bool { return e.HasPlesk }

type wptInstance struct {
	ID         int    `json:"id"`
	Version    string `json:"version"`
	OutdatedWp bool   `json:"outdatedWp"`
	Infected   bool   `json:"infected"`
	Broken     bool   `json:"broken"`
	Alive      bool   `json:"alive"`
	SiteURL    string `json:"siteUrl"`
	FullPath   string `json:"fullPath"`
}

func (WordPress) Collect(ctx context.Context, d collect.Deps) (map[string]any, error) {
	f := map[string]any{}
	out, err := run(ctx, d, "wpt-list")
	if err != nil {
		return f, err
	}
	var list []wptInstance
	if err := json.Unmarshal(out, &list); err != nil {
		return f, err
	}
	props := map[int]map[string]string{}
	var notes []string
	if out, err := run(ctx, d, "wpt-props"); err != nil {
		// Said, not hidden: the platform shows why the measures are missing.
		notes = append(notes, "WP Toolkit security data not readable: "+err.Error())
	} else {
		r := csv.NewReader(bytes.NewReader(out))
		r.FieldsPerRecord = 3
		rows, err := r.ReadAll()
		if err != nil {
			notes = append(notes, "WP Toolkit security data not understood")
		}
		for _, row := range rows {
			id, err := strconv.Atoi(row[0])
			if err != nil {
				continue
			}
			if props[id] == nil {
				props[id] = map[string]string{}
			}
			props[id][row[1]] = row[2]
		}
	}
	var insts []any
	unsearched := false
	for _, in := range list {
		w := map[string]any{"outdated": in.OutdatedWp, "infected": in.Infected, "broken": in.Broken, "alive": in.Alive}
		// The version, address and path come from files the site owner controls.
		if v := siteVersion(in.Version); v != "" {
			w["version"] = v
		}
		if u, err := url.Parse(in.SiteURL); err == nil {
			w["domain"] = siteText("domain", u.Hostname())
			if p := strings.Trim(u.Path, "/"); p != "" {
				w["path"] = siteText("path", p)
			}
		}
		addProps(w, props[in.ID])
		if in.FullPath != "" {
			if !uploadsMissing(d.FS, in.FullPath) {
				n, unreadable, ok := phpInUploads(ctx, d.FS, in.FullPath)
				addUploads(w, n, unreadable, ok)
				unsearched = unsearched || !ok
			}
		}
		insts = append(insts, w)
	}
	f["instances"] = insts
	if unsearched {
		notes = append(notes, "the uploads folder of some WordPress sites could not be searched (a link, or too many files)")
	}
	return f, collect.Partial(notes...)
}

func addProps(w map[string]any, p map[string]string) {
	if p == nil {
		return
	}
	if s := p["securityCheckersStatus"]; s != "" {
		var m map[string]string
		if json.Unmarshal([]byte(s), &m) == nil {
			// A list of {measure, status}: some measure names contain words like
			// "password", which the privacy check rightly refuses as map keys holding text.
			names := make([]string, 0, len(m))
			for k := range m {
				names = append(names, k)
			}
			sort.Strings(names)
			measures := []any{}
			counts := map[string]int{}
			for _, k := range names {
				measures = append(measures, map[string]any{"measure": k, "status": m[k]})
				counts[m[k]]++
			}
			w["security_measures"] = measures
			w["measures_resolved"], w["measures_unresolved"], w["measures_inapplicable"] = counts["resolved"], counts["unresolved"], counts["inapplicable"]
		}
	}
	if s := p["securityRiskCache"]; s != "" {
		var r struct {
			Status struct {
				Normalized float64 `json:"normalized"`
			} `json:"installationSecurityRiskStatus"`
		}
		if json.Unmarshal([]byte(s), &r) == nil {
			w["risk_score"] = r.Status.Normalized
		}
	}
	// The vulnerabilities still open, one key each. The counter
	// statisticsVulnerabilitiesCountFoundActive adds up all those ever found:
	// it does not go down when a site is updated.
	if s, ok := p["statisticsVulnerabilitiesActive"]; ok {
		var open map[string]json.RawMessage
		if s == "[]" { // PHP writes an empty map as a list
			w["vulnerabilities_open"] = 0
		} else if json.Unmarshal([]byte(s), &open) == nil && open != nil {
			w["vulnerabilities_open"] = len(open)
		}
	}
	for key, prop := range map[string]string{"plugins_with_updates": "amountOfPluginsWithUpdates", "themes_with_updates": "amountOfThemesWithUpdates"} {
		if v, err := strconv.Atoi(p[prop]); err == nil {
			w[key] = v
		}
	}
}

// maxWalk bounds the number of entries visited in one uploads directory.
const maxWalk = 200000

// phpInUploads counts PHP files under wp-content/uploads, where none should
// be. It refuses a linked directory and gives up (ok false) on a very large
// tree or when the audit runs out of time; unreadable counts the
// directories that could not be listed, linked ones included.
func phpInUploads(ctx context.Context, fsys fs.FS, root string) (n, unreadable int, ok bool) {
	dir := strings.TrimPrefix(path.Join(root, "wp-content/uploads"), "/")
	if !safefs.IsRealDir(fsys, dir) {
		return 0, 0, false
	}
	linked := 0
	w, err := safefs.Walk(ctx, fsys, dir, maxWalk, func(p string, e fs.DirEntry) error {
		switch link := e.Type()&fs.ModeSymlink != 0; {
		case scan.IsPHP(p) && (link || e.Type().IsRegular()):
			n++
		case link:
			// A linked folder is not entered: what it shows is unknown.
			if info, err := fs.Stat(fsys, p); err == nil && info.IsDir() {
				linked++
			}
		}
		return nil
	})
	return n, w.Unreadable + linked, err == nil
}

// uploadsMissing tells a site without uploads folder from one whose folder was not searched.
func uploadsMissing(fsys fs.FS, root string) bool {
	_, err := fs.Lstat(fsys, strings.TrimPrefix(path.Join(root, "wp-content/uploads"), "/"))
	return errors.Is(err, fs.ErrNotExist)
}

// addUploads reports the PHP files in uploads only when every directory was
// read: a partial count of zero would read as clean. PHP files already found are
// certain, whatever stopped the search.
func addUploads(w map[string]any, n, unreadable int, ok bool) {
	if !ok && n == 0 {
		w["uploads_unreadable"] = max(1, unreadable)
		return
	}
	if unreadable > 0 && n == 0 {
		w["uploads_unreadable"] = unreadable
		return
	}
	w["php_in_uploads"] = n
}
