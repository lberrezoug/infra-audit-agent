package collectors

import (
	"context"
	"encoding/json"
	"io/fs"
	"maps"
	"path"
	"regexp"
	"sort"
	"strings"
	"time"

	"agent/internal/collect"
	"agent/internal/deps"
	"agent/internal/exposure"
	"agent/internal/privacy"
	"agent/internal/probe"
	"agent/internal/runner"
	"agent/internal/safefs"
)

// Apps reports Laravel and Node.js applications: versions, production mode
// and files that the web server would hand to anyone.
type Apps struct{}

func (Apps) Name() string               { return "apps" }
func (Apps) Applies(e collect.Env) bool { return e.HasPlesk }

var (
	wwwRootRe = regexp.MustCompile(`--WWW-Root--: (/\S+)`)
)

func (Apps) Collect(ctx context.Context, d collect.Deps) (map[string]any, error) {
	f := map[string]any{}
	var notes []string
	sites, domains := hostedSites(ctx, d)
	if domains == nil {
		notes = append(notes, "hosted domains could not be listed")
	}
	laravel := []any{}
	apps, cut, ok := findLaravel(ctx, d.FS)
	nodes, nodeErr := run(ctx, d, "node-list")
	var probes appProbes
	packages := packageBudget{used: map[string]int{}}
	for _, app := range apps {
		if ctx.Err() != nil {
			ok = false // some would be missing: unknown
			break
		}
		// The folder name is chosen by the customer: hidden when it would trip the privacy filter.
		l := map[string]any{"path": siteText("path", app)}
		if b, err := safefs.ReadFile(d.FS, app+"/composer.lock", 4<<20); err == nil {
			if v := lockVersion(b, "laravel/framework"); v != "" {
				l["version"] = v
			}
		}
		packages.put(l, vhostFolder(app), deps.ReadComposer(d.FS, app))
		if b, err := safefs.ReadFile(d.FS, app+"/.env", 256<<10); err == nil {
			env := readEnv(b)
			if t := envToken(env["APP_ENV"]); t != "" {
				l["app_env"] = t
			}
			l["app_debug"] = strings.EqualFold(env["APP_DEBUG"], "true")
		}
		matched := false
		for _, dom := range sortedKeys(sites) {
			site := sites[dom]
			if root := site.root; root == app || root == app+"/public" {
				facts := map[string]any{"domain": dom, "public_root_ok": root == app+"/public"}
				maps.Copy(l, facts)
				probes.add(l, site, dom, exposure.Laravel, facts)
				matched = true
			}
		}
		// An application inside the folder a site serves (httpdocs/@core) is
		// reachable under that path: its files are probed there.
		if dom, sub := servedUnder(sites, app); !matched && dom != "" {
			l["domain"], l["public_root_ok"], l["web_path"] = dom, false, siteText("path", sub)
			probes.add(l, sites[dom], dom, exposure.Under(sub, exposure.Laravel), nil)
		}
		laravel = append(laravel, l)
	}
	// A site too large to be searched is named, unknown: it hides none of the others.
	for _, name := range cut {
		l := map[string]any{"path": siteText("path", "var/www/vhosts/"+name), "not_searched": true, "deps": map[string]any{"status": deps.StatusUnreadable, "ecosystem": "Packagist"}}
		if runner.DomainPattern.MatchString(name) {
			l["domain"] = siteText("domain", name)
		}
		laravel = append(laravel, l)
	}
	if len(cut) > 0 {
		notes = append(notes, "some sites could not be searched to the end for applications")
	}
	if ok {
		f["laravel"] = laravel
	} else {
		notes = append(notes, "Laravel applications could not all be searched") // left out: unknown
	}
	node := []any{}
	for _, dom := range nodeDomains(nodes) {
		n := map[string]any{"domain": dom}
		if info, err := run(ctx, d, "node-info", dom); err == nil {
			kv := colonPairs(info)
			n["version"], n["mode"], n["enabled"] = kv["Version"], kv["Mode"], kv["Node.js"] == "enabled"
			n["doc_root_is_app_root"] = kv["Document root"] != "" && kv["Document root"] == kv["Application root"]
			packages.put(n, sites[dom].customer(dom), nodeDeps(d, sites[dom].root, kv["Document root"], kv["Application root"]))
			probes.add(n, sites[dom], dom, exposure.Node(kv["Startup file"]), nil)
		}
		node = append(node, n)
	}
	if nodeErr == nil {
		f["node"] = node
	} else {
		notes = append(notes, "Node.js applications could not be listed") // left out: unknown
	}
	if !probes.run(ctx, d) {
		notes = append(notes, "some applications were not looked at from the outside: not enough time") // their exposed_files are unknown
	}
	return f, collect.Partial(notes...)
}

// hostedSite is what Plesk says of one domain.
type hostedSite struct {
	root    string // document root, relative to "/"
	ip      string // address the site is served on
	hosting string // "physical", "none" (forwarding or no hosting) or "unknown"
	ssl     bool
	apache  bool // answered by Apache itself (servers without a control panel)
}

// customer is the folder that holds the site, which its owner may share between
// many domains, or the domain when it is not known.
func (s hostedSite) customer(dom string) string {
	if f := vhostFolder(s.root); f != "" {
		return f
	}
	return dom
}

// nodeDomains reads the first column of "node-list", below its title.
func nodeDomains(out []byte) []string {
	var domains []string
	for _, l := range strings.Split(string(out), "\n")[1:] {
		if fl := strings.Fields(l); len(fl) > 0 {
			domains = append(domains, fl[0])
		}
	}
	return domains
}

// hostedSites returns what Plesk says of every hosted domain, and the
// domains in Plesk order (nil when they cannot be listed).
func hostedSites(ctx context.Context, d collect.Deps) (map[string]hostedSite, []string) {
	sites := map[string]hostedSite{}
	out, err := run(ctx, d, "domains")
	if err != nil {
		return sites, nil
	}
	domains := []string{}
	for _, dom := range strings.Fields(string(out)) {
		domains = append(domains, dom)
		if info, err := run(ctx, d, "site-info", dom); err == nil {
			kv := colonPairs(info)
			s := hostedSite{ip: firstIP(kv["IP Address"]), hosting: hostingKind(info), ssl: kv["SSL/TLS support"] == "On"}
			if m := wwwRootRe.FindSubmatch(info); m != nil {
				s.root = strings.TrimPrefix(string(m[1]), "/")
			}
			sites[dom] = s
		}
	}
	return sites, domains
}

// hostingKind reads the hosting of a domain from "plesk bin site --info":
// "physical", "none" (forwarding, or a domain registered without hosting,
// whose "Hosting" block is empty) or "unknown" (an output not understood).
func hostingKind(info []byte) string {
	kv := colonPairs(info)
	switch ht := kv["Hosting type"]; {
	case ht == "Physical hosting":
		return "physical"
	case ht != "":
		return "none"
	}
	lines := strings.Split(string(info), "\n")
	for i := 0; i+1 < len(lines); i++ {
		if strings.TrimSpace(lines[i]) != "Hosting" || !strings.HasPrefix(strings.TrimSpace(lines[i+1]), "===") {
			continue
		}
		for _, l := range lines[i+2:] {
			l = strings.TrimSpace(l)
			switch {
			case l == "":
				continue
			case strings.HasPrefix(l, "==="):
				return "none" // the next block starts: this one is empty
			case strings.Contains(l, ":"):
				return "unknown" // a field this agent does not know
			}
		}
		return "none"
	}
	return "unknown"
}

func sortedKeys(m map[string]hostedSite) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// nodeDeps reads the lock file of a Node.js application. Plesk gives the
// document and application roots relative to the subscription; the
// subscription folder is the site's document root minus its relative part.
func nodeDeps(d collect.Deps, wwwRoot, docRoot, appRoot string) deps.Result {
	missing := deps.Result{Status: "unresolved", Ecosystem: "npm"} // folder not found: unknown
	clean := func(p string) bool {
		return strings.HasPrefix(p, "/") && !strings.Contains(p, "..") && path.Clean(p) == p
	}
	if wwwRoot == "" || strings.Contains(wwwRoot, "..") || !clean(docRoot) || !clean(appRoot) {
		return missing
	}
	base, ok := strings.CutSuffix(wwwRoot, strings.TrimSuffix(docRoot, "/"))
	if !ok || !strings.HasPrefix(base, "var/www/vhosts/") {
		return missing
	}
	return deps.ReadNPM(d.FS, path.Join(base, appRoot))
}

// laravelWalkLimit bounds the entries listed in one site to find Laravel projects.
var laravelWalkLimit = 200000

// A customer can create any number of applications: beyond these bounds a site
// is said to be searched in part, and the others keep their time and room.
var (
	maxSiteApps     = 25
	siteSearchTime  = time.Minute
	maxSitePackages = 10_000
	maxAllPackages  = 60_000
)

// vhostFolder is the folder of the site that holds p, "" outside the sites.
func vhostFolder(p string) string {
	rest, ok := strings.CutPrefix(p, "var/www/vhosts/")
	if !ok {
		return ""
	}
	name, _, _ := strings.Cut(rest, "/")
	return name
}

// packageBudget bounds the packages held in memory for all the applications.
type packageBudget struct {
	used  map[string]int // per site folder
	all   int
	lists []heldList
}

type heldList struct {
	site, eco string
	app       map[string]any
}

// put writes r as the "deps" of app, or the status "too_large" without its list
// once the site has used its room. When the server has used its own, the site with
// the most packages gives its lists up, whatever its place in the order.
func (b *packageBudget) put(app map[string]any, site string, r deps.Result) {
	n := len(r.Packages)
	if b.used[site]+n > maxSitePackages {
		app["deps"] = tooManyPackages(r.Ecosystem)
		return
	}
	app["deps"] = r.Facts()
	if n == 0 {
		return
	}
	b.used[site] += n
	b.all += n
	b.lists = append(b.lists, heldList{site, r.Ecosystem, app})
	for b.all > maxAllPackages {
		most := ""
		for _, l := range b.lists {
			if used := b.used[l.site]; most == "" || used > b.used[most] {
				most = l.site
			}
		}
		kept := b.lists[:0]
		for _, l := range b.lists {
			if l.site == most {
				l.app["deps"] = tooManyPackages(l.eco)
			} else {
				kept = append(kept, l)
			}
		}
		b.lists = kept
		b.all -= b.used[most]
		b.used[most] = maxSitePackages // nothing more for this one
	}
}

func tooManyPackages(eco string) map[string]any {
	return deps.Result{Status: deps.StatusTooLarge, Ecosystem: eco}.Facts()
}

// findLaravel looks for Laravel projects (an "artisan" file) two or three
// levels under /var/www/vhosts. cut lists the folders of the sites whose search
// did not reach the end; ok is false when the sites themselves could not all be
// gone through.
func findLaravel(ctx context.Context, fsys fs.FS) (apps, cut []string, ok bool) {
	const root = "var/www/vhosts"
	if !safefs.IsRealDir(fsys, root) {
		return nil, nil, true
	}
	folders, err := safefs.ReadDir(fsys, root, laravelWalkLimit)
	if err != nil {
		return nil, nil, false
	}
	for _, folder := range folders {
		if !folder.IsDir() || folder.Name() == "system" {
			continue
		}
		site := root + "/" + folder.Name()
		found, more := 0, false
		siteCtx, done := context.WithTimeout(ctx, siteSearchTime)
		w, err := safefs.Walk(siteCtx, fsys, site, laravelWalkLimit, func(p string, e fs.DirEntry) error {
			depth := strings.Count(strings.TrimPrefix(p, root+"/"), "/") + 1
			switch {
			case e.IsDir() && depth >= 4:
				return fs.SkipDir // deeper folders are not searched
			case (depth == 3 || depth == 4) && path.Base(p) == "artisan" && !e.IsDir():
				if found++; found > maxSiteApps {
					more = true
					return fs.SkipAll
				}
				dir := path.Dir(p)
				if b, err := safefs.ReadFile(fsys, dir+"/composer.json", 1<<20); err == nil && strings.Contains(string(b), "laravel/framework") {
					apps = append(apps, dir)
				}
			}
			return nil
		})
		done()
		if ctx.Err() != nil {
			sort.Strings(apps)
			return apps, cut, false
		}
		if err != nil || more || w.Unreadable > 0 {
			cut = append(cut, folder.Name())
		}
	}
	sort.Strings(apps)
	return apps, cut, true
}

// lockVersion returns the version of package name in a composer.lock, or ""
// when it is missing or has no strict version form.
func lockVersion(b []byte, name string) string {
	var lock struct {
		Packages []struct{ Name, Version string } `json:"packages"`
	}
	if json.Unmarshal(b, &lock) != nil {
		return ""
	}
	for _, p := range lock.Packages {
		if p.Name == name {
			return siteVersion(p.Version)
		}
	}
	return ""
}

// readEnv keeps APP_ENV and APP_DEBUG only; every other line is ignored.
func readEnv(b []byte) map[string]string {
	out := map[string]string{}
	for _, l := range strings.Split(string(b), "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(l), "=")
		if ok && (k == "APP_ENV" || k == "APP_DEBUG") {
			out[k] = strings.Trim(strings.TrimSpace(v), `"'`)
		}
	}
	return out
}

// Time given to the probes of the applications: a customer can create any
// number of them, and the sections that follow need their share of the audit.
var (
	appsBudget    = 5 * time.Minute
	appSiteBudget = siteBudget // for all the applications of one domain
)

// appProbes holds the applications to look at from the outside, until all are known.
type appProbes []appProbe

type appProbe struct {
	app    map[string]any // receives "exposed_files"; nil means unknown
	site   hostedSite
	domain string
	checks []exposure.Check
	facts  map[string]any // what goes with the result, when several domains serve the application
}

func (p *appProbes) add(app map[string]any, site hostedSite, dom string, checks []exposure.Check, facts map[string]any) {
	*p = append(*p, appProbe{app, site, dom, checks, facts})
}

// keep writes what one domain shows. When several serve the application, the
// worst result is told (files handed out, then unknown, then nothing found), with
// the worst domain: the one that hands out files, then one that serves the whole folder.
func (a appProbe) keep(out []any) {
	before, seen := a.app["exposed_files"].([]any)
	worse := !seen || domainRank(out, a.facts["public_root_ok"]) > domainRank(before, a.app["public_root_ok"])
	if worse {
		maps.Copy(a.app, a.facts)
	}
	if !seen || (worse && len(out) > 0) || (len(before) == 0 && (len(out) > 0 || out == nil)) {
		a.app["exposed_files"] = out
	}
}

func domainRank(files []any, publicRoot any) int {
	rank := 0
	if len(files) > 0 {
		rank += 4
	}
	if publicRoot == false {
		rank += 2
	}
	if files == nil {
		rank++
	}
	return rank
}

// run looks at one application of every customer, then at their second ones: a
// customer with any number of slow ones delays the others by one at each turn.
// It returns false when some were left out.
func (p appProbes) run(ctx context.Context, d collect.Deps) bool {
	end := time.Now().Add(appsBudget)
	ctx, done := context.WithDeadline(ctx, end)
	defer done()
	customers := make([]string, len(p))
	for i, a := range p {
		customers[i] = a.site.customer(a.domain)
	}
	used, all := map[string]time.Duration{}, true
	for n, i := range inTurn(customers) {
		a := p[i]
		left := min(appSiteBudget-used[a.domain], fairShare(time.Until(end), len(p)-n, appSiteBudget))
		if left <= 0 || ctx.Err() != nil {
			all = false
			a.keep(nil)
			continue
		}
		start := time.Now()
		siteCtx, cancel := context.WithTimeout(ctx, left)
		a.keep(exposed(siteCtx, d, a.site, a.domain, a.checks))
		all = all && siteCtx.Err() == nil
		cancel()
		used[a.domain] += time.Since(start)
	}
	return all
}

// fairShare is the part of the time left that one of n sites may use: at least
// a few seconds, at most limit.
func fairShare(left time.Duration, n int, limit time.Duration) time.Duration {
	return min(limit, max(left/time.Duration(max(n, 1)), min(limit, minSiteShare)))
}

// minSiteShare is enough for a site that answers normally.
const minSiteShare = 8 * time.Second

// exposed lists the sensitive files the site hands out, recognised by their
// content (a 200 alone proves nothing on a site that answers everything).
// It returns nil (unknown) when the site cannot be probed.
func exposed(ctx context.Context, d collect.Deps, site hostedSite, dom string, checks []exposure.Check) []any {
	if d.Probe == nil || site.ip == "" {
		return nil
	}
	p := siteProber(d.Probe, site.ssl)
	canary, err := exposure.Canary(ctx, p, site.ip, dom)
	files, _, failed := exposure.Files(ctx, p, site.ip, dom, checks, canary)
	if len(files) == 0 && (err != nil || len(failed) > 0) {
		return nil // some answers are missing: unknown, not clean
	}
	out := []any{}
	for _, f := range files {
		// The address holds folder names chosen by the customer.
		if siteText("exposed_files", f) != f {
			f = siteText("exposed_files", hiddenText+"/"+path.Base(f))
		}
		out = append(out, f)
	}
	return out
}

// servedUnder finds the site whose document root holds the application
// folder (the deepest one) and the web path of the folder below it.
func servedUnder(sites map[string]hostedSite, app string) (string, string) {
	best, sub := "", ""
	for _, dom := range sortedKeys(sites) {
		root := sites[dom].root
		if root == "" || !strings.HasPrefix(app, root+"/") {
			continue
		}
		if best == "" || len(root) > len(sites[best].root) {
			best, sub = dom, "/"+strings.TrimPrefix(app, root+"/")
		}
	}
	return best, sub
}

// siteProber returns the prober for a site: plain HTTP on port 80 when the
// site has no SSL, as the exposure section does.
func siteProber(p probe.Prober, ssl bool) probe.Prober {
	if ssl {
		return p
	}
	return probe.PlainHTTP(p)
}

var envTokenRe = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_-]{0,31}$`)

// envToken keeps a short word such as "production"; anything else is
// unknown ("") so free text never leaves the server.
func envToken(s string) string {
	if !envTokenRe.MatchString(s) || privacy.Leaks("app_env", s) {
		return ""
	}
	return s
}
