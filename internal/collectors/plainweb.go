package collectors

import (
	"context"
	"errors"
	"io/fs"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"sort"
	"time"

	"agent/internal/collect"
	"agent/internal/safefs"
)

// plainWeb is the "web" section of a server without a control panel.
func plainWeb(ctx context.Context, d collect.Deps, now time.Time) (map[string]any, error) {
	w := &webConf{fsys: d.FS, left: maxWebTotal}
	merged := mergeSites(w.all())
	if len(merged) > maxWebSites {
		merged, w.partial = merged[:maxWebSites], true
	}
	f := map[string]any{"panel": "none"}
	pools, module, phpRead := plainPHP(ctx, d, loads(w.apache, "php_module") || loads(w.apache, "php7_module"), f)
	renew := renewals(d.FS)
	if renew.facts != nil {
		f["cert_renewal"] = renew.facts
	}
	sites := []any{}
	for _, m := range merged {
		s := map[string]any{"domain": m.domain, "hosting": "physical", "server": m.server, "ssl": m.ssl, "proxied": m.proxied}
		// A site seen on HTTPS alone may answer over HTTP in settings that were left out.
		if !m.ssl || (m.redirect && (m.plain || !w.unread)) || (!m.redirect && !m.unsure && !w.unread) {
			s["https_redirect"] = m.ssl && m.redirect
		}
		if len(m.ports) > 0 {
			slices.Sort(m.ports)
			s["backend_ports"] = toAny(slices.Compact(m.ports))
		}
		m.php(d.FS, s, pools, module, w.unread)
		if m.ssl && d.Probe != nil && ctx.Err() == nil {
			at := firstNonEmpty(m.addr, "127.0.0.1")
			c := certificate(ctx, d, at, m.domain, now)
			s["certificate"] = c
			if auto, sure, ours := renew.of(m); sure {
				s["cert_auto"] = auto
			} else if ours {
				s["cert_auto"] = nil // a free certificate, and nothing certain
			}
			if _, failed := c["error"]; !failed {
				if old, err := d.Probe.OldTLS(ctx, at, m.domain); err == nil {
					s["old_tls"] = old
				}
			}
		}
		sites = append(sites, s)
	}
	f["sites"] = sites
	w.nginxFacts(ctx, f)
	w.apacheFacts(ctx, f)
	incomplete := w.unread
	for key, list := range map[string][]string{"listing_sites": w.listing, "wide_root_sites": w.wide} {
		unsure := w.unread || (key == "listing_sites" && w.unsureList) || (key == "wide_root_sites" && w.unsureWide)
		incomplete = incomplete || (unsure && len(list) > 0)
		if len(list) > 0 || !unsure { // an empty list is only certain when everything was read
			sort.Strings(list)
			f[key] = toAny(slices.Compact(list))
		}
	}
	// Said when it happens: what was not read is then missing from the lists above.
	if incomplete {
		f["web_unread"] = true
	}
	if !phpRead {
		f["php_unread"] = true
	}
	var notes []string
	if w.partial {
		notes = append(notes, "some settings of the web server could not be read")
	}
	if !phpRead {
		notes = append(notes, "some settings of PHP could not be read")
	}
	return f, collect.Partial(notes...)
}

// php says whether a site runs PHP, and which version.
func (m webSite) php(fsys fs.FS, s map[string]any, pools map[string]poolAt, module string, unread bool) {
	switch {
	case m.fastcgi != "":
		s["php"] = true
		if p, ok := pools[listenKey(fsys, m.fastcgi)]; ok {
			s["php_pool"] = siteText("php_pool", p.pool)
			if p.version != "" {
				s["php_version"] = p.version
			}
		}
	case m.modPHP:
		s["php"] = true
		if module != "" {
			s["php_version"] = module
		}
	case !unread:
		s["php"] = false
	}
}

// renewal is what keeps the certificates of the server up to date.
type renewal struct {
	fsys                    fs.FS
	facts                   map[string]any
	certbot, acme           bool // scheduled
	certbotSure, acmeSure   bool // "not scheduled" is certain
	certbotFound, acmeFound bool
}

var (
	certbotJob = regexp.MustCompile(`(?i)\b(certbot|letsencrypt)\b`)
	acmeShJob  = regexp.MustCompile(`(?i)\bacme\.sh\b`)
	rootOnly   = map[string]bool{"root": true}
	liveCert   = regexp.MustCompile(`^/+etc/letsencrypt/live/([^/]+)/`)
	byHand     = regexp.MustCompile(`(?m)^\s*authenticator\s*=\s*manual\s*$`)
	byHook     = regexp.MustCompile(`(?m)^\s*manual_auth_hook\s*=\s*\S`)
)

// renewals looks for certbot and acme.sh, and for the task that starts them
// (Certbot user guide, "Automated Renewals"; acme.sh README, "install").
func renewals(fsys fs.FS) renewal {
	r := renewal{fsys: fsys}
	confs, _ := fs.Glob(fsys, "etc/letsencrypt/renewal/*.conf")
	r.certbotFound = len(confs) > 0
	r.acmeFound = safefs.IsRealDir(fsys, "root/.acme.sh")
	tools, scheduled, sure := []any{}, true, true
	if r.certbotFound {
		r.certbot, r.certbotSure = jobSearch{words: certbotJob, accounts: rootOnly}.in(fsys)
		tools, scheduled, sure = append(tools, "certbot"), r.certbot, r.certbotSure
	}
	if r.acmeFound {
		r.acme, r.acmeSure = jobSearch{words: acmeShJob, accounts: rootOnly}.in(fsys)
		tools, scheduled, sure = append(tools, "acme.sh"), scheduled && r.acme, sure && r.acmeSure
	}
	if len(tools) > 0 {
		r.facts = map[string]any{"tools": tools}
		if scheduled || sure {
			r.facts["scheduled"] = scheduled
		}
	}
	return r
}

// of tells whether the certificate of a site is renewed by itself, and whether
// that is certain; ours is false for one that certbot and acme.sh did not make.
func (r renewal) of(m webSite) (auto, sure, ours bool) {
	if c := liveCert.FindStringSubmatch(m.cert); c != nil {
		b, err := safefs.ReadFile(r.fsys, "etc/letsencrypt/renewal/"+c[1]+".conf", 1<<20)
		if errors.Is(err, fs.ErrNotExist) {
			return false, true, true // certbot no longer knows it
		}
		if err != nil {
			return false, false, true
		}
		if byHand.Match(b) && !byHook.Match(b) {
			return false, true, true
		}
		return r.certbot, r.certbot || r.certbotSure, true
	}
	if r.acmeFound && (safefs.IsRealDir(r.fsys, "root/.acme.sh/"+m.domain) || safefs.IsRealDir(r.fsys, "root/.acme.sh/"+m.domain+"_ecc")) {
		return r.acme, r.acme || r.acmeSure, true
	}
	return false, false, false
}

// ownIP is the main address of this server: sites are looked at through it, as
// "allow 127.0.0.1" would otherwise open pages that visitors do not see.
var ownIP = func() string {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return "127.0.0.1"
	}
	best := "127.0.0.1"
	for _, a := range addrs {
		p, err := netip.ParsePrefix(a.String())
		if err != nil || !p.Addr().Is4() || p.Addr().IsLoopback() || p.Addr().IsLinkLocalUnicast() {
			continue
		}
		if !p.Addr().IsPrivate() {
			return p.Addr().String()
		}
		if best == "127.0.0.1" {
			best = p.Addr().String()
		}
	}
	return best
}

// plainHosted gives the sites of a server without a control panel to the
// checks made from the outside; false when the settings could not be read.
func plainHosted(fsys fs.FS) (map[string]hostedSite, []string) {
	w := &webConf{fsys: fsys, left: maxWebTotal}
	sites, domains := map[string]hostedSite{}, []string{}
	ip := ownIP()
	for _, m := range mergeSites(w.all()) {
		sites[m.domain] = hostedSite{hosting: "physical", ssl: m.ssl, ip: firstNonEmpty(m.addr, ip), apache: m.server == "apache"}
		domains = append(domains, m.domain)
	}
	if w.nginx == nil && w.apache == nil {
		return nil, nil
	}
	return sites, domains
}
