package collectors

import (
	"agent/internal/probe"
	"context"
	"fmt"
	"sort"
	"time"

	"agent/internal/collect"
	"agent/internal/exposure"
)

const (
	// maxExposureSites bounds the sites examined from the outside; those after
	// are "skipped".
	maxExposureSites = 500
	// exposureBudget bounds the whole section; sites left are "skipped".
	exposureBudget = 5 * time.Minute
	// siteBudget bounds the probes of one site.
	siteBudget = 30 * time.Second
)

// Exposure reports what anyone on the Internet sees of each site: sensitive
// files handed out, information pages and protection headers.
type Exposure struct{}

func (Exposure) Name() string               { return "exposure" }
func (Exposure) Applies(e collect.Env) bool { return e.HasPlesk }

func (Exposure) Collect(ctx context.Context, d collect.Deps) (map[string]any, error) {
	if d.Probe == nil {
		return nil, fmt.Errorf("no prober")
	}
	hosted, domains := hostedSites(ctx, d)
	if domains == nil {
		return nil, fmt.Errorf("hosted domains could not be listed")
	}
	ctx, cancel := context.WithTimeout(ctx, exposureBudget)
	defer cancel()
	end, examined := time.Now().Add(exposureBudget), 0
	sites := make([]any, len(domains))
	looked := map[int]exposure.Site{}
	hostedLeft := 0
	for _, dom := range domains {
		if h, ok := hosted[dom]; ok && h.hosting == "physical" {
			hostedLeft++
		}
	}
	order := inTurn(domains, hosted)
	for _, i := range order {
		dom := domains[i]
		h, ok := hosted[dom]
		switch {
		case !ok || h.hosting == "unknown":
			sites[i] = map[string]any{"domain": dom, "status": "unknown"}
			continue
		case h.hosting == "none":
			sites[i] = map[string]any{"domain": dom, "status": "no_hosting"}
			continue
		case ctx.Err() != nil:
			sites[i] = map[string]any{"domain": dom, "status": "skipped"}
			continue
		}
		if examined++; examined > maxExposureSites {
			sites[i] = map[string]any{"domain": dom, "status": "skipped"}
			continue
		}
		// Slow sites do not take the time of those that come after.
		siteCtx, done := context.WithTimeout(ctx, fairShare(time.Until(end), min(hostedLeft, maxExposureSites+1-examined), siteBudget))
		hostedLeft--
		looked[i] = exposure.Look(siteCtx, siteProber(d.Probe, h.ssl), h.ip, dom, exposure.Common)
		done()
	}
	// Some answers were missing (a busy site, a slow firewall): once more, when
	// every site had its turn, so that slow ones do not take the time of the others.
	retries := 0
	for _, r := range looked {
		if !r.Reachable || r.Errors > 0 {
			retries++
		}
	}
	for _, i := range order {
		dom := domains[i]
		r, ok := looked[i]
		if !ok || (r.Reachable && r.Errors == 0) || ctx.Err() != nil {
			continue
		}
		siteCtx, done := context.WithTimeout(ctx, fairShare(time.Until(end), retries, 2*siteBudget)) // more time: a slow page is often the cause
		slow := siteProber(d.Probe, hosted[dom].ssl)
		if sl, ok := slow.(interface{ Slower(int) probe.Prober }); ok {
			slow = sl.Slower(3)
		}
		retries--
		if again := exposure.Look(siteCtx, slow, hosted[dom].ip, dom, exposure.Common); again.Reachable && (!r.Reachable || again.Errors < r.Errors) {
			looked[i] = again
		}
		done()
	}
	for i, dom := range domains {
		r, ok := looked[i]
		if !ok {
			continue
		}
		s := map[string]any{"domain": dom, "status": "unreachable", "ssl": hosted[dom].ssl}
		if r.Reachable {
			status := "ok"
			if r.Errors > 0 {
				status = "partial" // some answers are missing: nothing found is not proof
			}
			s["status"], s["catch_all"], s["files"], s["info_pages"], s["headers"], s["probe_errors"] =
				status, r.CatchAll, toAny(r.Files), toAny(r.InfoPages), r.Headers, r.Errors
			if len(r.Failed) > 0 {
				s["probe_failed"] = toAny(r.Failed)
			}
			if r.Maintenance != 0 {
				s["maintenance"] = r.Maintenance
			}
		}
		sites[i] = s
	}
	return map[string]any{"sites": sites}, nil
}

// inTurn gives the order of the domains: the first one of every customer, then
// the second ones. A customer with hundreds of slow domains delays
// the second try of the others at most.
func inTurn(domains []string, hosted map[string]hostedSite) []int {
	seen, rank, order := map[string]int{}, make([]int, len(domains)), make([]int, len(domains))
	for i, dom := range domains {
		c := hosted[dom].customer(dom)
		order[i], rank[i] = i, seen[c]
		seen[c]++
	}
	sort.SliceStable(order, func(a, b int) bool { return rank[order[a]] < rank[order[b]] })
	return order
}
