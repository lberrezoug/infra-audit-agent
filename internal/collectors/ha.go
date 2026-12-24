package collectors

import (
	"context"
	"encoding/xml"
	"io/fs"
	"strings"

	"agent/internal/collect"
	"agent/internal/safefs"
)

// HA reports whether this server is one node of a high-availability cluster
// (Plesk with Pacemaker and Corosync) and the state of its nodes. The names
// of the nodes and the addresses they share stay on the server.
type HA struct{}

func (HA) Name() string             { return "ha" }
func (HA) Applies(collect.Env) bool { return true }

// crmStatus is the part of "crm_mon -1 --output-as=xml" that is read.
type crmStatus struct {
	XMLName xml.Name `xml:"pacemaker-result"`
	Summary struct {
		DC struct {
			Quorum string `xml:"with_quorum,attr"`
		} `xml:"current_dc"`
		Options struct {
			Fencing     string `xml:"stonith-enabled,attr"`
			Maintenance string `xml:"maintenance-mode,attr"`
		} `xml:"cluster_options"`
	} `xml:"summary"`
	Nodes []struct {
		Online      string `xml:"online,attr"`
		Standby     string `xml:"standby,attr"`
		Maintenance string `xml:"maintenance,attr"`
		Unclean     string `xml:"unclean,attr"`
		Running     int    `xml:"resources_running,attr"`
	} `xml:"nodes>node"`
	Failures []struct{} `xml:"failures>failure"`
}

func (HA) Collect(ctx context.Context, d collect.Deps) (map[string]any, error) {
	exists := func(p string) bool { _, err := fs.Stat(d.FS, p); return err == nil }
	f := map[string]any{
		"plesk_ha": false,
		"cluster":  exists("etc/corosync/corosync.conf") && exists("usr/sbin/crm_mon"),
	}
	if b, err := safefs.ReadFile(d.FS, "usr/local/psa/admin/conf/panel.ini", 1<<20); err == nil {
		f["plesk_ha"] = pleskHA(string(b))
	}
	if f["cluster"] == false {
		return f, nil
	}
	out, err := run(ctx, d, "cluster-status")
	var s crmStatus
	if err != nil || xml.Unmarshal(out, &s) != nil {
		return f, collect.Partial("the state of the cluster could not be read")
	}
	online, active, waiting := 0, 0, 0
	for _, n := range s.Nodes {
		if n.Online != "true" || n.Unclean == "true" {
			continue
		}
		online++
		if n.Running > 0 {
			active++
		}
		if n.Standby == "true" || n.Maintenance == "true" {
			waiting++
		}
	}
	f["nodes"], f["nodes_online"], f["nodes_active"], f["nodes_held"] = len(s.Nodes), online, active, waiting
	f["quorum"] = s.Summary.DC.Quorum == "true"
	f["fencing"] = s.Summary.Options.Fencing == "true"
	f["maintenance"] = s.Summary.Options.Maintenance == "true"
	f["failures"] = len(s.Failures)
	return f, nil
}

// pleskHA reads "enablePleskHA" in the section [webserver] of panel.ini.
func pleskHA(ini string) bool {
	section, on := "", false
	for _, l := range strings.Split(ini, "\n") {
		l = strings.TrimSpace(l)
		if strings.HasPrefix(l, "[") {
			section = strings.ToLower(strings.Trim(l, "[] "))
			continue
		}
		k, v, ok := strings.Cut(l, "=")
		if !ok || section != "webserver" || !strings.EqualFold(strings.TrimSpace(k), "enablePleskHA") {
			continue
		}
		v, _, _ = strings.Cut(v, ";")
		switch strings.ToLower(strings.Trim(strings.TrimSpace(v), `"'`)) {
		case "true", "1", "on", "yes":
			on = true
		default:
			on = false
		}
	}
	return on
}
