// Package collectors holds every fact collector of the agent.
package collectors

import (
	"strings"

	"agent/internal/collect"
	"agent/internal/inventory"
)

// All returns the collectors in the order they run. Web runs last so that
// the observation of PHP workers covers the whole audit.
func All() []collect.Collector {
	var all []collect.Collector
	for _, m := range Modules() {
		all = append(all, m.Collectors...)
	}
	return all
}

// Modules returns the audit modules, in the order they run (COL-10). The
// system, software, backups and services modules read the system itself; mail,
// database and sites read it through Plesk when it is there. Another control
// panel writes these settings its own way: they are then left alone.
func Modules() []collect.Module {
	plesk := func(inv inventory.Inventory) (bool, string) {
		if inv.Has("plesk") {
			return true, ""
		}
		return false, "read through Plesk, which is not installed"
	}
	known := func(services ...string) func(inventory.Inventory) (bool, string) {
		return func(inv inventory.Inventory) (bool, string) {
			if !inv.Has("plesk") && inv.OtherPanel() {
				return false, "managed by another control panel"
			}
			for _, s := range services {
				if inv.Has(s) {
					return true, ""
				}
			}
			return len(services) == 0, strings.Join(services, " or ") + " is not installed"
		}
	}
	always := func(inventory.Inventory) (bool, string) { return true, "" }
	return []collect.Module{
		{Name: "system", Collectors: []collect.Collector{System{}, Security{}, Hardening{}, Integrity{}}, Applies: always},
		{Name: "software", Collectors: []collect.Collector{Software{}}, Applies: always},
		{Name: "plesk", Collectors: []collect.Collector{Plesk{}}, Applies: plesk},
		{Name: "backups", Collectors: []collect.Collector{Backups{}}, Applies: known()},
		{Name: "mail", Collectors: []collect.Collector{Mail{}}, Applies: known("postfix")},
		{Name: "database", Collectors: []collect.Collector{Database{}}, Applies: known("mariadb")},
		{Name: "services", Collectors: []collect.Collector{DNS{}, HA{}, Logs{}}, Applies: always},
		{Name: "sites", Collectors: []collect.Collector{WordPress{}, Apps{}, Exposure{}, Web{}}, Applies: known("plesk", "nginx", "apache")},
	}
}
