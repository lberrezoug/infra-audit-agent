// Package collectors holds every fact collector of the agent.
package collectors

import (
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
// system module always runs; the others read through Plesk for now.
func Modules() []collect.Module {
	plesk := func(inv inventory.Inventory) (bool, string) {
		if inv.Has("plesk") {
			return true, ""
		}
		return false, "read through Plesk, which is not installed"
	}
	both := func(service string) func(inventory.Inventory) (bool, string) {
		return func(inv inventory.Inventory) (bool, string) {
			if ok, why := plesk(inv); !ok {
				return false, why
			}
			if !inv.Has(service) {
				return false, service + " is not installed"
			}
			return true, ""
		}
	}
	return []collect.Module{
		{Name: "system", Collectors: []collect.Collector{System{}, Security{}, Hardening{}, Integrity{}}, Applies: func(inventory.Inventory) (bool, string) { return true, "" }},
		{Name: "plesk", Collectors: []collect.Collector{Plesk{}, Backups{}}, Applies: plesk},
		{Name: "mail", Collectors: []collect.Collector{Mail{}}, Applies: both("postfix")},
		{Name: "database", Collectors: []collect.Collector{Database{}}, Applies: both("mariadb")},
		{Name: "services", Collectors: []collect.Collector{DNS{}, HA{}, Logs{}}, Applies: func(inventory.Inventory) (bool, string) { return true, "" }},
		{Name: "sites", Collectors: []collect.Collector{WordPress{}, Apps{}, Exposure{}, Web{}}, Applies: plesk},
	}
}
