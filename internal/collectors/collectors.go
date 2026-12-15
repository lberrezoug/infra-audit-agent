// Package collectors holds every fact collector of the agent.
package collectors

import "agent/internal/collect"

// All returns the collectors in the order they run. Web runs last so that
// the observation of PHP workers covers the whole audit.
func All() []collect.Collector {
	return []collect.Collector{System{}, Security{}, Plesk{}, WordPress{}, Mail{}, Database{}, Backups{}, Apps{}, Exposure{}, Integrity{}, Web{}}
}
