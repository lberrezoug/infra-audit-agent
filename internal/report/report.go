// Package report defines the audit document written by the agent.
package report

import (
	"time"

	"agent/internal/inventory"
)

// SchemaVersion of the document. Minor versions only add fields
// (1.1: mail log counters and mail authentication settings;
// 1.2: integrity section and mail forwarding counters;
// 1.3: capacity facts; 1.4: application dependencies and exposure section;
// 1.5: unread facts left out instead of false, 0 or [], uploads_unreadable,
// section notes on "ok" sections that could not read everything; 1.6: IPv6
// firewall, remote backups, latest_dump_age_h counts successful backups only;
// 1.7: inventory and audit modules; 1.8: servers without a control panel:
// settings of nginx, Apache and PHP, exposure section, program behind each
// open port, renewal of the certificates).
const SchemaVersion = "1.8"

// Status of one section.
type Status string

const (
	StatusOK            Status = "ok"
	StatusUnknown       Status = "unknown"
	StatusNotApplicable Status = "not_applicable"
)

// Section holds the facts gathered by one collector.
type Section struct {
	Status     Status         `json:"status"`
	Facts      map[string]any `json:"facts"`
	Notes      []string       `json:"notes,omitempty"`
	DurationMs int64          `json:"duration_ms"`
}

// Document is the whole audit output.
type Document struct {
	SchemaVersion string    `json:"schema_version"`
	AgentVersion  string    `json:"agent_version"`
	GeneratedAt   time.Time `json:"generated_at"`
	Mode          string    `json:"mode"`
	// Inventory is what the first step found; Modules say which audit
	// modules ran on it and which sections each one wrote.
	Inventory *inventory.Inventory `json:"inventory,omitempty"`
	Modules   []Module             `json:"modules,omitempty"`
	Sections  map[string]Section   `json:"sections"`
}

// Module is one audit module and the sections it wrote.
type Module struct {
	Name     string   `json:"name"`
	Status   Status   `json:"status"`           // "ok" when it ran, "not_applicable" otherwise
	Reason   string   `json:"reason,omitempty"` // fixed text: why it did not run
	Sections []string `json:"sections"`
}
