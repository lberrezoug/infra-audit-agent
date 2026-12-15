// Package report defines the audit document written by the agent.
package report

import "time"

// SchemaVersion of the document. Minor versions only add fields
// (1.1: mail log counters and mail authentication settings;
// 1.2: integrity section and mail forwarding counters;
// 1.3: capacity facts; 1.4: application dependencies and exposure section;
// 1.5: unread facts left out instead of false, 0 or [], uploads_unreadable,
// section notes on "ok" sections that could not read everything; 1.6: IPv6
// firewall, remote backups, latest_dump_age_h counts successful backups only).
const SchemaVersion = "1.6"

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
	SchemaVersion string             `json:"schema_version"`
	AgentVersion  string             `json:"agent_version"`
	GeneratedAt   time.Time          `json:"generated_at"`
	Mode          string             `json:"mode"`
	Sections      map[string]Section `json:"sections"`
}
