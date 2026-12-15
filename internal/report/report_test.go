package report

import (
	"encoding/json"
	"testing"
	"time"
)

func TestJSONShape(t *testing.T) {
	d := Document{SchemaVersion: SchemaVersion, AgentVersion: "dev", Mode: "audit", GeneratedAt: time.Unix(0, 0).UTC(),
		Sections: map[string]Section{"system": {Status: StatusOK, Facts: map[string]any{"cpus": 4}, DurationMs: 3}}}
	b, err := json.Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	_ = json.Unmarshal(b, &m)
	for _, k := range []string{"schema_version", "agent_version", "generated_at", "mode", "sections"} {
		if _, ok := m[k]; !ok {
			t.Errorf("missing %s in %s", k, b)
		}
	}
	sec := m["sections"].(map[string]any)["system"].(map[string]any)
	for _, k := range []string{"status", "facts", "duration_ms"} {
		if _, ok := sec[k]; !ok {
			t.Errorf("missing section key %s", k)
		}
	}
}
