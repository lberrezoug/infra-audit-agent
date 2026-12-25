package report

import (
	"bytes"
	"fmt"
	"strings"
	"testing"
)

func appWith(packages int) map[string]any {
	list := []any{}
	for i := range packages {
		list = append(list, map[string]any{"name": fmt.Sprintf("a/package-%d", i), "version": "1.0"})
	}
	return map[string]any{"domain": "a.test", "deps": map[string]any{"status": "ok", "ecosystem": "npm", "private": 0, "packages": list}}
}

func TestFitLeavesOutTheLongestListsFirst(t *testing.T) {
	small, big := appWith(3), appWith(2000)
	doc := Document{Sections: map[string]Section{
		"system": {Status: StatusOK, Facts: map[string]any{"os": "x"}},
		"apps":   {Status: StatusOK, Facts: map[string]any{"laravel": []any{big}, "node": []any{small}}},
	}}
	for name, limits := range map[string][2]int{"bytes": {20_000, 1 << 30}, "lists and objects": {1 << 30, 100}} {
		big["deps"] = appWith(2000)["deps"]
		b, cut, err := Fit(doc, limits[0], limits[1])
		if err != nil || len(cut) != 1 || len(b) > limits[0] || containers(b) > limits[1] {
			t.Fatalf("%s: %d bytes, cut %v, %v", name, len(b), cut, err)
		}
		d := big["deps"].(map[string]any)
		if d["status"] != "too_large" || d["packages"] != nil || d["ecosystem"] != "npm" || small["deps"].(map[string]any)["status"] != "ok" {
			t.Errorf("%s: %v", name, d)
		}
	}
}

func TestFitThenLeavesOutTheLargestSection(t *testing.T) {
	doc := Document{Sections: map[string]Section{
		"system": {Status: StatusOK, Facts: map[string]any{"os": "x"}},
		"web":    {Status: StatusOK, Facts: map[string]any{"sites": strings.Repeat("a", 5000)}},
	}}
	b, cut, err := Fit(doc, 2000, MaxContainers)
	if err != nil || len(cut) != 1 || cut[0] != "web" || len(b) > 2000 {
		t.Fatalf("cut %v, %d bytes, %v", cut, len(b), err)
	}
	if w := doc.Sections["web"]; w.Status != StatusUnknown || len(w.Notes) != 1 || doc.Sections["system"].Status != StatusOK {
		t.Errorf("%+v", doc.Sections)
	}
}

func TestFitLeavesAnOrdinaryAuditAsItIs(t *testing.T) {
	doc := Document{Sections: map[string]Section{"apps": {Status: StatusOK, Facts: map[string]any{"node": []any{appWith(5)}}}}}
	want, _ := Encode(doc)
	if b, cut, err := Fit(doc, MaxBytes, MaxContainers); err != nil || cut != nil || !bytes.Equal(b, want) {
		t.Errorf("cut %v, %v", cut, err)
	}
}

func TestBracketsInANameAreNotLists(t *testing.T) {
	b := []byte(`{"a[": ["\\\"[{", {"x": "{{{\\"}], "y": "["}`)
	if n := containers(b); n != 3 {
		t.Errorf("%d lists and objects, want 3", n)
	}
}
