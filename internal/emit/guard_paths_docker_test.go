//go:build docker

package emit

import "testing"

// Every rule's text path gets the line guard, not only the first rule's: a structured service's
// field rule and a plain-text rule run side by side in the real Fluent Bit.
func TestFluentBitGuardsEveryTextPath(t *testing.T) {
	rules := []Rule{
		{ID: "r-plain", ScopeAttr: "service.name", ScopeValue: "checkout", Language: `\A(?:INFO|WARN): tick [0-9]+\z`, Action: "drop"},
		{ID: "r-field", ScopeAttr: "service.name", ScopeValue: "orders", Field: "msg", Language: `\A(?:INFO|WARN): tick [0-9]+\z`, Action: "drop"},
	}
	cfg, err := FluentBit([][]byte{[]byte(fluentBitUserConfig)}, fluentBitTarget(), rules, Enforce)
	if err != nil {
		t.Fatal(err)
	}
	recs := []record{
		{service: "checkout", text: "INFO: tick 1"}, {service: "checkout", text: "WARN: tick 2"},
		{service: "orders", text: "INFO: tick 3", mapBody: true}, {service: "orders", text: "WARN: tick 4", mapBody: true},
	}
	got, _ := runFluentBit(t, cfg, recs)
	delivered := map[string]bool{}
	for _, r := range got {
		if r.stream == "app" {
			delivered[r.text] = true
		}
	}
	for text, want := range map[string]bool{"INFO: tick 1": false, "WARN: tick 2": true, "INFO: tick 3": false, "WARN: tick 4": true} {
		if delivered[text] != want {
			t.Errorf("%q delivered=%v, want %v", text, delivered[text], want)
		}
	}
}
