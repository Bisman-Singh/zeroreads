package topology

import (
	"reflect"
	"sort"
	"testing"
)

const fbconf = `
pipeline:
  filters:
    - {name: kubernetes, match: "kube.*", alias: k8s}
    - {name: log_to_metrics, match: "kube.*", alias: counts}
    - {name: rewrite_tag, match: "other.*", alias: unrelated}
  outputs:
    - {name: loki, match: "kube.*", alias: loki}
    - {name: file, match: "*", alias: archive}
    - {name: stdout, match_regex: "^kube\\.app\\..*$", alias: debug}
    - {name: es, match: "audit.*", alias: audit}
`

func TestFluentBitDownstream(t *testing.T) {
	c, err := LoadFluentBit([]byte(fbconf))
	if err != nil {
		t.Fatal(err)
	}
	outs, derived, err := c.FluentBitDownstream("kube.app.*", "k8s")
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for id := range outs {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	if !reflect.DeepEqual(ids, []string{"archive", "debug", "loki"}) {
		t.Fatalf("outputs %v", ids)
	}
	if !reflect.DeepEqual(derived, []string{"counts"}) {
		t.Fatalf("derived %v", derived)
	}
	if _, _, err := c.FluentBitDownstream("kube.*", "missing"); err == nil {
		t.Fatal("unknown alias accepted")
	}
}

// Fluent Bit reads property names case-insensitively (5.1.2 routes an output written
// "Match: app"). Found by the v1 audit: such an output was classed as receiving nothing, so it
// needed no evidence and was never a gap.
func TestFluentBitPropertyNamesIgnoreCase(t *testing.T) {
	c, err := LoadFluentBit([]byte(`
pipeline:
  filters:
    - {Name: kubernetes, Match: "kube.*", Alias: k8s}
    - {Name: Log_To_Metrics, Match: "kube.*", Alias: counts}
  outputs:
    - {Name: file, Match: "*", Alias: archive}
    - {NAME: es, MATCH_REGEX: "^kube\\..*$", ALIAS: search}
    - {name: stdout, alias: nothing}
`))
	if err != nil {
		t.Fatal(err)
	}
	outs, derived, err := c.FluentBitDownstream("kube.app.*", "k8s")
	if err != nil {
		t.Fatal(err)
	}
	if len(outs) != 2 || outs["archive"] != "file" || outs["search"] != "es" || !reflect.DeepEqual(derived, []string{"counts"}) {
		t.Fatalf("outputs %v, derived %v", outs, derived)
	}
}

// Fluent Bit 5.1.2 matches the section names includes, pipeline, filters and outputs and the
// processor group logs case-insensitively, and runs what any spelling holds.
func TestFluentBitSectionNamesIgnoreCase(t *testing.T) {
	for _, key := range []string{"includes", "Includes", "INCLUDES"} {
		cfg := key + ":\n  - /w/extra.yaml\npipeline:\n  filters: [{name: modify, alias: prep, match: app}]\n  outputs: [{name: loki, match: app}]\n"
		if _, err := LoadFluentBit([]byte(cfg)); err == nil {
			t.Errorf("%s: accepted, though Fluent Bit follows it", key)
		}
	}
	for _, keys := range [][3]string{{"Pipeline", "Filters", "Outputs"}, {"PIPELINE", "FILTERS", "OUTPUTS"}} {
		c, err := LoadFluentBit([]byte(keys[0] + `:
  ` + keys[1] + `:
    - {name: modify, alias: prep, match: app}
    - {name: lua, alias: enrich, match: app, call: x}
  ` + keys[2] + `:
    - {name: loki, alias: loki, match: app, processors: {Logs: [{name: content_modifier, action: insert, key: x, value: y}]}}
`))
		if err != nil {
			t.Fatalf("%v: %v", keys, err)
		}
		outs, _, err := c.FluentBitDownstream("app", "prep")
		if err != nil || outs["loki"] != "loki" {
			t.Errorf("%v: outputs %v %v", keys, outs, err)
		}
		got, err := c.FluentBitRewrites("app", "prep")
		if err != nil || !reflect.DeepEqual(got, []string{"enrich", "loki processors"}) {
			t.Errorf("%v: rewrites %v %v", keys, got, err)
		}
	}
	c, err := LoadFluentBit([]byte("pipeline:\n  outputs: [{name: loki, alias: loki, match: app, processors: {Logs: [{name: content_modifier}]}}]\n"))
	if err != nil {
		t.Fatal(err)
	}
	if got, err := c.FluentBitRewrites("app", ""); err != nil || !reflect.DeepEqual(got, []string{"loki processors"}) {
		t.Errorf("processors written Logs: %v %v", got, err)
	}
	// A later file's spelling replaces an earlier one's, as the same section does.
	c, err = LoadFluentBit([]byte("pipeline:\n  outputs: [{name: loki, alias: old, match: app}]\n"), []byte("Pipeline:\n  Outputs: [{name: loki, alias: new, match: app}]\n"))
	if err != nil {
		t.Fatal(err)
	}
	if outs, _, _ := c.FluentBitDownstream("app", ""); len(outs) != 1 || outs["new"] == "" {
		t.Errorf("merged outputs %v", outs)
	}
}

// Two spellings of one name in the same map are both read by Fluent Bit, which one map key cannot
// say, so they are refused.
func TestFluentBitRefusesNamesThatDifferInCase(t *testing.T) {
	for name, cfg := range map[string]string{
		"sections":   "pipeline:\n  outputs: [{name: loki, match: app}]\nPipeline:\n  outputs: [{name: file, match: app}]\n",
		"lists":      "pipeline:\n  outputs: [{name: loki, match: app}]\n  Outputs: [{name: file, match: app}]\n",
		"properties": "pipeline:\n  outputs: [{name: loki, match: other, Match: app}]\n",
		"processors": "pipeline:\n  outputs: [{name: loki, match: app, processors: {logs: [], LOGS: [{name: content_modifier}]}}]\n",
	} {
		if _, err := LoadFluentBit([]byte(cfg)); err == nil {
			t.Errorf("%s: two spellings accepted", name)
		}
	}
}
