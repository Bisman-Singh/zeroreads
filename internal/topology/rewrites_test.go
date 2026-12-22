package topology

import (
	"reflect"
	"testing"
)

// A transform or filter after the enforcement point that can change the text makes Loki store other
// lines than the ones the rules match there. Found by the bug hunt: nothing reported it.
func TestRewritesAfterTheEnforcementPoint(t *testing.T) {
	v, err := LoadVector([]byte(`
sources: {in: {type: stdin}}
transforms:
  prep: {type: remap, inputs: [in], source: ""}
  keep: {type: filter, inputs: [prep], condition: "true"}
  noop: {type: remap, inputs: [keep], source: " . "}
  enrich: {type: remap, inputs: [noop], source: ".message = string!(.message) + \" region=\" + string!(.region)"}
  fromfile: {type: remap, inputs: [prep], file: /etc/vector/x.vrl}
  merge: {type: reduce, inputs: [prep]}
  counts: {type: log_to_metric, inputs: [prep], metrics: []}
  before: {type: lua, inputs: [in], version: "2", source: "x"}
sinks: {loki: {type: loki, inputs: [enrich, fromfile, merge]}, prom: {type: prometheus_exporter, inputs: [counts]}}
`))
	if err != nil {
		t.Fatal(err)
	}
	got, err := v.VectorRewrites("prep")
	if err != nil || !reflect.DeepEqual(got, []string{"enrich", "fromfile", "merge"}) {
		t.Fatalf("vector: %v %v", got, err)
	}
	if got, _ := (mustVector(t, vbase)).VectorRewrites("prep"); len(got) != 0 {
		t.Fatalf("routes, log_to_metric and a remap of . change nothing: %v", got)
	}
	if _, err := v.VectorRewrites("nope"); err == nil {
		t.Fatal("unknown component accepted")
	}
	f, err := LoadFluentBit([]byte(`
pipeline:
  filters:
    - {name: modify, alias: prep, match: "kube.*"}
    - {name: grep, alias: only, match: "kube.*", regex: "log x"}
    - {name: lua, alias: enrich, match: "kube.*", call: add_region}
    - {Name: Modify, alias: rename, match_regex: "^kube\\..*$"}
    - {name: lua, alias: other, match: "raw.*", call: x}
    - {name: rewrite_tag, alias: copy, match: "kube.*"}
  outputs:
    - {name: loki, alias: loki, match: "kube.*", processors: {logs: [{name: content_modifier, action: insert, key: x, value: y}]}}
    - {name: file, alias: raw, match: "raw.*", processors: {logs: [{name: content_modifier}]}}
`))
	if err != nil {
		t.Fatal(err)
	}
	got, err = f.FluentBitRewrites("kube.*", "prep")
	if err != nil || !reflect.DeepEqual(got, []string{"enrich", "loki processors", "rename"}) {
		t.Fatalf("fluent bit: %v %v", got, err)
	}
	if _, err := f.FluentBitRewrites("kube.*", "missing"); err == nil {
		t.Fatal("unknown alias accepted")
	}
}

func mustVector(t *testing.T, conf string) *VectorConfig {
	t.Helper()
	c, err := LoadVector([]byte(conf))
	if err != nil {
		t.Fatal(err)
	}
	return c
}
