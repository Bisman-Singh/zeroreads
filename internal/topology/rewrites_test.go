package topology

import (
	"reflect"
	"slices"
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

// A Collector processor after the enforcement point, in its pipeline or one the records reach through
// a connector, can change the body or the attribute the rules are scoped by, unless it is one known
// not to. Found by the 0.1.3 checks: none was reported.
func TestCollectorRewritesAfterTheEnforcementPoint(t *testing.T) {
	c, err := Load([]byte(`
receivers: {otlp: {protocols: {grpc: {}}}}
processors:
  transform/prep: {}
  batch: {}
  batch/2: {}
  memory_limiter: {}
  k8sattributes: {}
  drain: {}
  transform/enrich: {}
  resource/tags: {attributes: [{key: team, value: pay, action: upsert}]}
  resource/rename: {attributes: [{key: service.name, value: other, action: upsert}]}
  resource/drop: {attributes: [{pattern: "^service\\..*", action: delete}]}
  resourcedetection: {detectors: [env]}
  resourcedetection/keep: {detectors: [env], override: false}
  attributes: {}
  transform/metrics: {}
connectors: {forward: {}, count: {}}
exporters: {otlp_http/loki: {endpoint: http://loki}, otlp_http/m: {endpoint: http://m}}
service:
  pipelines:
    logs: {receivers: [otlp], processors: [transform/enrich, transform/prep, batch, memory_limiter, k8sattributes, drain, resource/tags, resource/rename], exporters: [forward, count]}
    logs/out: {receivers: [forward], processors: [batch/2, resource/drop, resourcedetection, resourcedetection/keep, attributes], exporters: [otlp_http/loki]}
    metrics: {receivers: [count], processors: [transform/metrics], exporters: [otlp_http/m]}
`))
	if err != nil {
		t.Fatal(err)
	}
	got, err := c.Rewrites("logs", 1, "service.name")
	want := []string{"attributes", "resource/drop", "resource/rename", "resourcedetection"}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v %v, want %v", got, err, want)
	}
	if got, err := c.Rewrites("logs", 1, "team"); err != nil || !slices.Contains(got, "resource/tags") || slices.Contains(got, "resource/rename") {
		t.Fatalf("scoped by team: %v %v", got, err)
	}
	if got, _ := c.Rewrites("logs", -1, "service.name"); !slices.Contains(got, "transform/enrich") || !slices.Contains(got, "transform/prep") {
		t.Fatalf("straight after the receivers: %v", got)
	}
	if _, err := c.Rewrites("logs", 9, "service.name"); err == nil {
		t.Fatal("a processor index outside the pipeline was accepted")
	}
}

// The Collector expands ${...} in every string value, so a resource action key or a
// resourcedetection override written with one can be the scope attribute or true when it runs.
func TestCollectorProviderSyntaxMayRewrite(t *testing.T) {
	c, err := Load([]byte(`
receivers: {otlp: {protocols: {http: {}}}}
processors:
  batch: {}
  resource/env: {attributes: [{key: "${env:K}", action: upsert, value: other}]}
  resource/escaped: {attributes: [{key: "$${env:K}", action: upsert, value: other}]}
  resource/team: {attributes: [{key: team, action: upsert, value: pay}]}
  resourcedetection/env: {detectors: [env], override: "${env:O}"}
  resourcedetection/string: {detectors: [env], override: "false"}
  resourcedetection/keep: {detectors: [env], override: false}
exporters: {otlp_http/loki: {endpoint: http://loki/otlp}}
service:
  pipelines:
    logs:
      receivers: [otlp]
      processors: [batch, resource/env, resource/escaped, resource/team, resourcedetection/env, resourcedetection/string, resourcedetection/keep]
      exporters: [otlp_http/loki]
`))
	if err != nil {
		t.Fatal(err)
	}
	got, err := c.Rewrites("logs", 0, "service.name")
	want := []string{"resource/env", "resource/escaped", "resourcedetection/env", "resourcedetection/string"}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v %v, want %v", got, err, want)
	}
}

// Pass-through means a record leaves as it entered or not at all: neither its text nor its scope
// changes. Each runtime's filters that only drop pass; a step that adds a field does not.
func TestPassThroughOnlyDropsOrChecks(t *testing.T) {
	c, err := Load([]byte(`
receivers: {otlp: {protocols: {grpc: {}}}}
processors:
  transform/prep: {}
  filter/debug: {logs: {log_record: ['severity_number < SEVERITY_NUMBER_INFO']}}
  batch: {}
exporters: {otlp_http/loki: {endpoint: http://loki}}
service:
  pipelines:
    logs: {receivers: [otlp], processors: [transform/prep, filter/debug, batch], exporters: [otlp_http/loki]}
`))
	if err != nil {
		t.Fatal(err)
	}
	if got, err := c.Rewrites("logs", 0, "service.name"); err != nil || len(got) != 0 {
		t.Errorf("collector filter: %v %v, want none", got, err)
	}
	v := mustVector(t, `
sources: {in: {type: stdin}}
transforms:
  prep: {type: remap, inputs: [in], source: ""}
  only: {type: filter, inputs: [prep], condition: "true"}
  rated: {type: sample, inputs: [only], rate: 10}
  named: {type: sample, inputs: [only], rate: 10, sample_rate_key: "${KEY}"}
  plain: {type: sample, inputs: [only], rate: 10, sample_rate_key: ""}
sinks: {loki: {type: loki, inputs: [rated, named, plain]}}
`)
	if got, err := v.VectorRewrites("prep"); err != nil || !reflect.DeepEqual(got, []string{"named", "rated"}) {
		t.Errorf("vector: %v %v, want the samples that add a sample rate field", got, err)
	}
	f, err := LoadFluentBit([]byte(`
pipeline:
  filters:
    - {name: modify, alias: prep, match: app}
    - {name: grep, alias: only, match: app, regex: "log x"}
    - {name: expect, alias: warns, match: app, key_exists: msg}
    - {name: expect, alias: exits, match: app, key_exists: msg, action: Exit}
    - {name: expect, alias: marks, match: app, key_exists: msg, action: result_key}
    - {name: expect, alias: shouts, match: app, key_exists: msg, Action: RESULT_KEY}
    - {name: expect, alias: env, match: app, key_exists: msg, action: "${ACTION}"}
  outputs:
    - {name: loki, alias: loki, match: app}
`))
	if err != nil {
		t.Fatal(err)
	}
	if got, err := f.FluentBitRewrites("app", "prep"); err != nil || !reflect.DeepEqual(got, []string{"env", "marks", "shouts"}) {
		t.Errorf("fluent bit: %v %v, want the expect filters that add a result key", got, err)
	}
}
