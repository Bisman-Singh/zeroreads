package topology

import "testing"

// A pipeline written as a provider reference is refused on its own, not only when a connector
// happens to lead into it: read as an empty pipeline it would have no exporters, so nothing behind
// the enforcement point would be checked.
func TestProviderPipelineIsRefusedWithoutAConnector(t *testing.T) {
	conf := `
receivers: {otlp: {}}
exporters: {otlp_http/loki: {}}
service:
  pipelines:
    logs: ${file:logs-pipeline.yaml}
`
	if _, err := Load([]byte(conf)); err == nil {
		t.Fatal("a pipeline from a provider was read as an empty pipeline")
	}
}

// A lua transform after the enforcement point can rewrite every event.
func TestVectorLuaAfterTheEnforcementPointIsARewrite(t *testing.T) {
	v, err := LoadVector([]byte(`
sources: {in: {type: stdin}}
transforms:
  prep: {type: remap, inputs: [in], source: ""}
  script: {type: lua, inputs: [prep], version: "2", hooks: {process: "function (event, emit) emit(event) end"}}
sinks: {loki: {type: loki, inputs: [script]}}
`))
	if err != nil {
		t.Fatal(err)
	}
	if got, err := v.VectorRewrites("prep"); err != nil || len(got) != 1 || got[0] != "script" {
		t.Fatalf("rewrites %v, %v", got, err)
	}
}

// The Collector accepts an action with both key and pattern, and a delete by pattern can remove
// service.name whatever the key says.
func TestResourcePatternWithAKeyIsARewrite(t *testing.T) {
	c, err := Load([]byte(`
receivers: {otlp: {protocols: {grpc: {}}}}
processors:
  transform/prep: {}
  resource/both: {attributes: [{key: team, pattern: "^service\\..*", action: delete}]}
exporters: {otlp_http/loki: {endpoint: http://loki}}
service:
  pipelines:
    logs: {receivers: [otlp], processors: [transform/prep, resource/both], exporters: [otlp_http/loki]}
`))
	if err != nil {
		t.Fatal(err)
	}
	if got, err := c.Rewrites("logs", 0, "service.name"); err != nil || len(got) != 1 || got[0] != "resource/both" {
		t.Fatalf("rewrites %v, %v", got, err)
	}
}

// Every component on the pass-through lists, after the enforcement point, is not a rewrite. A Vector
// sample passes only with sample_rate_key empty, as it adds the rate to each event otherwise.
func TestEveryPassThroughStaysPassThrough(t *testing.T) {
	v, err := LoadVector([]byte(`
sources: {in: {type: stdin}}
transforms:
  prep: {type: remap, inputs: [in], source: ""}
  f: {type: filter, inputs: [prep], condition: "true"}
  r: {type: route, inputs: [f], route: {a: "true"}}
  x: {type: exclusive_route, inputs: [r.a], routes: [{name: b, condition: "true"}]}
  s: {type: sample, inputs: [x.b], rate: 1, sample_rate_key: ""}
  th: {type: throttle, inputs: [s], threshold: 100, window_secs: 1}
  d: {type: dedupe, inputs: [th]}
sinks: {loki: {type: loki, inputs: [d]}}
`))
	if err != nil {
		t.Fatal(err)
	}
	if got, err := v.VectorRewrites("prep"); err != nil || len(got) != 0 {
		t.Fatalf("vector: %v %v", got, err)
	}
	f, err := LoadFluentBit([]byte(`
pipeline:
  filters:
    - {name: modify, alias: prep, match: "kube.*"}
    - {Name: Grep, alias: g, match: "kube.*", regex: "log x"}
    - {name: throttle, alias: th, match: "kube.*", rate: 100}
    - {name: expect, alias: e, match: "kube.*", key_exists: log}
  outputs:
    - {name: loki, alias: loki, match: "kube.*"}
`))
	if err != nil {
		t.Fatal(err)
	}
	if got, err := f.FluentBitRewrites("kube.*", "prep"); err != nil || len(got) != 0 {
		t.Fatalf("fluent bit: %v %v", got, err)
	}
	c, err := Load([]byte(`
receivers: {otlp: {protocols: {grpc: {}}}}
processors: {transform/prep: {}, batch: {}, memory_limiter: {}, filter: {}, k8sattributes: {}, drain: {}}
exporters: {otlp_http/loki: {endpoint: http://loki}}
service:
  pipelines:
    logs: {receivers: [otlp], processors: [transform/prep, batch, memory_limiter, filter, k8sattributes, drain], exporters: [otlp_http/loki]}
`))
	if err != nil {
		t.Fatal(err)
	}
	if got, err := c.Rewrites("logs", 0, "service.name"); err != nil || len(got) != 0 {
		t.Fatalf("collector: %v %v", got, err)
	}
}
