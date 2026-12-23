package app

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Each transform or filter after the enforcement point that can change the text is a gap with its own
// key. Found by the bug hunt: a remap rewriting the message after the point was not reported.
func TestRewritesAfterTheEnforcementPointAreGaps(t *testing.T) {
	d := t.TempDir()
	vec, fb := filepath.Join(d, "vector.yaml"), filepath.Join(d, "fluent-bit.yaml")
	for p, s := range map[string]string{
		vec: "sources: {in: {type: stdin}}\ntransforms:\n  prep: {type: remap, inputs: [in], source: \"\"}\n" +
			"  enrich: {type: remap, inputs: [prep], source: \".message = .message + \\\" x\\\"\"}\nsinks: {loki: {type: loki, inputs: [enrich]}}\n",
		fb: "pipeline:\n  filters:\n    - {name: modify, alias: prep, match: \"kube.*\"}\n    - {name: lua, alias: enrich, match: \"kube.*\", call: f}\n" +
			"  outputs: [{name: loki, alias: loki, match: \"kube.*\"}]\n",
	} {
		if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range []*Config{
		{Runtime: "vector", Vector: VectorConfig{ConfigFiles: []string{vec}, After: "prep", Sinks: map[string]Sink{"loki": {Loki: true}}}},
		{Runtime: "fluentbit", FluentBit: FluentBitConfig{ConfigFiles: []string{fb}, Match: "kube.*", After: "prep", Sinks: map[string]Sink{"loki": {Loki: true}}}},
	} {
		gaps, err := c.topologyGaps(&Report{})
		if err != nil || len(gaps) != 1 || gaps[0].Key != "rewrite:enrich" || !strings.Contains(gaps[0].Reason, "can change the lines") {
			t.Errorf("%s: %v %+v", c.Runtime, err, gaps)
		}
	}
}

// The same for the Collector: a processor after the enforcement point is a gap unless it is known to
// pass records on unchanged. The e2e pipeline, a drain processor after the point, has none.
func TestCollectorRewritesAfterTheEnforcementPointAreGaps(t *testing.T) {
	d := t.TempDir()
	col := filepath.Join(d, "collector.yaml")
	for _, c := range []struct {
		processors, want string
	}{
		{"[transform/prep, drain, batch]", ""},
		{"[transform/prep, drain, transform/enrich]", "rewrite:transform/enrich"},
	} {
		yaml := "receivers: {otlp: {protocols: {grpc: {}}}}\nprocessors: {transform/prep: {}, drain: {}, batch: {}, transform/enrich: {}}\n" +
			"exporters: {otlp_http/loki: {endpoint: http://loki/otlp}}\n" +
			"service: {pipelines: {logs: {receivers: [otlp], processors: " + c.processors + ", exporters: [otlp_http/loki]}}}\n"
		if err := os.WriteFile(col, []byte(yaml), 0o600); err != nil {
			t.Fatal(err)
		}
		cfg := &Config{Runtime: "collector", Scope: ScopeConfig{OTelAttribute: "service.name"},
			Collector: CollectorConfig{ConfigFiles: []string{col}, Pipeline: "logs", After: "transform/prep", Sinks: map[string]Sink{"otlp_http/loki": {Loki: true}}}}
		gaps, err := cfg.topologyGaps(&Report{})
		var keys []string
		for _, g := range gaps {
			keys = append(keys, g.Key)
		}
		if err != nil || strings.Join(keys, ",") != c.want {
			t.Errorf("%s: %v %v, want %q", c.processors, err, keys, c.want)
		}
	}
}
