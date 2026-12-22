package app

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Bisman-Singh/zeroreads/internal/analyze"
	"github.com/Bisman-Singh/zeroreads/internal/emit"
	"github.com/Bisman-Singh/zeroreads/internal/topology"
)

// deployable is a configuration per runtime, each with a pipeline file of its own.
func deployable(t *testing.T) map[string]*Config {
	t.Helper()
	out := map[string]*Config{}
	for runtime, c := range map[string]struct{ pipeline, config string }{
		"collector": {"receivers: {otlp: {protocols: {grpc: {}}}}\nprocessors: {batch: {}}\nexporters: {otlp_http/loki: {endpoint: http://loki:3100/otlp}, otlp_http/metrics: {endpoint: http://prom:9090/api/v1/otlp}}\n" +
			"service: {pipelines: {logs: {receivers: [otlp], processors: [batch], exporters: [otlp_http/loki]}}}\n",
			"collector: {config_files: [FILE], pipeline: logs, after: batch, measure_exporters: [otlp_http/metrics], aggregate_exporters: [otlp_http/metrics], sinks: {otlp_http/loki: {loki: true}}}\n"},
		"vector": {"sources: {in: {type: stdin}}\ntransforms: {prep: {type: remap, inputs: [in], source: '.x = 1'}}\nsinks: {loki: {type: loki, inputs: [prep], endpoint: http://loki:3100}}\n",
			"vector: {config_files: [FILE], after: prep, scope_path: .service, text_path: .message, measure_sink: {type: blackhole}, sinks: {loki: {loki: true}}}\n"},
		"fluentbit": {"Pipeline:\n  Inputs: [{Name: dummy, Tag: app}]\n  Filters: [{Name: modify, Alias: prep, Match: '*', Add: x 1}]\n  Outputs: [{Name: loki, Alias: loki, Match: app}]\n",
			"fluentbit: {config_files: [FILE], match: app, after: prep, scope_key: service, text_key: [log], metrics_tag: m, sinks: {loki: {loki: true}}}\n"},
	} {
		dir := t.TempDir()
		pipeline, config := filepath.Join(dir, "pipeline.yaml"), filepath.Join(dir, "zeroreads.yaml")
		for name, body := range map[string]string{pipeline: c.pipeline,
			config: "loki: {url: http://loki:3100}\nruntime: " + runtime + "\n" + strings.Replace(c.config, "FILE", pipeline, 1)} {
			if err := os.WriteFile(name, []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		cfg, err := LoadConfig(config)
		if err != nil {
			t.Fatalf("%s: %v", runtime, err)
		}
		out[runtime] = cfg
	}
	return out
}

// sampleRules are an aggregated rule with a split length range and a sampled one.
func sampleRules() *RulesFile {
	rf := &RulesFile{}
	for lang, action := range map[string]string{`\Ablob [a-z]{7,207}[a-z]{0,200}[a-z]{0,152}\z`: "aggregate", `\Aheartbeat ok\z`: "sample"} {
		id := analyze.Candidate{Service: "a", Language: lang}.ID()
		r := EnforcedRule{Rule: emit.Rule{ID: id, ScopeAttr: "service.name", ScopeValue: "a", Language: lang, Action: action}, Service: "a"}
		if action == "sample" {
			r.Keep = 10
		}
		rf.Rules = append(rf.Rules, r)
	}
	return rf
}

// A pipeline running exactly what emit wrote has no difference from it, in every runtime and mode.
func TestFreshlyEmittedConfigHasNoDifference(t *testing.T) {
	emitters := map[string]func(*Config, *RulesFile, emit.Mode) ([]byte, error){"collector": EmitCollector, "vector": EmitVector, "fluentbit": EmitFluentBit}
	rf := sampleRules()
	for runtime, cfg := range deployable(t) {
		for _, mode := range []emit.Mode{emit.Shadow, emit.Enforce} {
			b, err := emitters[runtime](cfg, rf, mode)
			if err != nil {
				t.Fatalf("%s %s: %v", runtime, mode, err)
			}
			got, diffs, err := DeployedDiff(cfg, rf, b)
			if err != nil || got != string(mode) || len(diffs) != 0 {
				t.Errorf("%s %s: read as %s, differences %v, %v", runtime, mode, got, diffs, err)
			}
		}
	}
}

// Every filter emit adds to Fluent Bit reads back as Fluent Bit names it, and what follows them is
// what followed the enforcement point before: the same outputs, and nothing that changes records.
func TestEmittedFluentBitConfigReadsBack(t *testing.T) {
	cfg := deployable(t)["fluentbit"]
	for _, mode := range []emit.Mode{emit.Shadow, emit.Enforce} {
		b, err := EmitFluentBit(cfg, sampleRules(), mode)
		if err != nil {
			t.Fatal(err)
		}
		fb, err := topology.LoadFluentBit(b)
		if err != nil {
			t.Fatalf("%s: %v", mode, err)
		}
		last, _ := fb.Filters[len(fb.Filters)-1]["alias"].(string)
		if last != "zeroreads_clean" {
			t.Fatalf("%s: the last filter is %q", mode, last)
		}
		outs, derived, err := fb.FluentBitDownstream(cfg.FluentBit.Match, last)
		if err != nil || len(outs) != 1 || outs["loki"] != "loki" || len(derived) != 0 {
			t.Errorf("%s: outputs %v, derived %v, %v", mode, outs, derived, err)
		}
		if rewrites, err := fb.FluentBitRewrites(cfg.FluentBit.Match, last); err != nil || len(rewrites) != 0 {
			t.Errorf("%s: rewrites %v, %v", mode, rewrites, err)
		}
	}
}

// A config that differs as much from shadow mode as from enforce mode does not show which one is
// deployed. An older version's Fluent Bit config is one: its filters are one list, and differ whole.
func TestDeployedModeIsNotGuessedOnATie(t *testing.T) {
	rf := sampleRules()
	cfg := deployable(t)["fluentbit"]
	b, err := EmitFluentBit(cfg, rf, emit.Shadow)
	if err != nil {
		t.Fatal(err)
	}
	other := strings.Replace(string(b), "zeroreads_clean", "zeroreads_tidy", 1)
	if other == string(b) {
		t.Fatal("nothing to change in the emitted config")
	}
	mode, diffs, err := DeployedDiff(cfg, rf, []byte(other))
	if err != nil || mode != "" || len(diffs) == 0 {
		t.Fatalf("read as %q, differences %v, %v", mode, diffs, err)
	}
	res := &VerifyResult{DeployedMode: mode, DeployedDiffs: diffs}
	for _, s := range []string{res.DeployedNote(), StepSummary(res, 2)} {
		if !strings.Contains(s, "equally far from shadow and enforce mode") || strings.Contains(s, "compared in") {
			t.Errorf("%s", s)
		}
	}
	// One that is closer to a mode is still named by it.
	enforce, err := EmitCollector(deployable(t)["collector"], rf, emit.Enforce)
	if err != nil {
		t.Fatal(err)
	}
	if mode, diffs, err = DeployedDiff(deployable(t)["collector"], rf, append(enforce, "extensions: {health_check: {}}\n"...)); err != nil || mode != "enforce" || len(diffs) != 1 {
		t.Errorf("read as %q, differences %v, %v", mode, diffs, err)
	}
}
