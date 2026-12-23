package main

import (
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Bisman-Singh/zeroreads/internal/analyze"
	"github.com/Bisman-Singh/zeroreads/internal/app"
	"github.com/Bisman-Singh/zeroreads/internal/emit"
	"go.yaml.in/yaml/v3"
)

// A rule whose language holds the date its lines were sampled on matches nothing once that date has
// passed: emit leaves it out unless -include-dated asks for it.
func TestEmitLeavesOutDatedRules(t *testing.T) {
	d := t.TempDir()
	col, rules, out := filepath.Join(d, "collector.yaml"), filepath.Join(d, "rules.json"), filepath.Join(d, "out.yaml")
	writeFile(t, col, "receivers: {otlp: {}}\nexporters: {otlp_http/loki: {}, debug/metrics: {}}\nservice: {pipelines: {logs: {receivers: [otlp], exporters: [otlp_http/loki]}}}\n")
	cfg := filepath.Join(d, "zeroreads.yaml")
	writeFile(t, cfg, "loki: {url: http://loki:3100}\nruntime: collector\ncollector: {config_files: ["+col+"], pipeline: logs, measure_exporters: [debug/metrics], sinks: {otlp_http/loki: {loki: true}}}\n")
	rule := func(lang string) app.EnforcedRule {
		id := analyze.Candidate{Service: "a", Language: lang}.ID()
		return app.EnforcedRule{Rule: emit.Rule{ID: id, ScopeAttr: "service.name", ScopeValue: "a", Language: lang, Action: "dedupe"}, Service: "a", Template: "t"}
	}
	dated, plain := rule(`\Alevel=info ts=2026-12-22T08:14:[0-9]{2}Z msg=done\z`), rule(`\Aorder placed id=\d+\z`)
	if err := app.SaveRules(rules, &app.RulesFile{GeneratedAt: time.Date(2026, 12, 22, 8, 30, 0, 0, time.UTC), DrainVersion: "v", DrainConfigHash: "h",
		LokiLabel: "service_name", Rules: []app.EnforcedRule{dated, plain}}); err != nil {
		t.Fatal(err)
	}
	emitted := func(args ...string) string {
		t.Helper()
		if err := emitCmd(append([]string{"-c", cfg, "-rules", rules, "-o", out}, args...)); err != nil {
			t.Fatal(err)
		}
		b, err := os.ReadFile(out)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	if got := emitted(); strings.Contains(got, dated.ID) || !strings.Contains(got, plain.ID) {
		t.Fatalf("by default emit must leave out %s and keep %s:\n%s", dated.ID, plain.ID, got)
	}
	if got := emitted("-include-dated"); !strings.Contains(got, dated.ID) || !strings.Contains(got, plain.ID) {
		t.Fatalf("-include-dated must emit both rules:\n%s", got)
	}
}

// emitCmd runs emit as the command line does, for the tests of this package that need it.
func emitCmd(args []string) error { return runEmit(args, io.Discard) }

// When every rule holds a fixed date and is left out, emit writes the pipeline config as it was, for
// any format and mode, and says that no rule is left. The policy file then holds no policy.
func TestEmitSaysWhenNoRuleIsLeft(t *testing.T) {
	lang := `\Alevel=info ts=2026-12-22T08:14:[0-9]{2}Z msg=done\z`
	id := analyze.Candidate{Service: "a", Language: lang}.ID()
	for format, c := range map[string]struct{ runtime, config, pipeline string }{
		"collector": {"collector", "collector: {config_files: [FILE], pipeline: logs, measure_exporters: [debug/metrics], sinks: {otlp_http/loki: {loki: true}}}\n",
			"receivers: {otlp: {}}\nexporters: {otlp_http/loki: {}, debug/metrics: {}}\nservice: {pipelines: {logs: {receivers: [otlp], exporters: [otlp_http/loki]}}}\n"},
		"vector": {"vector", "vector: {config_files: [FILE], after: prep, scope_path: .service, text_path: .message, measure_sink: {type: prometheus_exporter, address: '0.0.0.0:9598'}, sinks: {loki: {loki: true}}}\n",
			"sources: {in: {type: stdin}}\ntransforms: {prep: {type: remap, inputs: [in], source: ''}}\nsinks: {loki: {type: loki, inputs: [prep]}}\n"},
		"fluentbit": {"fluentbit", "fluentbit: {config_files: [FILE], match: 'kube.*', after: prep, scope_key: service, text_key: [log], metrics_tag: zr, sinks: {loki: {loki: true}}}\n",
			"pipeline: {inputs: [{name: dummy, tag: kube.x}], filters: [{name: modify, alias: prep, match: 'kube.*'}], outputs: [{name: loki, alias: loki, match: 'kube.*'}]}\n"},
		"policy": {"collector", "collector: {config_files: [FILE], pipeline: logs, measure_exporters: [debug/metrics], sinks: {otlp_http/loki: {loki: true}}}\n",
			"receivers: {otlp: {}}\nexporters: {otlp_http/loki: {}, debug/metrics: {}}\nservice: {pipelines: {logs: {receivers: [otlp], exporters: [otlp_http/loki]}}}\n"},
	} {
		d := t.TempDir()
		pipeline, cfg, rules, out := filepath.Join(d, "pipeline.yaml"), filepath.Join(d, "zeroreads.yaml"), filepath.Join(d, "rules.json"), filepath.Join(d, "out")
		writeFile(t, pipeline, c.pipeline)
		writeFile(t, cfg, "loki: {url: http://loki:3100}\nruntime: "+c.runtime+"\n"+strings.ReplaceAll(c.config, "FILE", pipeline))
		if err := app.SaveRules(rules, &app.RulesFile{GeneratedAt: time.Date(2026, 12, 22, 8, 30, 0, 0, time.UTC), DrainVersion: "v", DrainConfigHash: "h", LokiLabel: "service_name",
			Rules: []app.EnforcedRule{{Rule: emit.Rule{ID: id, ScopeAttr: "service.name", ScopeValue: "a", Language: lang, Action: "drop"}, Service: "a", Template: "t"}}}); err != nil {
			t.Fatal(err)
		}
		for _, mode := range []string{"shadow", "enforce"} {
			var said strings.Builder
			args := []string{"-c", cfg, "-rules", rules, "-format", format, "-mode", mode, "-o", out}
			if format == "policy" {
				args = append(args, "-allow-no-severity-guard")
			}
			if err := runEmit(args, &said); err != nil {
				t.Fatalf("%s %s: %v", format, mode, err)
			}
			if s := said.String(); !strings.Contains(s, "rule "+id+" is left out") || !strings.Contains(s, "no rule is left to emit") || strings.Contains(s, "verified") {
				t.Errorf("%s %s says %q", format, mode, s)
			}
			b, err := os.ReadFile(out)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(b), id) || strings.Contains(string(b), "zeroreads") {
				t.Errorf("%s %s looks as if it enforced something:\n%s", format, mode, b)
			}
			if format == "policy" {
				continue
			}
			var want, got any
			if err := yaml.Unmarshal([]byte(c.pipeline), &want); err != nil {
				t.Fatal(err)
			}
			if err := yaml.Unmarshal(b, &got); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(want, got) {
				t.Errorf("%s %s changed the config:\n%s", format, mode, b)
			}
		}
	}
}
