package main

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Bisman-Singh/zeroreads/internal/analyze"
	"github.com/Bisman-Singh/zeroreads/internal/app"
	"github.com/Bisman-Singh/zeroreads/internal/emit"
)

// emit refuses what the configuration no longer allows. Found by the bug hunt: -format vector under
// runtime: collector exited 0 and enforced in front of an S3 sink no evidence covers, and a rule
// added to policy.exempt after analysis was still emitted.
func TestEmitRefusesWhatTheConfigurationNoLongerAllows(t *testing.T) {
	d := t.TempDir()
	col, vec, rules := filepath.Join(d, "collector.yaml"), filepath.Join(d, "vector.yaml"), filepath.Join(d, "rules.json")
	writeFile(t, col, "receivers: {otlp: {}}\nexporters: {otlp_http/loki: {}, debug/metrics: {}}\nservice: {pipelines: {logs: {receivers: [otlp], exporters: [otlp_http/loki]}}}\n")
	writeFile(t, vec, "sources: {in: {type: stdin}}\ntransforms: {prep: {type: remap, inputs: [in], source: \"\"}}\n"+
		"sinks: {loki: {type: loki, inputs: [prep], endpoint: \"http://loki:3100\"}, s3: {type: aws_s3, inputs: [prep], bucket: b}}\n")
	lang := `\Aorder placed id=\d+\z`
	id := analyze.Candidate{Service: "a", Language: lang}.ID()
	if err := app.SaveRules(rules, &app.RulesFile{DrainVersion: "v", DrainConfigHash: "h", LokiLabel: "service_name", Rules: []app.EnforcedRule{{
		Rule: emit.Rule{ID: id, ScopeAttr: "service.name", ScopeValue: "a", Language: lang, Action: "dedupe"}, Service: "a", Template: "order placed id=<*>"}}}); err != nil {
		t.Fatal(err)
	}
	cfg := func(name, policy string) string {
		p := filepath.Join(d, "zeroreads-"+name+".yaml")
		writeFile(t, p, fmt.Sprintf("loki: {url: http://loki:3100}\nruntime: collector\ncollector: {config_files: [%s], pipeline: logs, measure_exporters: [debug/metrics], sinks: {otlp_http/loki: {loki: true}}}\n"+
			"vector: {config_files: [%s], after: prep, scope_path: .service, text_path: .message, measure_sink: {type: blackhole}, sinks: {loki: {loki: true}}}\n%s", col, vec, policy))
		return p
	}
	if err := runEmit([]string{"-c", cfg("ok", ""), "-rules", rules, "-o", filepath.Join(d, "out.yaml")}); err != nil {
		t.Fatalf("the configuration analyze read: %v", err)
	}
	for name, c := range map[string]struct{ args []string }{
		"vector under runtime collector": {[]string{"-c", cfg("vector", ""), "-format", "vector"}},
		"exempt after analysis":          {[]string{"-c", cfg("exempt", "policy: {exempt: ["+id+"]}\n")}},
		"error pattern after analysis":   {[]string{"-c", cfg("errors", "policy: {error_pattern: placed}\n")}},
	} {
		if err := runEmit(append(c.args, "-rules", rules, "-o", filepath.Join(d, "out.yaml"))); err == nil || !strings.Contains(err.Error(), "run analyze again") {
			t.Errorf("%s: %v", name, err)
		}
	}
}
