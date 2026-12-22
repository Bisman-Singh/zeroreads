package main

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Bisman-Singh/zeroreads/internal/analyze"
	"github.com/Bisman-Singh/zeroreads/internal/app"
	"github.com/Bisman-Singh/zeroreads/internal/emit"
)

// emit refuses what the configuration no longer allows: -format vector with runtime: collector fails
// rather than enforce in front of an S3 sink no evidence covers, and a rule added to policy.exempt
// after analysis is not emitted.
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
	if err := runEmit([]string{"-c", cfg("ok", ""), "-rules", rules, "-o", filepath.Join(d, "out.yaml")}, io.Discard); err != nil {
		t.Fatalf("the configuration analyze read: %v", err)
	}
	for name, c := range map[string]struct{ args []string }{
		"vector under runtime collector": {[]string{"-c", cfg("vector", ""), "-format", "vector"}},
		"exempt after analysis":          {[]string{"-c", cfg("exempt", "policy: {exempt: ["+id+"]}\n")}},
		"error pattern after analysis":   {[]string{"-c", cfg("errors", "policy: {error_pattern: placed}\n")}},
	} {
		if err := runEmit(append(c.args, "-rules", rules, "-o", filepath.Join(d, "out.yaml")), io.Discard); err == nil || !strings.Contains(err.Error(), "run analyze again") {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// emit -format policy says which rules it left out, and what it verified them against, on the
// stderr run was given.
func TestPolicyNotesGoToTheGivenStderr(t *testing.T) {
	d := t.TempDir()
	col, rules, cfg := filepath.Join(d, "collector.yaml"), filepath.Join(d, "rules.json"), filepath.Join(d, "zeroreads.yaml")
	writeFile(t, col, "receivers: {otlp: {}}\nexporters: {otlp_http/loki: {}}\nservice: {pipelines: {logs: {receivers: [otlp], exporters: [otlp_http/loki]}}}\n")
	writeFile(t, cfg, fmt.Sprintf("loki: {url: http://loki:3100}\ncollector: {config_files: [%s], pipeline: logs}\n", col))
	lang := `\Aorder placed id=\d+\z`
	id := analyze.Candidate{Service: "a", Language: lang}.ID()
	if err := app.SaveRules(rules, &app.RulesFile{DrainVersion: "v", DrainConfigHash: "h", LokiLabel: "service_name", Rules: []app.EnforcedRule{{
		Rule: emit.Rule{ID: id, ScopeAttr: "service.name", ScopeValue: "a", Language: lang, Action: "dedupe"}, Service: "a", Template: "order placed id=<*>"}}}); err != nil {
		t.Fatal(err)
	}
	var stderr bytes.Buffer
	code := run(context.Background(), []string{"emit", "-c", cfg, "-rules", rules, "-format", "policy", "-allow-no-severity-guard", "-o", filepath.Join(d, "policies.json")}, &stderr)
	if code != 0 || !strings.Contains(stderr.String(), "not emitted as a policy: "+id) || !strings.Contains(stderr.String(), "policies verified against") {
		t.Fatalf("exit %d, stderr %q", code, stderr.String())
	}
}
