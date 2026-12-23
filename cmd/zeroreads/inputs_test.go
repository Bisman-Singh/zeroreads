package main

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Bisman-Singh/zeroreads/internal/analyze"
	"github.com/Bisman-Singh/zeroreads/internal/app"
	"github.com/Bisman-Singh/zeroreads/internal/emit"
)

// No command writes over a file it reads, however the two paths are written: emit -o collector.yaml,
// with collector.yaml the pipeline config emit adds its rules to, replaced the user's own config.
func TestWritersRefuseTheirInputs(t *testing.T) {
	d := t.TempDir()
	t.Chdir(d)
	const pipeline = "receivers: {otlp: {}}\nexporters: {otlp_http/loki: {}, debug/metrics: {}}\nservice: {pipelines: {logs: {receivers: [otlp], exporters: [otlp_http/loki]}}}\n"
	writeFile(t, "collector.yaml", pipeline)
	config := "loki: {url: http://127.0.0.1:1}\nruntime: collector\nevidence: {query_log: {enabled: false}, ruler: false,\n" +
		"  opensearch: [{name: a, url: 'http://127.0.0.1:1', indices: [a], ca_file: ca.pem}, {name: b, url: 'http://127.0.0.1:1', indices: [b], ca_file: other-ca.pem}]}\n" +
		"collector: {config_files: [collector.yaml], pipeline: logs, measure_exporters: [debug/metrics], sinks: {otlp_http/loki: {loki: true}}}\n"
	writeFile(t, "zeroreads.yaml", config)
	lang := `\Aorder placed id=\d+\z`
	rule := app.EnforcedRule{Rule: emit.Rule{ID: analyze.Candidate{Service: "a", Language: lang}.ID(), ScopeAttr: "service.name", ScopeValue: "a",
		Language: lang, Action: "dedupe"}, Service: "a", Template: "order placed id=<*>"}
	if err := app.SaveRules("rules.json", &app.RulesFile{DrainVersion: "v", DrainConfigHash: "h", LokiLabel: "service_name", Rules: []app.EnforcedRule{rule}}); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("collector.yaml", "link.yaml"); err != nil {
		t.Fatal(err)
	}
	writeFile(t, "deployed.yaml", pipeline)
	writeFile(t, "ca.pem", "certificate a")
	writeFile(t, "other-ca.pem", "certificate b")
	inputs := map[string]string{}
	for _, f := range []string{"collector.yaml", "zeroreads.yaml", "rules.json", "deployed.yaml", "ca.pem", "other-ca.pem"} {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		inputs[f] = string(b)
	}
	emitTo := func(out string) error {
		return emitCmd([]string{"-c", "zeroreads.yaml", "-rules", "rules.json", "-mode", "shadow", "-o", out})
	}
	outputs := []string{"collector.yaml", "./collector.yaml", filepath.Join(d, "collector.yaml"), "link.yaml", "sub/../collector.yaml", "zeroreads.yaml", "rules.json", "ca.pem", "other-ca.pem"}
	if err := os.Mkdir("sub", 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat("COLLECTOR.yaml"); err == nil {
		outputs = append(outputs, "COLLECTOR.yaml") // the same file on a case-insensitive file system
	}
	refused := func(name string, err error) {
		t.Helper()
		if err == nil || !strings.Contains(err.Error(), "which this command reads") {
			t.Errorf("%s: %v", name, err)
		}
	}
	for _, out := range outputs {
		refused("emit -o "+out, emitTo(out))
	}
	ctx := context.Background()
	_, err := runVerify(ctx, []string{"-c", "zeroreads.yaml", "-rules", "rules.json", "-o", "rules.json"})
	refused("verify -o rules.json", err)
	_, err = runVerify(ctx, []string{"-c", "zeroreads.yaml", "-rules", "rules.json", "-json", "./zeroreads.yaml"})
	refused("verify -json zeroreads.yaml", err)
	_, err = runVerify(ctx, []string{"-c", "zeroreads.yaml", "-rules", "rules.json", "-json", "ca.pem"})
	refused("verify -json ca.pem", err)
	_, err = runVerify(ctx, []string{"-c", "zeroreads.yaml", "-rules", "rules.json", "-o", "other-ca.pem"})
	refused("verify -o other-ca.pem", err)
	_, err = runVerify(ctx, []string{"-c", "zeroreads.yaml", "-rules", "rules.json", "-deployed", "deployed.yaml", "-o", "deployed.yaml"})
	refused("verify -o deployed.yaml", err)
	_, err = runReconcile(ctx, []string{"-c", "zeroreads.yaml", "-rules", "rules.json", "-before", "2026-12-21T00:00:00Z,2026-12-21T01:00:00Z",
		"-after", "2026-12-22T00:00:00Z,2026-12-22T01:00:00Z", "-o", "link.yaml"})
	refused("reconcile -o link.yaml", err)
	if err := os.Mkdir("out", 0o755); err != nil {
		t.Fatal(err)
	}
	writeFile(t, "out/rules.json", config) // a zeroreads config under the name analyze writes its rules to
	refused("analyze -o out", runAnalyze(ctx, []string{"-c", "out/rules.json", "-o", "out"}, io.Discard))
	rollup := rule
	rollup.Action = "rollup"
	rollup.Rewrites = []analyze.Rewrite{{Store: "grafana", StoreURL: "http://127.0.0.1:1", Path: "dashboard:d/panel:1/A",
		Old: `sum(count_over_time({service_name="a"}[5m]))`, New: `sum(count_over_time({service_name="a"}[5m]))`}}
	if err := app.SaveRules("rollup.json", &app.RulesFile{DrainVersion: "v", DrainConfigHash: "h", LokiLabel: "service_name", Rules: []app.EnforcedRule{rollup}}); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir("rw", 0o755); err != nil {
		t.Fatal(err)
	}
	writeFile(t, "rw/00-grafana.json", config) // a zeroreads config under the name rewrite writes its first object to
	_, err = runRewrite(ctx, []string{"-c", "rw/00-grafana.json", "-rules", "rollup.json", "-o", "rw"})
	refused("rewrite -o rw", err)
	for f, want := range inputs {
		if b, err := os.ReadFile(f); err != nil || string(b) != want {
			t.Errorf("%s changed: %v\n%s", f, err, b)
		}
	}
	if err := emitTo("collector-shadow.yaml"); err != nil {
		t.Fatalf("a new file: %v", err)
	}
}
