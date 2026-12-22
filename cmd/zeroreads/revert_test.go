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
	"github.com/Bisman-Singh/zeroreads/internal/templating"
)

// stdout is what f prints on standard output.
func stdout(t *testing.T, f func()) string {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	old := os.Stdout
	os.Stdout = w
	read := make(chan string)
	go func() {
		b, _ := io.ReadAll(r) // the pipe only ends when w is closed
		read <- string(b)
	}()
	defer func() { os.Stdout = old }()
	f()
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return <-read
}

// verifySetup writes a config whose evidence is all acknowledged as absent, and a rules file with an
// error-like rule, which verify fails, and a plain one, which it keeps. grafana adds a Grafana that
// cannot be reached.
func verifySetup(t *testing.T, grafana string) (cfg, rules, errorLike, plain string) {
	t.Helper()
	d := t.TempDir()
	col := filepath.Join(d, "collector.yaml")
	writeFile(t, col, "receivers: {otlp: {}}\nexporters: {otlp_http/loki: {}}\nservice: {pipelines: {logs: {receivers: [otlp], exporters: [otlp_http/loki]}}}\n")
	cfg = filepath.Join(d, "zeroreads.yaml")
	writeFile(t, cfg, "loki: {url: http://127.0.0.1:32899}\nevidence: {query_log: {enabled: false}, ruler: false"+grafana+"}\n"+
		"collector: {config_files: ["+col+"], pipeline: logs, measure_exporters: [otlp_http/loki], sinks: {otlp_http/loki: {loki: true}}}\n"+
		"policy: {acknowledge: [querylog-disabled, ruler-not-checked, grafana-not-configured]}\n")
	c, err := app.LoadConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	drain, err := templating.DrainVersion()
	if err != nil {
		t.Fatal(err)
	}
	rule := func(lang, template string) app.EnforcedRule {
		return app.EnforcedRule{Rule: emit.Rule{ID: analyze.Candidate{Service: "a", Language: lang}.ID(), ScopeAttr: "service.name", ScopeValue: "a",
			Language: lang, Action: "drop"}, Service: "a", Template: template}
	}
	bad, ok := rule(`\Apayment error card=[0-9]{4}\z`, "payment error card=<*>"), rule(`\Aorder placed id=[0-9]+\z`, "order placed id=<*>")
	rules = filepath.Join(d, "rules.json")
	if err := app.SaveRules(rules, &app.RulesFile{DrainVersion: drain, DrainConfigHash: c.DrainConfigHash(), LokiLabel: "service_name",
		Rules: []app.EnforcedRule{bad, ok}}); err != nil {
		t.Fatal(err)
	}
	return cfg, rules, bad.ID, ok.ID
}

// verify without -o, as the GitHub Action runs it, names the rule to stop enforcing and the rules to
// deploy instead, in its output and its step summary, by ID and without log or query text.
func TestVerifyNamesTheRevertWithoutO(t *testing.T) {
	cfg, rules, bad, ok := verifySetup(t, "")
	summary := filepath.Join(t.TempDir(), "summary.md")
	t.Setenv("GITHUB_STEP_SUMMARY", summary)
	var code int
	var err error
	out := stdout(t, func() {
		code, err = runVerify(context.Background(), []string{"-c", cfg, "-rules", rules, "-drift=false"})
	})
	if err != nil || code != 3 {
		t.Fatalf("exit %d, %v:\n%s", code, err, out)
	}
	b, err := os.ReadFile(summary)
	if err != nil {
		t.Fatal(err)
	}
	for name, w := range map[string]string{
		"output reason":  "verify: rule " + bad + " is no longer safe:\n  - ",
		"output revert":  "verify: to revert, stop enforcing " + bad + ": emit and deploy the other rules, " + ok + "; -o FILE writes them as a rules file\n",
		"summary reason": "- `" + bad + "`\n  - `",
		"summary revert": "To revert, emit and deploy the other rules: `" + ok + "`. `zeroreads verify -o FILE` writes them as a rules file.",
	} {
		if text := map[bool]string{true: out, false: string(b)}[strings.HasPrefix(name, "output")]; !strings.Contains(text, w) {
			t.Errorf("%s: no %q in\n%s", name, w, text)
		}
	}
	for _, text := range []string{out, string(b)} {
		if strings.Contains(text, "payment") || strings.Contains(text, "order placed") {
			t.Errorf("a rule's template or language is printed:\n%s", text)
		}
	}
}
