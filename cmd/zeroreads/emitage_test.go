package main

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Bisman-Singh/zeroreads/internal/analyze"
	"github.com/Bisman-Singh/zeroreads/internal/app"
	"github.com/Bisman-Singh/zeroreads/internal/emit"
)

// emit writes rules of any age, and says on stderr when they are older than the evidence window: a
// dashboard added since they were decided is unknown to them until verify runs.
func TestEmitWarnsAboutRulesOlderThanTheEvidenceWindow(t *testing.T) {
	d := t.TempDir()
	col, rules, cfg, out := filepath.Join(d, "collector.yaml"), filepath.Join(d, "rules.json"), filepath.Join(d, "zeroreads.yaml"), filepath.Join(d, "out.yaml")
	writeFile(t, col, "receivers: {otlp: {}}\nexporters: {otlp_http/loki: {}, debug/metrics: {}}\nservice: {pipelines: {logs: {receivers: [otlp], exporters: [otlp_http/loki]}}}\n")
	writeFile(t, cfg, fmt.Sprintf("loki: {url: http://loki:3100}\nevidence: {window: 30d}\ncollector: {config_files: [%s], pipeline: logs, measure_exporters: [debug/metrics], sinks: {otlp_http/loki: {loki: true}}}\n", col))
	lang := `\Aorder placed id=\d+\z`
	rule := app.EnforcedRule{Rule: emit.Rule{ID: analyze.Candidate{Service: "a", Language: lang}.ID(), ScopeAttr: "service.name", ScopeValue: "a", Language: lang, Action: "dedupe"},
		Service: "a", Template: "order placed id=<*>"}
	const day = 24 * time.Hour
	for name, c := range map[string]struct {
		at    time.Time
		rules []app.EnforcedRule
		warns string
	}{
		"fresh":         {time.Now().Add(-29 * day), []app.EnforcedRule{rule}, ""},
		"old":           {time.Now().Add(-31 * day), []app.EnforcedRule{rule}, "decided on " + time.Now().Add(-31*day).UTC().Format(time.DateOnly)},
		"without a day": {time.Time{}, []app.EnforcedRule{rule}, "does not say when"},
		"old, no rule":  {time.Now().Add(-31 * day), nil, ""},
	} {
		if err := app.SaveRules(rules, &app.RulesFile{GeneratedAt: c.at, DrainVersion: "v", DrainConfigHash: "h", LokiLabel: "service_name", Rules: c.rules}); err != nil {
			t.Fatal(err)
		}
		_ = os.Remove(out) // absent on the first round
		var stderr bytes.Buffer
		if err := runEmit([]string{"-c", cfg, "-rules", rules, "-o", out, "-mode", "enforce"}, &stderr); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if b, err := os.ReadFile(out); err != nil || len(c.rules) > 0 && !strings.Contains(string(b), rule.ID) {
			t.Errorf("%s: the rule was not emitted: %v", name, err)
		}
		if warned := strings.Contains(stderr.String(), "emit: warning:"); warned != (c.warns != "") || !strings.Contains(stderr.String(), c.warns) {
			t.Errorf("%s: stderr %q, want a warning with %q", name, stderr.String(), c.warns)
		}
	}
}
