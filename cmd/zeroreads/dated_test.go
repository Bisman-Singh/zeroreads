package main

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Bisman-Singh/zeroreads/internal/analyze"
	"github.com/Bisman-Singh/zeroreads/internal/app"
	"github.com/Bisman-Singh/zeroreads/internal/emit"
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
