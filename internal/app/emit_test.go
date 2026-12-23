package app

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Bisman-Singh/zeroreads/internal/analyze"
	"github.com/Bisman-Singh/zeroreads/internal/emit"
)

// oneRule is a rules file with one dedupe rule of service a.
func oneRule() *RulesFile {
	lang := `\Aorder placed id=\d+\z`
	id := analyze.Candidate{Service: "a", Language: lang}.ID()
	return &RulesFile{DrainVersion: "v", DrainConfigHash: "h", LokiLabel: "service_name", Rules: []EnforcedRule{{
		Rule: emit.Rule{ID: id, ScopeAttr: "service.name", ScopeValue: "a", Language: lang, Action: "dedupe"}, Service: "a", Template: "order placed id=<*>"}}}
}

// emit checks the rules against the configuration as it is now, not as analyze read it. Found by the
// bug hunt: a rule exempted after analysis was still emitted, and -format vector under runtime:
// collector enforced in front of a sink nobody had checked.
func TestEmitChecksTheCurrentConfiguration(t *testing.T) {
	d := t.TempDir()
	col := filepath.Join(d, "collector.yaml")
	if err := os.WriteFile(col, []byte("receivers: {otlp: {}}\nexporters: {otlp_http/loki: {}, awss3/archive: {}}\n"+
		"service: {pipelines: {logs: {receivers: [otlp], exporters: [otlp_http/loki, awss3/archive]}}}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	config := func(edit func(*Config)) *Config {
		c := &Config{Runtime: "collector", Collector: CollectorConfig{ConfigFiles: []string{col}, Pipeline: "logs",
			Sinks: map[string]Sink{"otlp_http/loki": {Loki: true}, "awss3/archive": {Exempt: "archive only"}}}}
		c.Policy.Actions = []string{"aggregate", "dedupe", "sample"}
		if edit != nil {
			edit(c)
		}
		return c
	}
	rf := oneRule()
	if err := CheckEmit(config(nil), rf, "collector"); err != nil {
		t.Fatalf("the configuration analyze read: %v", err)
	}
	for name, c := range map[string]struct {
		cfg    *Config
		format string
		want   string
	}{
		"exempt by id":            {config(func(c *Config) { c.Policy.Exempt = []string{rf.Rules[0].ID} }), "collector", "policy.exempt"},
		"exempt by template":      {config(func(c *Config) { c.Policy.Exempt = []string{`^order placed`} }), "policy", "policy.exempt"},
		"action taken out":        {config(func(c *Config) { c.Policy.Actions = []string{"sample"} }), "collector", "policy.actions"},
		"another runtime":         {config(nil), "vector", "runtime is collector"},
		"sink no longer exempt":   {config(func(c *Config) { delete(c.Collector.Sinks, "awss3/archive") }), "collector", `"sink:awss3/archive"`},
		"pipeline cannot be read": {config(func(c *Config) { c.Collector.Pipeline = "logs/gone" }), "collector", "logs/gone"},
	} {
		if err := CheckEmit(c.cfg, rf, c.format); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	acknowledged := config(func(c *Config) {
		delete(c.Collector.Sinks, "awss3/archive")
		c.Policy.Acknowledge = []string{"sink:awss3/archive"}
	})
	if err := CheckEmit(acknowledged, rf, "collector"); err != nil {
		t.Fatalf("an acknowledged gap: %v", err)
	}
	if err := CheckEmit(config(func(c *Config) { c.Policy.Exempt = []string{".*"} }), &RulesFile{}, "vector"); err != nil {
		t.Fatalf("without rules emit changes nothing: %v", err)
	}
}
