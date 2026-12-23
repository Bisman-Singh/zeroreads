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

// emit checks the rules against the configuration as it is now, not as analyze read it: a rule
// exempted after analysis is not emitted, and -format vector with runtime: collector does not
// enforce in front of a sink nobody has checked.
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

// emit checks each rule against the error pattern in force, as verify does, so a rule saved under
// another pattern is never enforced over lines the pattern in force protects.
func TestEmitRefusesErrorLikeRules(t *testing.T) {
	config := func(pattern string, show bool) *Config {
		c := &Config{Runtime: "collector"}
		c.Policy.Actions = []string{"dedupe"}
		c.Policy.ErrorPattern = pattern
		c.Output.ShowText = show
		return c
	}
	rules := func(lang string) *RulesFile {
		rf := oneRule()
		rf.Rules[0].Language = lang
		rf.Rules[0].ID = analyze.Candidate{Service: "a", Language: lang}.ID()
		return rf
	}
	warn, info := `\A\{"level":50,"msg":"tick [0-9]+"\}\z`, `\A\{"level":30,"msg":"tick [0-9]+"\}\z`
	for name, c := range map[string]struct {
		cfg  *Config
		rf   *RulesFile
		want string
	}{
		"default pattern, plain line":       {config("", false), oneRule(), ""},
		"default pattern, info number":      {config("", false), rules(info), ""},
		"default pattern, error number":     {config("", false), rules(warn), "under the error pattern in force, lines can be error-like; verify -o FILE writes the rules without it, so emit FILE, or when nothing is enforced yet, run analyze again"},
		"narrower pattern, error number":    {config(`fatal`, false), rules(warn), ""},
		"wider pattern, plain line":         {config(`placed`, false), oneRule(), "under the error pattern in force, lines can be error-like; verify -o FILE writes the rules without it, so emit FILE, or when nothing is enforced yet, run analyze again"},
		"wider pattern, shown example":      {config(`placed`, true), oneRule(), `lines can be error-like, e.g. "order placed id=`},
		"pattern that does not compile":     {config(`(`, false), oneRule(), "policy.error_pattern"},
		"default pattern, no rules at all":  {config("", false), &RulesFile{}, ""},
		"wrong pattern, no rules to refuse": {config(`(`, false), &RulesFile{}, ""},
	} {
		err := CheckEmit(c.cfg, c.rf, "policy")
		switch {
		case c.want == "" && err != nil:
			t.Errorf("%s: %v", name, err)
		case c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)):
			t.Errorf("%s: got %v, want %q", name, err, c.want)
		case c.want != "" && !c.cfg.Output.ShowText && strings.Contains(err.Error(), "order placed"):
			t.Errorf("%s: the line is quoted though output.show_text is off: %v", name, err)
		}
	}
}
