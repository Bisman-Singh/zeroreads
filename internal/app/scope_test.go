package app

import (
	"context"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"
)

// withScope is the deployable configuration of a runtime with a scope block, and one rule analyze would
// have written under it.
func withScope(t *testing.T, runtime, scope string) (*Config, *RulesFile) {
	t.Helper()
	base := deployable(t)[runtime]
	files := map[string][]string{"collector": base.Collector.ConfigFiles, "vector": base.Vector.ConfigFiles, "fluentbit": base.FluentBit.ConfigFiles}[runtime]
	b, err := os.ReadFile(strings.Replace(files[0], "pipeline.yaml", "zeroreads.yaml", 1))
	if err != nil {
		t.Fatal(err)
	}
	lk := queryLogLoki(t)
	c, err := LoadConfig(write(t, strings.Replace(string(b), "http://loki:3100}", lk.URL+"}\nscope: {"+scope+"}", 1)+
		"evidence: {window: 1h, query_log: {enabled: true, selector: '{app=\"loki\"}'}, ruler: true}\npolicy: {acknowledge: [querylog-not-proven, querylog-window, grafana-not-configured]}\n"))
	if err != nil {
		t.Fatalf("%s {%s}: %v", runtime, scope, err)
	}
	r := enforced("", "checkout", `\Aheartbeat ok\z`)
	r.ID, r.ScopeAttr = "r-ab12", c.Scope.OTelAttribute
	return c, rulesFor(t, c, r)
}

// Readers are judged by scope.loki_label. The Collector and the policy format remove by
// scope.otel_attribute, so with one set and the other left to its default no rule is emitted or called
// safe. Vector and Fluent Bit remove by a required setting of their own, so either alone is fine there.
func TestScopeSetByHalfIsRefusedWhereRulesUseIt(t *testing.T) {
	for _, c := range []struct{ scope, missing string }{
		{"loki_label: app", "scope.otel_attribute is not set"},
		{"otel_attribute: k8s.deployment.name", "scope.loki_label is not set"},
		{"loki_label: app, otel_attribute: app", ""},
		{"loki_label: app, otel_attribute: service.name", ""}, // said, not assumed
		{"loki_label: service_name", ""},
		{"otel_attribute: service.name", ""},
		{"", ""},
	} {
		for _, runtime := range []string{"collector", "vector", "fluentbit"} {
			cfg, rf := withScope(t, runtime, c.scope)
			_, verr := Verify(context.Background(), cfg, rf, time.Now(), VerifyOptions{})
			for what, got := range map[string]struct {
				err     error
				refused bool
			}{
				"verify":      {verr, c.missing != "" && runtime == "collector"},
				"emit":        {CheckEmit(cfg, rf, runtime), c.missing != "" && runtime == "collector"},
				"emit policy": {CheckEmit(cfg, rf, "policy"), c.missing != ""},
			} {
				if got.refused != (got.err != nil) || got.refused && !strings.Contains(got.err.Error(), c.missing) {
					t.Errorf("%s, scope {%s}, %s: %v", runtime, c.scope, what, got.err)
				}
			}
		}
	}
}

// Rules made while the scope named another label or attribute were judged on other lines than they
// remove. Correcting the configuration does not make them safe: only another analysis does.
func TestRulesOfAnotherScopeAreNotSafe(t *testing.T) {
	cfg, rf := withScope(t, "collector", "loki_label: app, otel_attribute: app")
	res, err := Verify(context.Background(), cfg, rf, time.Now(), VerifyOptions{})
	if err != nil || len(res.Violations) != 0 {
		t.Fatalf("rules of the same scope: %v, %+v", err, res)
	}
	for name, change := range map[string]func(*RulesFile){
		"scope.otel_attribute is app now": func(rf *RulesFile) { rf.Rules[0].ScopeAttr = "service.name" },
		"scope.loki_label service_name":   func(rf *RulesFile) { rf.LokiLabel = "service_name" },
	} {
		old := *rf
		old.Rules = append([]EnforcedRule(nil), rf.Rules...)
		change(&old)
		res, err := Verify(context.Background(), cfg, &old, time.Now(), VerifyOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if v := violations(res); !strings.Contains(v["r-ab12"], name) {
			t.Errorf("%s: violations %v", name, v)
		}
		if err := CheckEmit(cfg, &old, "collector"); err == nil || !strings.Contains(err.Error(), name) {
			t.Errorf("%s: emit says %v", name, err)
		}
	}
}

// A report removes nothing, so analyze still writes one, and says what emit will refuse.
func TestAnalyzeReportsWithAScopeSetByHalf(t *testing.T) {
	lk := analysedLogs(t, nil, nil, func(w http.ResponseWriter, _ *http.Request) { answerValue(w, 0) })
	c := analyzeSetup(t, lk.URL)
	c.Scope.LokiLabel, c.Scope.OTelAttribute = "app", ""
	c.Scope.defaults()
	rep, err := Analyze(context.Background(), c, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Join(rep.Notes, "\n"); !strings.Contains(n, "scope.otel_attribute is not set") || !strings.Contains(n, "emit, verify and rewrite refuse") {
		t.Fatalf("notes %q", n)
	}
}
