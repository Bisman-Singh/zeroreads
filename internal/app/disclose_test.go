package app

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Bisman-Singh/zeroreads/internal/analyze"
	"github.com/Bisman-Singh/zeroreads/internal/emit"
	"github.com/Bisman-Singh/zeroreads/internal/templating"
)

// verifyAgainstOneDashboard verifies one rule of service a while a dashboard reads its lines.
func verifyAgainstOneDashboard(t *testing.T, show bool) *VerifyResult {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch p := r.URL.Path; {
		case p == "/api/orgs":
			_, _ = w.Write([]byte(`[{"id":1}]`))
		case p == "/api/datasources":
			_, _ = w.Write([]byte(`[{"uid":"loki","name":"Loki","type":"loki","url":"http://loki:3100"}]`))
		case p == "/api/search":
			_, _ = w.Write([]byte(`[{"uid":"d"}]`))
		case p == "/apis/dashboard.grafana.app/v1/namespaces/default/dashboards":
			_ = json.NewEncoder(w).Encode(map[string]any{"items": []any{map[string]any{"metadata": map[string]any{"name": "d"}, "spec": map[string]any{"panels": []any{
				map[string]any{"id": 1, "datasource": map[string]any{"uid": "loki", "type": "loki"}, "targets": []any{
					map[string]any{"refId": "A", "expr": `{service_name="a"} |= "order placed"`}}}}}}}})
		case strings.HasPrefix(p, "/apis/"):
			_, _ = w.Write([]byte(`{"items":[]}`))
		case strings.Contains(p, "library") || strings.Contains(p, "history"):
			_, _ = w.Write([]byte(`{"result":{}}`))
		case strings.Contains(p, "correlations"):
			_, _ = w.Write([]byte(`{}`))
		default:
			_, _ = w.Write([]byte(`[]`))
		}
	}))
	t.Cleanup(srv.Close)
	col := filepath.Join(t.TempDir(), "collector.yaml")
	if err := os.WriteFile(col, []byte("receivers: {otlp: {}}\nexporters: {otlp_http/loki: {}}\nservice: {pipelines: {logs: {receivers: [otlp], exporters: [otlp_http/loki]}}}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	c := &Config{Loki: LokiConfig{URL: "http://loki:3100"}, Runtime: "collector", Output: OutputConfig{ShowText: show},
		Evidence:  EvidenceConfig{Grafana: []GrafanaConfig{{URL: srv.URL, Datasources: []string{"loki"}}}},
		Collector: CollectorConfig{ConfigFiles: []string{col}, Pipeline: "logs", Sinks: map[string]Sink{"otlp_http/loki": {Loki: true}}}}
	c.defaults()
	c.Policy.Acknowledge = []string{"querylog-disabled", "ruler-not-checked", "grafana-queryhistory:" + grafanaHost(srv.URL)}
	dv, err := templating.DrainVersion()
	if err != nil {
		t.Fatal(err)
	}
	lang := `\Aorder placed id=\d+\z`
	rf := &RulesFile{DrainVersion: dv, DrainConfigHash: c.DrainConfigHash(), LokiLabel: "service_name", Rules: []EnforcedRule{{
		Rule: emit.Rule{ID: analyze.Candidate{Service: "a", Language: lang}.ID(), ScopeAttr: "service.name", ScopeValue: "a", Language: lang, Action: "dedupe"}, Service: "a"}}}
	res, err := Verify(context.Background(), c, rf, time.Now(), VerifyOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Violations) != 1 || len(res.Violations[0].Reasons) != 1 {
		t.Fatalf("violations %+v", res.Violations)
	}
	return res
}

// verify's output goes to CI logs and step summaries, which may be public, so the queries it names
// and the lines it quotes are left out unless the config asks for them; the reason still says which
// reader it is and where. Found by the security review: users' queries and stored lines were printed.
func TestVerifyLeavesOutQueriesAndLines(t *testing.T) {
	res := verifyAgainstOneDashboard(t, false)
	reason, summary := res.Violations[0].Reasons[0], StepSummary(res, 1)
	if !res.TextHidden || !strings.Contains(reason, "dashboard:d/panel:1/A reads these lines") || strings.Contains(reason+summary, "order placed") ||
		!strings.Contains(summary, HiddenTextNote) {
		t.Fatalf("hidden %v, reason %q, summary %q", res.TextHidden, reason, summary)
	}
	res = verifyAgainstOneDashboard(t, true)
	if reason := res.Violations[0].Reasons[0]; res.TextHidden || !strings.Contains(reason, `reads these lines: {service_name="a"} |= "order placed" (e.g. "order placed id=`) {
		t.Fatalf("shown: hidden %v, reason %q", res.TextHidden, reason)
	}
	text := &disclosure{}
	drift := []RuleDrift{{RuleID: "r-1", Examples: []string{"a stored line"}}, {RuleID: "r-2"}}
	if text.drift(drift); drift[0].Examples != nil || !text.hidden {
		t.Fatalf("drift examples kept: %+v", drift)
	}
	shown := &disclosure{show: true}
	drift[0].Examples = []string{"a stored line"}
	if shown.drift(drift); len(drift[0].Examples) != 1 || shown.hidden {
		t.Fatalf("drift examples shown: %+v", drift)
	}
}
