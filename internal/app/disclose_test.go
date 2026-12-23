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
// reader it is and where.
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

// A kept rule's template, language and rewrites are log lines and query text, and so is a drift
// template, so the result verify prints and writes with -json names kept rules by ID unless the
// config shows text. The rules file to deploy stays whole.
func TestVerifyResultShownLeavesOutRuleText(t *testing.T) {
	c, rf := verifySetup(t, queryLogLoki(t, `{service_name="checkout"} |= "heartbeat"`).URL, down(t).URL, false)
	rf.Rules[1].Template = "cache refresh done for user alice"
	rf.Rules[1].Rewrites = []analyze.Rewrite{{Old: `count_over_time({service_name="checkout"} |= "alice" [5m])`}}
	res, err := Verify(context.Background(), c, rf, time.Now(), VerifyOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Violations) != 1 || len(res.Keep.Rules) != 1 {
		t.Fatalf("violations %+v, keep %d", res.Violations, len(res.Keep.Rules))
	}
	res.Drift = []RuleDrift{{RuleID: "cache", Template: "cache refresh done for user alice", Status: "stable"}}
	hidden, err := json.Marshal(res.Shown(false))
	if err != nil {
		t.Fatal(err)
	}
	if s := string(hidden); strings.Contains(s, "alice") || strings.Contains(s, "cache refresh done") || !strings.Contains(s, `"keep_ids":["cache"]`) ||
		!strings.Contains(s, `"text_hidden":true`) {
		t.Fatalf("shown with text hidden: %s", s)
	}
	if res.Keep == nil || res.Keep.Rules[0].Template == "" || res.Drift[0].Template == "" {
		t.Fatal("the result itself must stay whole for -o FILE")
	}
	shown, err := json.Marshal(res.Shown(true))
	if err != nil {
		t.Fatal(err)
	}
	if s := string(shown); !strings.Contains(s, "cache refresh done for user alice") || strings.Contains(s, "keep_ids") {
		t.Fatalf("shown with text: %s", s)
	}
}

// A proxy that answers a sum with one series for each backend leaves drift unmeasured. The error names
// the query, which holds the rule's language, only when text is shown.
func TestDriftWithManySeriesHidesText(t *testing.T) {
	inner := queryLogLoki(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/loki/api/v1/query" {
			_, _ = w.Write([]byte(`{"data":{"resultType":"vector","result":[{"metric":{"b":"1"},"value":[1,"1"]},{"metric":{"b":"2"},"value":[1,"1"]}]}}`))
			return
		}
		inner.Config.Handler.ServeHTTP(w, r)
	}))
	defer srv.Close()
	for _, show := range []bool{false, true} {
		c, rf := verifySetup(t, srv.URL, down(t).URL, false)
		c.Output.ShowText = show
		rf.Rules = rf.Rules[:1]
		rf.Rules[0].Template, rf.Rules[0].Language = "card 4111 refreshed", `\Acard 4111 refreshed\z`
		res, err := Verify(context.Background(), c, rf, time.Now(), VerifyOptions{Drift: true})
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(res.DriftUnmeasured, "expected one series") || !strings.Contains(res.DriftUnmeasured, "got 2") {
			t.Errorf("show %v: %q", show, res.DriftUnmeasured)
		}
		b, err := json.Marshal(res.Shown(show))
		if err != nil {
			t.Fatal(err)
		}
		for name, s := range map[string]string{"drift": res.DriftUnmeasured, "json": string(b), "step summary": StepSummary(res, 1)} {
			if strings.Contains(s, "4111") != show {
				t.Errorf("show %v: %s: %.300s", show, name, s)
			}
		}
	}
}
