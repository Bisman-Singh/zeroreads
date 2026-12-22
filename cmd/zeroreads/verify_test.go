package main

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/Bisman-Singh/zeroreads/internal/analyze"
	"github.com/Bisman-Singh/zeroreads/internal/app"
	"github.com/Bisman-Singh/zeroreads/internal/emit"
	"github.com/Bisman-Singh/zeroreads/internal/templating"
)

// verifyExit runs verify against one Grafana and the analysed Loki at lokiURL, with the query log and
// ruler off, on one enforced rule, and returns its exit code.
func verifyExit(t *testing.T, grafanaURL, lokiURL string, drift bool, ack ...string) int {
	t.Helper()
	dir := t.TempDir()
	collector := "receivers: {otlp: {protocols: {grpc: {}}}}\nprocessors: {batch: {}}\nexporters:\n  otlp_http/loki: {endpoint: http://loki:3100/otlp}\n" +
		"  otlp_http/metrics: {endpoint: http://prom:9090/api/v1/otlp}\nservice:\n  pipelines:\n    logs: {receivers: [otlp], processors: [batch], exporters: [otlp_http/loki]}\n"
	cfg := "loki: {url: " + lokiURL + "}\nscope: {services: [checkout]}\nevidence:\n  window: 1h\n  query_log: {enabled: false}\n  ruler: false\n" +
		"  grafana: [{url: " + grafanaURL + ", datasources: [loki]}]\n" +
		"collector: {config_files: [" + filepath.Join(dir, "collector.yaml") + "], pipeline: logs, after: batch, measure_exporters: [otlp_http/metrics],\n" +
		"  aggregate_exporters: [otlp_http/metrics], sinks: {otlp_http/loki: {loki: true}}}\npolicy: {acknowledge: [" + strings.Join(append([]string{"querylog-disabled", "ruler-not-checked"}, ack...), ", ") + "]}\n"
	for name, body := range map[string]string{"collector.yaml": collector, "zeroreads.yaml": cfg} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	c, err := app.LoadConfig(filepath.Join(dir, "zeroreads.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	drain, err := templating.DrainVersion()
	if err != nil {
		t.Fatal(err)
	}
	lang := `\Aheartbeat ok\z`
	id := analyze.Candidate{Service: "checkout", Language: lang}.ID()
	rf := &app.RulesFile{DrainVersion: drain, DrainConfigHash: c.DrainConfigHash(), LokiLabel: "service_name", Rules: []app.EnforcedRule{{
		Rule: emit.Rule{ID: id, ScopeAttr: "service.name", ScopeValue: "checkout", Language: lang, Action: "drop"}, Service: "checkout"}}}
	rules := filepath.Join(dir, "rules.json")
	if err := app.SaveRules(rules, rf); err != nil {
		t.Fatal(err)
	}
	var stderr bytes.Buffer
	args := []string{"verify", "-c", filepath.Join(dir, "zeroreads.yaml"), "-rules", rules, "-drift=" + strconv.FormatBool(drift)}
	code := run(context.Background(), args, &stderr)
	if stderr.Len() != 0 {
		t.Fatalf("exit %d with an error, not from the check itself: %q", code, stderr.String())
	}
	return code
}

// An evidence source that cannot be read is "could not check": verify exits 1 and reverts nothing,
// never 0, so a scheduled check cannot pass while Grafana is down.
func TestVerifyExitsOneWhenEvidenceIsUnreadable(t *testing.T) {
	down := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "upstream connect error", http.StatusInternalServerError)
	}))
	defer down.Close()
	if code := verifyExit(t, down.URL, "http://loki.invalid", false); code != 1 {
		t.Fatalf("exit %d, want 1", code)
	}
}

// Drift that was asked for and could not be measured also exits 1, with every reader checked and
// nothing reverted; without drift the same evidence passes.
func TestVerifyExitsOneWhenOnlyDriftIsUnmeasured(t *testing.T) {
	loki := httptest.NewServer(http.NotFoundHandler())
	defer loki.Close()
	grafana := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch p := r.URL.Path; {
		case p == "/api/orgs":
			_, _ = io.WriteString(w, `[{"id":1}]`)
		case p == "/api/datasources":
			_, _ = io.WriteString(w, `[{"uid":"loki","type":"loki","url":"`+loki.URL+`"}]`)
		case p == "/api/search", p == "/api/v1/provisioning/alert-rules":
			_, _ = io.WriteString(w, `[]`)
		case strings.HasPrefix(p, "/apis/"):
			_, _ = io.WriteString(w, `{"items":[]}`)
		case p == "/api/library-elements":
			_, _ = io.WriteString(w, `{"result":{"totalCount":0,"elements":[]}}`)
		case p == "/api/query-history":
			_, _ = io.WriteString(w, `{"result":{"totalCount":0,"queryHistory":[]}}`)
		case p == "/api/datasources/correlations":
			_, _ = io.WriteString(w, `{"correlations":[],"totalCount":0}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer grafana.Close()
	ack := "grafana-queryhistory:" + strings.TrimPrefix(grafana.URL, "http://")
	if code := verifyExit(t, grafana.URL, loki.URL, false, ack); code != 0 {
		t.Fatalf("without drift: exit %d, want 0", code)
	}
	if code := verifyExit(t, grafana.URL, loki.URL, true, ack); code != 1 {
		t.Fatalf("drift unmeasured: exit %d, want 1", code)
	}
}

// verify -o - prints the rules that remain safe into a log the chart keeps. With text hidden it
// names them by ID, since their templates and languages are log lines.
func TestPrintKeepLeavesOutRuleText(t *testing.T) {
	res := &app.VerifyResult{Keep: &app.RulesFile{Rules: []app.EnforcedRule{
		{Rule: emit.Rule{ID: "r-a", Language: `\Acard 4111 declined\z`, Action: "drop"}, Template: "card 4111 declined"},
		{Rule: emit.Rule{ID: "r-b", Language: `\Aok\z`, Action: "drop"}, Template: "ok"},
	}}}
	var hidden, shown, none bytes.Buffer
	if err := printKeep(&hidden, res.Shown(false)); err != nil {
		t.Fatal(err)
	}
	if s := hidden.String(); strings.Contains(s, "4111") || !strings.Contains(s, "r-a, r-b") {
		t.Fatalf("text hidden: %q", s)
	}
	if err := printKeep(&shown, res.Shown(true)); err != nil {
		t.Fatal(err)
	}
	if s := shown.String(); !strings.Contains(s, "card 4111 declined") || !strings.Contains(s, `"ID": "r-b"`) {
		t.Fatalf("text shown: %q", s)
	}
	if err := printKeep(&none, (&app.VerifyResult{Keep: &app.RulesFile{}}).Shown(false)); err != nil {
		t.Fatal(err)
	}
	if s := none.String(); !strings.Contains(s, "remain safe: none") {
		t.Fatalf("no rule kept: %q", s)
	}
}
