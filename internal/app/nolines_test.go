package app

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// analysedScope runs analyze on a Loki whose one service s logged for a day, with the scope given.
// values answers the request for the label's values.
func analysedScope(t *testing.T, scope, more string, values http.HandlerFunc) *Report {
	t.Helper()
	var lines []storedLine
	for _, at := range spread(500, madeAt.Add(-23*time.Hour), madeAt.Add(-time.Hour)) {
		lines = append(lines, storedLine{at, "cache warmed"})
	}
	one, err := url.Parse(storedLoki(t, lines).URL)
	if err != nil {
		t.Fatal(err)
	}
	stored := httputil.NewSingleHostReverseProxy(one)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch query := r.URL.Query().Get("query"); {
		case strings.HasSuffix(r.URL.Path, "/values"):
			values(w, r)
		case strings.HasSuffix(r.URL.Path, "/labels"):
			_, _ = io.WriteString(w, `{"status":"success","data":["service_name"]}`)
		case query != "" && !strings.Contains(query, `{service_name="s"}`):
			_, _ = io.WriteString(w, `{"status":"success","data":{"resultType":"vector","result":[]}}`)
		default:
			stored.ServeHTTP(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	pipeline := filepath.Join(t.TempDir(), "collector.yaml")
	if err := os.WriteFile(pipeline, []byte("receivers: {otlp: {}}\nexporters: {otlp_http/loki: {}}\nservice: {pipelines: {logs: {receivers: [otlp], exporters: [otlp_http/loki]}}}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := LoadConfig(write(t, "loki: {url: '"+srv.URL+"'}\nscope: {"+scope+"}\nevidence: {query_log: {enabled: false}, ruler: false}\n"+
		"collector: {config_files: ['"+pipeline+"'], pipeline: logs, sinks: {otlp_http/loki: {loki: true}}}\n"+more))
	if err != nil {
		t.Fatal(err)
	}
	rep, err := Analyze(context.Background(), c, madeAt)
	if err != nil {
		t.Fatal(err)
	}
	return rep
}

func answer(values ...string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `{"status":"success","data":["`+strings.Join(values, `","`)+`"]}`)
	}
}

func nothing(w http.ResponseWriter, _ *http.Request) {
	_, _ = io.WriteString(w, `{"status":"success"}`)
}

// A service without lines is named with the settings to check: an empty report alone reads as nothing
// to save.
func TestReportNamesServicesWithoutLines(t *testing.T) {
	const typo = `No log lines with service_name="chekout" in the last 24h. Check scope.services, scope.loki_label and discovery.window.`
	for _, c := range []struct {
		name, scope, more string
		values            http.HandlerFunc
		want, never       []string
	}{
		{"the only service", "services: [chekout]", "", answer("s", "api"), []string{typo, "Values of service_name in the last 24h: api, s."}, nil},
		{"one of two", "services: [s, chekout]", "", answer("s"), []string{typo, "cache warmed"}, []string{`service_name="s"`}},
		{"both", "services: [chekout, serach]", "", answer("s"), []string{typo, `No log lines with service_name="serach"`}, nil},
		{"none", "services: [s]", "", answer("s"), []string{"cache warmed"}, []string{"No log lines", "Values of"}},
		{"many values", "services: [chekout]", "", answer("a", "b", "c", "d", "e", "f", "g", "h", "i", "j", "k", "l"),
			[]string{"Values of service_name in the last 24h: a, b, c, d, e, f, g, h, i, j and 2 more."}, []string{", k"}},
		{"a refused list", "services: [chekout]", "", func(w http.ResponseWriter, _ *http.Request) { http.Error(w, "too many", http.StatusBadRequest) },
			[]string{typo}, []string{"Values of", "too many"}},
		{"a label nothing has", "services: [s], loki_label: app", "", nothing,
			[]string{`No log lines with app="s" in the last 24h.`, "No stream has the label app in the last 24h."}, []string{"Values of"}},
		{"a label nothing has, every service", "loki_label: app", "", nothing,
			[]string{"No stream has the label app in the last 24h. Check scope.loki_label and discovery.window."}, []string{"Values of", "No log lines"}},
		{"an empty window", "services: [s]", "discovery: {window: 1m}\n", answer("s"),
			[]string{`No log lines with service_name="s" in the last 1m.`, "Values of service_name in the last 24h: s."}, nil},
		{"a listed service that is quiet", "", "discovery: {window: 1m}\n", answer("s"),
			[]string{`No log lines with service_name="s" in the last 1m. Check discovery.window.`}, []string{"scope.services"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			md := Markdown(analysedScope(t, c.scope, c.more, c.values))
			contains(t, md, c.want...)
			lacks(t, md, c.never...)
		})
	}
}

// A gap in policy.acknowledge is marked, and the text over the gaps does not say that it blocks.
func TestReportMarksAcknowledgedGaps(t *testing.T) {
	const blocks = "Each blocks every rule until fixed or acknowledged"
	some := Markdown(analysedScope(t, "services: [s]", "policy: {acknowledge: [ruler-not-checked]}\n", nothing))
	contains(t, some, blocks, "- `ruler-not-checked`, acknowledged (", "- `querylog-disabled` (")
	all := Markdown(analysedScope(t, "services: [s]", "policy: {acknowledge: [ruler-not-checked, querylog-disabled, grafana-not-configured]}\n", nothing))
	contains(t, all, "All are acknowledged in `policy.acknowledge`, so they block no rule.", "- `querylog-disabled`, acknowledged (")
	lacks(t, all, blocks)
}

// A query log without a line has no oldest one to give the time of.
func TestReportWithAnEmptyQueryLog(t *testing.T) {
	rep := &Report{GeneratedAt: madeAt}
	contains(t, Markdown(rep), "0 distinct queries from 0 lines, oldest none\n")
	lacks(t, Markdown(rep), "0001-01-01")
	rep.Evidence.QueryLogOldest = madeAt
	contains(t, Markdown(rep), "oldest "+madeAt.Format(time.RFC3339)+"\n")
}
