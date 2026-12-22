package app

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// The logs of a span are a gap only where they are in the analysed Loki, under a key that names the
// tracing datasource, and a custom query names its service by the configured label.
func TestTraceToLogsGapIsAboutTheAnalysedLoki(t *testing.T) {
	const analysed, other = "http://loki:3100", "http://other:3100"
	tempo := func(uid, logs, query string) map[string]any {
		return map[string]any{"uid": uid, "name": uid, "type": "tempo", "jsonData": map[string]any{
			"tracesToLogsV2": map[string]any{"datasourceUid": logs, "customQuery": query != "", "query": query}}}
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var answer any = []any{}
		switch p := r.URL.Path; {
		case p == "/api/orgs":
			answer = []any{map[string]any{"id": 1}}
		case p == "/api/datasources":
			answer = []any{
				map[string]any{"uid": "loki", "name": "loki", "type": "loki", "url": analysed},
				map[string]any{"uid": "loki2", "name": "loki2", "type": "loki", "url": other},
				tempo("t-tags", "loki", ""), tempo("t-other", "loki2", ""), tempo("t-hidden", "gone", ""),
				tempo("t-named", "loki", `{app="checkout"}`), tempo("t-label", "loki", `{service_name="checkout"}`)}
		case strings.HasPrefix(p, "/apis/"):
			answer = map[string]any{"items": []any{}}
		case strings.Contains(p, "library") || strings.Contains(p, "history") || strings.Contains(p, "correlations"):
			answer = map[string]any{"result": map[string]any{}}
		}
		_ = json.NewEncoder(w).Encode(answer)
	}))
	defer srv.Close()
	c := &Config{Loki: LokiConfig{URL: analysed}, Scope: ScopeConfig{LokiLabel: "app"}}
	queries, gaps := c.readGrafana(t.Context(), GrafanaConfig{URL: srv.URL, OtherDatasources: []string{"loki2"}}, &Report{})
	keys := map[string]bool{}
	for _, g := range gaps {
		keys[g.Key] = true
	}
	host := strings.TrimPrefix(srv.URL, "http://")
	want := []string{"grafana-queryhistory:" + host}
	for _, uid := range []string{"t-tags", "t-hidden", "t-label"} {
		want = append(want, "grafana-tracestologs:"+host+"/org1/tracestologs:"+uid)
	}
	for _, k := range want {
		if !keys[k] {
			t.Errorf("no gap %s", k)
		}
	}
	if len(gaps) != len(want) {
		t.Errorf("gaps %+v", gaps)
	}
	if len(queries) != 1 || !strings.HasSuffix(queries[0].Origin, "tracestologs:t-named") {
		t.Errorf("queries %+v", queries)
	}
}
