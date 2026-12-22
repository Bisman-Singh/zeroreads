package grafana

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// readDocs reads a Grafana with one org that serves docs by path; anything else is an empty list of
// the right shape.
func readDocs(t *testing.T, docs map[string]any) Result {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if d, ok := docs[r.URL.Path]; ok {
			_ = json.NewEncoder(w).Encode(d)
			return
		}
		switch p := r.URL.Path; {
		case p == "/api/orgs":
			_ = json.NewEncoder(w).Encode([]any{map[string]any{"id": 1}})
		case strings.HasPrefix(p, "/apis/"):
			_ = json.NewEncoder(w).Encode(map[string]any{"items": []any{}})
		case strings.Contains(p, "library") || strings.Contains(p, "history"):
			_ = json.NewEncoder(w).Encode(map[string]any{"result": map[string]any{}})
		case strings.Contains(p, "correlations"):
			_ = json.NewEncoder(w).Encode(map[string]any{})
		default:
			_ = json.NewEncoder(w).Encode([]any{})
		}
	}))
	defer srv.Close()
	res, err := (&Client{Base: srv.URL, Token: "tok"}).Read(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return res
}

// queriesAndGaps lists what was read as origin=datasources expr, and the gaps by origin.
func queriesAndGaps(res Result) (map[string]string, map[string]string) {
	qs, gaps := map[string]string{}, map[string]string{}
	for _, q := range res.Queries {
		qs[q.Origin] = strings.Join(q.Datasources, ",") + " " + q.Expr
	}
	for _, g := range res.Gaps {
		gaps[g.Origin] = g.Reason
	}
	return qs, gaps
}

var promDS = map[string]any{"uid": "prom", "name": "Prom", "type": "prometheus"}

// An alert or a correlation on a datasource these credentials cannot list may read Loki: a typed Loki
// reference may run against any Loki, and an untyped one is a gap, as for a panel in the same spot.
// Found by the bug hunt: both were dropped with no gap and no note.
func TestReferencesToUnseenDatasources(t *testing.T) {
	expr := `sum(count_over_time({service_name="auth"} |= "login" [5m]))`
	res := readDocs(t, map[string]any{
		"/api/datasources": []any{promDS},
		"/api/v1/provisioning/alert-rules": []any{
			map[string]any{"uid": "typed", "data": []any{map[string]any{"datasourceUid": "restricted-loki",
				"model": map[string]any{"datasource": map[string]any{"type": "loki", "uid": "restricted-loki"}, "expr": expr}}}},
			map[string]any{"uid": "untyped", "data": []any{map[string]any{"datasourceUid": "restricted", "model": map[string]any{"expr": expr}}}},
			map[string]any{"uid": "prometheus", "data": []any{map[string]any{"datasourceUid": "prom", "model": map[string]any{"expr": "up"}}}},
			map[string]any{"uid": "sql", "data": []any{map[string]any{"datasourceUid": "restricted", "model": map[string]any{"rawSql": "select 1"}}}},
		},
		"/api/datasources/correlations": map[string]any{"totalCount": 2, "correlations": []any{
			map[string]any{"uid": "c1", "targetUID": "restricted-loki", "type": "query", "config": map[string]any{"target": map[string]any{"expr": `{service_name="checkout"}`}}},
			map[string]any{"uid": "c2", "targetUID": "prom", "type": "query", "config": map[string]any{"target": map[string]any{"expr": "up"}}},
		}},
	})
	qs, gaps := queriesAndGaps(res)
	if qs["alertrule:typed/0"] != AnyLoki+" "+expr {
		t.Errorf("typed Loki alert: %q", qs["alertrule:typed/0"])
	}
	for _, origin := range []string{"alertrule:untyped/0", "correlation:c1"} {
		if !strings.Contains(gaps[origin], "cannot see") {
			t.Errorf("%s: gap %q", origin, gaps[origin])
		}
	}
	for _, origin := range []string{"alertrule:prometheus/0", "alertrule:sql/0", "correlation:c2"} {
		if qs[origin] != "" || gaps[origin] != "" {
			t.Errorf("%s reads no Loki: query %q, gap %q", origin, qs[origin], gaps[origin])
		}
	}
}
