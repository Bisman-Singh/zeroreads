package grafana

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/Bisman-Singh/zeroreads/internal/logql"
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

var (
	promDS = map[string]any{"uid": "prom", "name": "Prom", "type": "prometheus"}
	lokiDS = map[string]any{"uid": "loki", "name": "Loki", "type": "loki", "url": "http://loki:3100", "isDefault": true}
)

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

// A Logs Drilldown link shows the streams its filters select. Its stream filters are read; line,
// field and level filters only narrow what it shows, so leaving them out widens the reader. Found by
// the bug hunt: such links were skipped with no gap.
func TestDrilldownShortLinks(t *testing.T) {
	link := func(params string) string { return "a/grafana-lokiexplore-app/explore/service/checkout/logs?" + params }
	res := readDocs(t, map[string]any{
		"/api/datasources": []any{lokiDS, promDS},
		"/apis/shorturl.grafana.app/v1beta1/namespaces/default/shorturls": map[string]any{"items": []any{
			map[string]any{"metadata": map[string]any{"name": "s1"}, "spec": map[string]any{"path": link("var-ds=loki&var-filters=" +
				url.QueryEscape("service_name|=|checkout") + "&var-filters=" + url.QueryEscape("namespace|!=|dev") +
				"&var-lineFilters=" + url.QueryEscape("caseSensitive,0|__gfp__=|order placed"))}},
			map[string]any{"metadata": map[string]any{"name": "s2"}, "spec": map[string]any{"path": "/" + link("var-filters="+url.QueryEscape(`app|=|a "quoted" \ value`))}},
			map[string]any{"metadata": map[string]any{"name": "s3"}, "spec": map[string]any{"path": link("var-ds=loki&var-filters=" + url.QueryEscape("service_name|=~|check.*"))}},
		}},
	})
	qs, gaps := queriesAndGaps(res)
	if qs["shorturl:s1"] != `loki {service_name="checkout"}` || qs["shorturl:s2"] != AnyLoki+` {app="a \"quoted\" \\ value"}` {
		t.Errorf("queries %v", qs)
	}
	if m := mustParse(t, res, "shorturl:s2"); m.Name != "app" || m.Op != "=" || m.Value != `a "quoted" \ value` {
		t.Errorf("the value was not written as a LogQL string: %+v", m)
	}
	if !strings.Contains(gaps["shorturl:s3"], "Drilldown") || qs["shorturl:s3"] != "" {
		t.Errorf("a link without an equality stream filter: gap %q, query %q", gaps["shorturl:s3"], qs["shorturl:s3"])
	}
}

// A classic annotation without a datasource runs on the default datasource, as a panel does. Found
// by the bug hunt: it was dropped.
func TestAnnotationOnTheDefaultDatasource(t *testing.T) {
	res := readDocs(t, map[string]any{
		"/api/datasources": []any{lokiDS},
		"/apis/dashboard.grafana.app/v1/namespaces/default/dashboards": map[string]any{"items": []any{map[string]any{"metadata": map[string]any{"name": "d"},
			"spec": map[string]any{"annotations": map[string]any{"list": []any{
				map[string]any{"datasource": nil, "expr": `{service_name="checkout"} |= "deploy"`, "enable": true},
				map[string]any{"datasource": map[string]any{"type": "grafana", "uid": "-- Grafana --"}, "enable": true},
			}}}}}},
	})
	qs, _ := queriesAndGaps(res)
	if qs["dashboard:d/annotation:0"] != `loki {service_name="checkout"} |= "deploy"` || len(qs) != 1 {
		t.Errorf("queries %v", qs)
	}
}

// mustParse is the first stream matcher of the query read at origin.
func mustParse(t *testing.T, res Result, origin string) logql.Matcher {
	t.Helper()
	for _, q := range res.Queries {
		if q.Origin == origin {
			parsed, err := logql.Parse(q.Expr)
			if err != nil {
				t.Fatalf("%s: %v", origin, err)
			}
			return parsed.Selections[0].Matchers[0]
		}
	}
	t.Fatalf("no query at %s", origin)
	return logql.Matcher{}
}

// A dashboard's datasource variables belong to that dashboard. A link, an alert or a history entry
// read after it that names a datasource by a variable may mean any Loki. Found while fixing the bug
// hunt's Grafana items: the last dashboard's variables were still applied, and a Prometheus variable
// of the same name dropped the link's query.
func TestDashboardVariablesStayInTheirDashboard(t *testing.T) {
	panes, _ := json.Marshal(map[string]any{"a": map[string]any{"datasource": "$ds", "queries": []any{map[string]any{"refId": "A", "expr": `{service_name="checkout"}`}}}})
	res := readDocs(t, map[string]any{
		"/api/datasources": []any{lokiDS, promDS},
		"/apis/dashboard.grafana.app/v1/namespaces/default/dashboards": map[string]any{"items": []any{map[string]any{"metadata": map[string]any{"name": "d"},
			"spec": map[string]any{"templating": map[string]any{"list": []any{map[string]any{"name": "ds", "type": "datasource", "query": "prometheus"}}}}}}},
		"/apis/shorturl.grafana.app/v1beta1/namespaces/default/shorturls": map[string]any{"items": []any{
			map[string]any{"metadata": map[string]any{"name": "s1"}, "spec": map[string]any{"path": "explore?panes=" + url.QueryEscape(string(panes))}}}},
	})
	qs, _ := queriesAndGaps(res)
	if qs["shorturl:s1/a/0"] != AnyLoki+` {service_name="checkout"}` {
		t.Fatalf("queries %v", qs)
	}
}

// A classic panel on a datasource named only by a UID or name these credentials cannot list has an
// unknown type. It reads Loki when its query is LogQL that selects streams, and is not Loki otherwise.
func TestUntypedUnknownDatasourceRunningLogQL(t *testing.T) {
	panel := func(id int, ds any, expr string) map[string]any {
		return map[string]any{"id": id, "datasource": ds, "targets": []any{map[string]any{"refId": "A", "expr": expr}}}
	}
	res := readDocs(t, map[string]any{
		"/api/datasources": []any{promDS, lokiDS},
		"/apis/dashboard.grafana.app/v1/namespaces/default/dashboards": map[string]any{"items": []any{map[string]any{
			"metadata": map[string]any{"name": "d"}, "spec": map[string]any{"panels": []any{
				panel(1, "Hidden Loki", `{app="pay"} |= "declined"`),
				panel(2, map[string]any{"uid": "hidden"}, `sum(count_over_time({app="pay"}[5m]))`),
				panel(3, map[string]any{"uid": "hidden"}, `rate(http_requests_total{job="pay"}[5m])`),
				panel(4, map[string]any{"uid": "hidden", "type": "prometheus"}, `{app="pay"}`),
				panel(5, "Prom", `{app="pay"}`),
				panel(6, map[string]any{"uid": "-- Grafana --"}, `{app="pay"}`),
			}}}}},
	})
	qs, _ := queriesAndGaps(res)
	for id, want := range map[string]string{
		"1": `* {app="pay"} |= "declined"`, "2": `* sum(count_over_time({app="pay"}[5m]))`, "3": "", "4": "", "5": "", "6": "",
	} {
		if got := qs["dashboard:d/panel:"+id+"/A"]; got != want {
			t.Errorf("panel %s: %q, want %q", id, got, want)
		}
	}
}
