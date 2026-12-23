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
	srv := docServer(docs)
	defer srv.Close()
	res, err := (&Client{Base: srv.URL, Token: "tok"}).Read(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return res
}

// docServer is the Grafana readDocs reads.
func docServer(docs map[string]any) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
// reference may run against any Loki. An untyped one is resolved as a panel's is: LogQL that selects
// streams may read any Loki, a query that is not LogQL but may still run on Loki is a gap, and PromQL
// reads no Loki. None is dropped without a reader or a gap when it may read Loki.
func TestReferencesToUnseenDatasources(t *testing.T) {
	expr := `sum(count_over_time({service_name="auth"} |= "login" [5m]))`
	res := readDocs(t, map[string]any{
		"/api/datasources": []any{promDS},
		"/api/v1/provisioning/alert-rules": []any{
			map[string]any{"uid": "typed", "data": []any{map[string]any{"datasourceUid": "restricted-loki",
				"model": map[string]any{"datasource": map[string]any{"type": "loki", "uid": "restricted-loki"}, "expr": expr}}}},
			map[string]any{"uid": "untyped", "data": []any{map[string]any{"datasourceUid": "restricted", "model": map[string]any{"expr": expr}}}},
			map[string]any{"uid": "untyped-promql", "data": []any{map[string]any{"datasourceUid": "restricted", "model": map[string]any{"expr": "rate(http_requests_total[5m])"}}}},
			map[string]any{"uid": "untyped-unparsed", "data": []any{map[string]any{"datasourceUid": "restricted", "model": map[string]any{"expr": `{service_name="auth"} | newparser`}}}},
			map[string]any{"uid": "prometheus", "data": []any{map[string]any{"datasourceUid": "prom", "model": map[string]any{"expr": "up"}}}},
			map[string]any{"uid": "sql", "data": []any{map[string]any{"datasourceUid": "restricted", "model": map[string]any{"rawSql": "select 1"}}}},
		},
		"/api/datasources/correlations": map[string]any{"totalCount": 4, "correlations": []any{
			map[string]any{"uid": "c1", "targetUID": "restricted-loki", "type": "query", "config": map[string]any{"target": map[string]any{"expr": `{service_name="checkout"}`}}},
			map[string]any{"uid": "c3", "targetUID": "restricted", "type": "query", "config": map[string]any{"target": map[string]any{"expr": "up"}}},
			map[string]any{"uid": "c4", "targetUID": "restricted", "type": "query", "config": map[string]any{"target": map[string]any{"expr": "$query"}}},
			map[string]any{"uid": "c2", "targetUID": "prom", "type": "query", "config": map[string]any{"target": map[string]any{"expr": "up"}}},
		}},
	})
	qs, gaps := queriesAndGaps(res)
	for origin, want := range map[string]string{"alertrule:typed/0": expr, "alertrule:untyped/0": expr, "correlation:c1": `{service_name="checkout"}`} {
		if qs[origin] != AnyLoki+" "+want {
			t.Errorf("%s: %q, want a reader of any Loki", origin, qs[origin])
		}
	}
	for _, origin := range []string{"alertrule:untyped-unparsed/0", "correlation:c4"} {
		if !strings.Contains(gaps[origin], "cannot see") || qs[origin] != "" {
			t.Errorf("%s: gap %q", origin, gaps[origin])
		}
	}
	for _, origin := range []string{"alertrule:prometheus/0", "alertrule:sql/0", "correlation:c2", "alertrule:untyped-promql/0", "correlation:c3"} {
		if qs[origin] != "" || gaps[origin] != "" {
			t.Errorf("%s reads no Loki: query %q, gap %q", origin, qs[origin], gaps[origin])
		}
	}
}

// A Logs Drilldown link shows the streams its filters select. Its stream filters are read; line,
// field and level filters only narrow what it shows, so leaving them out widens the reader. Such a
// link is never skipped without a gap.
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

// A classic annotation without a datasource runs on the default datasource, as a panel does, so its
// query is read.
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
// read after it that names a datasource by a variable may mean any Loki: the last dashboard's
// variables do not apply to it, and a Prometheus variable of the same name does not drop its query.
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
// unknown type. It reads Loki when its query is LogQL that selects streams. A query that is not LogQL is
// a gap when it may still be a Loki query zeroreads cannot read, and PromQL reads no Loki.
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
				panel(7, map[string]any{"uid": "hidden"}, `sum by (app) (rate({app="pay"} | newparser [5m]))`),
			}}}}},
	})
	qs, gaps := queriesAndGaps(res)
	for id, want := range map[string]string{
		"1": `* {app="pay"} |= "declined"`, "2": `* sum(count_over_time({app="pay"}[5m]))`, "3": "", "4": "", "5": "", "6": "", "7": "",
	} {
		if got := qs["dashboard:d/panel:"+id+"/A"]; got != want {
			t.Errorf("panel %s: %q, want %q", id, got, want)
		}
		if gap := gaps["dashboard:d/panel:"+id+"/A"]; (id == "7") != (gap != "") {
			t.Errorf("panel %s: gap %q", id, gap)
		}
	}
}

// A query on a datasource these credentials cannot list, named only by its UID, is resolved the same
// way wherever Grafana stores it: LogQL that selects streams reads any Loki, a query that is not LogQL
// but may still run on Loki is a gap, and PromQL or LogQL without a selector reads nothing. None that
// may read Loki is dropped without a reader or a gap.
func TestUnseenDatasourceIsResolvedOneWayEverywhere(t *testing.T) {
	logs := func(site string) string { return `{app="pay"} |= "` + site + `"` }
	unparsed := func(site string) string { return `{app="pay"} | newparser_` + strings.ReplaceAll(site, " ", "_") }
	promql := func(site string) string { return "rate(" + strings.ReplaceAll(site, " ", "_") + "_total[5m])" }
	const noSelector = "vector(1)"
	hidden := map[string]any{"uid": "hidden"}
	target := func(ref, expr string) map[string]any { return map[string]any{"refId": ref, "expr": expr} }
	classic := func(id int, expr string) map[string]any {
		return map[string]any{"id": id, "datasource": hidden, "targets": []any{target("A", expr)}}
	}
	annotation := func(expr string) map[string]any {
		return map[string]any{"datasource": "hidden", "expr": expr, "enable": true}
	}
	v2 := func(expr string) map[string]any {
		return map[string]any{"spec": map[string]any{"query": map[string]any{"datasource": map[string]any{"name": "hidden"}, "spec": map[string]any{"expr": expr}}}}
	}
	panes, _ := json.Marshal(map[string]any{"a": map[string]any{"datasource": "hidden",
		"queries": []any{target("A", logs("short link")), target("B", unparsed("short link")), target("C", noSelector), target("D", promql("short link"))}}})
	left, _ := json.Marshal(map[string]any{"datasource": "hidden", "queries": []any{target("A", unparsed("legacy link")), target("B", promql("legacy link"))}})
	alert := func(uid, expr string) map[string]any {
		return map[string]any{"uid": uid, "data": []any{map[string]any{"datasourceUid": "hidden", "model": map[string]any{"expr": expr}}}}
	}
	correlation := func(uid, expr string) map[string]any {
		return map[string]any{"uid": uid, "targetUID": "hidden", "type": "query", "config": map[string]any{"target": map[string]any{"expr": expr}}}
	}
	res := readDocs(t, map[string]any{
		"/api/datasources": []any{promDS},
		"/apis/dashboard.grafana.app/v1/namespaces/default/dashboards": map[string]any{"items": []any{map[string]any{
			"metadata": map[string]any{"name": "d"}, "spec": map[string]any{
				"panels": []any{classic(1, logs("panel")), classic(2, unparsed("panel")), classic(3, noSelector), classic(4, promql("panel"))},
				"annotations": map[string]any{"list": []any{annotation(logs("annotation")), annotation(unparsed("annotation")), annotation(noSelector),
					annotation(promql("annotation"))}},
			}}}},
		"/apis/dashboard.grafana.app/v2/namespaces/default/dashboards": map[string]any{"items": []any{map[string]any{
			"metadata": map[string]any{"name": "v"}, "spec": map[string]any{
				"elements": map[string]any{"p": map[string]any{"kind": "Panel", "spec": map[string]any{"data": map[string]any{"spec": map[string]any{
					"queries": []any{v2(logs("v2 panel")), v2(unparsed("v2 panel")), v2(noSelector), v2(promql("v2 panel"))}}}}}},
				"annotations": []any{v2(unparsed("v2 annotation")), v2(promql("v2 annotation"))},
			}}}},
		"/api/library-elements": map[string]any{"result": map[string]any{"totalCount": 1, "elements": []any{
			map[string]any{"uid": "lib", "model": map[string]any{"id": 9, "datasource": "hidden", "targets": []any{
				target("A", unparsed("library panel")), target("B", promql("library panel"))}}}}}},
		"/apis/shorturl.grafana.app/v1beta1/namespaces/default/shorturls": map[string]any{"items": []any{
			map[string]any{"metadata": map[string]any{"name": "s1"}, "spec": map[string]any{"path": "explore?panes=" + url.QueryEscape(string(panes))}},
			map[string]any{"metadata": map[string]any{"name": "s2"}, "spec": map[string]any{"path": "explore?left=" + url.QueryEscape(string(left))}},
		}},
		"/api/query-history": map[string]any{"result": map[string]any{"totalCount": 1, "queryHistory": []any{map[string]any{"uid": "h1", "datasourceUid": "hidden",
			"queries": []any{target("A", logs("history")), target("B", unparsed("history")), target("C", noSelector), target("D", promql("history"))}}}}},
		"/api/v1/provisioning/alert-rules": []any{alert("a1", logs("alert")), alert("a2", unparsed("alert")), alert("a3", noSelector), alert("a4", promql("alert"))},
		"/api/datasources/correlations": map[string]any{"totalCount": 4, "correlations": []any{
			correlation("c1", logs("correlation")), correlation("c2", unparsed("correlation")), correlation("c3", noSelector), correlation("c4", promql("correlation"))}},
	})
	qs, gaps := queriesAndGaps(res)
	reads := map[string]string{"dashboard:d/panel:1/A": "panel", "dashboard:d/annotation:0": "annotation", "dashboard:v/p/0": "v2 panel",
		"shorturl:s1/a/0": "short link", "queryhistory:h1/0": "history", "alertrule:a1/0": "alert", "correlation:c1": "correlation"}
	gapped := []string{"dashboard:d/panel:2/A", "dashboard:d/annotation:1", "dashboard:v/p/1", "dashboard:v/annotation:0", "librarypanel:lib/panel:9/A",
		"shorturl:s1/a/1", "shorturl:s2/left/0", "queryhistory:h1/1", "alertrule:a2/0", "correlation:c2"}
	nothing := []string{"dashboard:d/panel:3/A", "dashboard:d/annotation:2", "dashboard:v/p/2", "shorturl:s1/a/2", "queryhistory:h1/2", "alertrule:a3/0", "correlation:c3",
		"dashboard:d/panel:4/A", "dashboard:d/annotation:3", "dashboard:v/p/3", "dashboard:v/annotation:1", "librarypanel:lib/panel:9/B",
		"shorturl:s1/a/3", "shorturl:s2/left/1", "queryhistory:h1/3", "alertrule:a4/0", "correlation:c4"}
	for origin, site := range reads {
		if qs[origin] != AnyLoki+" "+logs(site) || gaps[origin] != "" {
			t.Errorf("%s: query %q gap %q, want a reader of any Loki", origin, qs[origin], gaps[origin])
		}
	}
	for _, origin := range gapped {
		if !strings.Contains(gaps[origin], `"hidden", which these credentials cannot see`) || qs[origin] != "" || strings.Contains(gaps[origin], "newparser") {
			t.Errorf("%s: query %q gap %q, want a gap that does not quote the query", origin, qs[origin], gaps[origin])
		}
	}
	for _, origin := range nothing {
		if qs[origin] != "" || gaps[origin] != "" {
			t.Errorf("%s: query %q gap %q, want nothing: it reads no Loki", origin, qs[origin], gaps[origin])
		}
	}
}

// Grafana serves every dashboard in both schema versions, so one query on a datasource these
// credentials cannot see is one gap for the dashboard, not one per version.
func TestUnseenDatasourceGapOncePerDashboard(t *testing.T) {
	expr := `{app="pay"} | newparser`
	res := readDocs(t, map[string]any{
		"/api/datasources": []any{promDS},
		"/apis/dashboard.grafana.app/v1/namespaces/default/dashboards": map[string]any{"items": []any{map[string]any{
			"metadata": map[string]any{"name": "d"}, "spec": map[string]any{"panels": []any{
				map[string]any{"id": 1, "datasource": "hidden", "targets": []any{map[string]any{"refId": "A", "expr": expr}}}}}}}},
		"/apis/dashboard.grafana.app/v2/namespaces/default/dashboards": map[string]any{"items": []any{map[string]any{
			"metadata": map[string]any{"name": "d"}, "spec": map[string]any{"elements": map[string]any{"panel-1": map[string]any{"kind": "Panel",
				"spec": map[string]any{"data": map[string]any{"spec": map[string]any{"queries": []any{map[string]any{"spec": map[string]any{
					"query": map[string]any{"datasource": map[string]any{"name": "hidden"}, "spec": map[string]any{"expr": expr}}}}}}}}}}}}}},
	})
	_, gaps := queriesAndGaps(res)
	if len(gaps) != 2 || gaps["dashboard:d/panel:1/A"] == "" || gaps["queryhistory"] == "" {
		t.Errorf("gaps %v, want the panel's once and the query history's", gaps)
	}
}
