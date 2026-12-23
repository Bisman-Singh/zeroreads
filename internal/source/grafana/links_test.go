package grafana

import (
	"encoding/json"
	"net/url"
	"strings"
	"testing"

	"github.com/Bisman-Singh/zeroreads/internal/logql"
)

func jsonOf(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// exploreURL is a link to Explore with one query, in the format of the parameter.
func exploreURL(t *testing.T, param, datasource, expr string) string {
	t.Helper()
	query := map[string]any{"refId": "A", "expr": expr}
	pane := map[string]any{"datasource": datasource, "queries": []any{query}}
	switch param {
	case "panes":
		return "/explore?schemaVersion=1&orgId=1&panes=" + url.QueryEscape(jsonOf(t, map[string]any{"a": pane}))
	case "list":
		return "/explore?orgId=1&left=" + url.QueryEscape(jsonOf(t, []any{"now-1h", "now", datasource, query, map[string]any{"ui": []any{true}}}))
	}
	return "/explore?orgId=1&" + param + "=" + url.QueryEscape(jsonOf(t, pane))
}

// readLinks reads a Grafana with these dashboards, by name, in both schema versions.
func readLinks(t *testing.T, classic, v2 map[string]any) Result {
	t.Helper()
	items := func(specs map[string]any) map[string]any {
		var out []any
		for name, spec := range specs {
			out = append(out, map[string]any{"metadata": map[string]any{"name": name}, "spec": spec})
		}
		return map[string]any{"items": out}
	}
	return readDocs(t, map[string]any{
		"/api/datasources": []any{lokiDS, promDS},
		"/apis/dashboard.grafana.app/v1/namespaces/default/dashboards": items(classic),
		"/apis/dashboard.grafana.app/v2/namespaces/default/dashboards": items(v2),
	})
}

// linkedPanel is a panel on Prometheus whose data link is this URL.
func linkedPanel(link string) map[string]any {
	return map[string]any{"id": 1, "datasource": map[string]any{"type": "prometheus", "uid": "prom"}, "targets": []any{map[string]any{"refId": "A", "expr": "up"}},
		"fieldConfig": map[string]any{"defaults": map[string]any{"links": []any{map[string]any{"title": "View logs", "url": link}}}}}
}

func panels(p ...any) map[string]any { return map[string]any{"panels": p} }

// A link to Explore stored in a dashboard runs its query when somebody follows it, so it reads what it
// says, in every format Explore still opens and wherever a dashboard keeps links.
func TestDashboardLinksToExploreAreReaders(t *testing.T) {
	const expr = `{service_name="checkout"} |= "order placed"`
	drilldown := "/a/grafana-lokiexplore-app/explore/service/checkout/logs?var-ds=loki&var-filters=" + url.QueryEscape("service_name|=|checkout")
	panes := exploreURL(t, "panes", "loki", expr)
	raw := `/explore?orgId=1&left=["now-1h","now","Loki",{"expr":"{service_name=\"$app\"} |= \"order placed\""},{"ui":[true,true,true,"none"]}]`
	for name, spec := range map[string]any{
		"panes":                    panels(linkedPanel(panes)),
		"left":                     panels(linkedPanel(exploreURL(t, "left", "loki", expr))),
		"right":                    panels(linkedPanel(exploreURL(t, "right", "loki", expr))),
		"list":                     panels(linkedPanel(exploreURL(t, "list", "Loki", expr))),
		"written without encoding": panels(linkedPanel(raw)),
		"a variable with quotes":   panels(linkedPanel(`/explore?left={"datasource":"loki","queries":[{"expr":"{service_name=\"checkout\"} |= \"${__data.fields["Order ID"]}\""}]}`)),
		"a host and a sub-path":    panels(linkedPanel("https://grafana.example/sub" + panes)),
		"a relative page":          panels(linkedPanel("." + panes)),
		"a host from a variable":   panels(linkedPanel("${grafana_url:raw}" + panes)),
		"Logs Drilldown":           panels(linkedPanel(drilldown)),
		"a hidden datasource":      panels(linkedPanel(exploreURL(t, "panes", "hidden", expr))),
		"a dashboard link":         map[string]any{"links": []any{map[string]any{"type": "link", "url": panes}}},
		"a panel in a row":         panels(map[string]any{"id": 5, "type": "row", "panels": []any{linkedPanel(panes)}}),
		"an override": panels(map[string]any{"id": 1, "fieldConfig": map[string]any{"overrides": []any{map[string]any{"properties": []any{
			map[string]any{"id": "links", "value": []any{map[string]any{"url": panes}}}}}}}}),
		"a table column":   panels(map[string]any{"id": 1, "styles": []any{map[string]any{"linkUrl": panes}}}),
		"Markdown":         panels(map[string]any{"id": 1, "type": "text", "options": map[string]any{"content": "See [the logs](" + panes + ") (or ask)."}}),
		"HTML":             panels(map[string]any{"id": 1, "type": "text", "options": map[string]any{"content": `<a href="` + strings.ReplaceAll(panes, "&", "&amp;") + `">logs</a>`}}),
		"an internal link": panels(map[string]any{"id": 1, "links": []any{map[string]any{"url": "", "internal": map[string]any{"datasourceUid": "loki", "query": map[string]any{"expr": expr}}}}}),
	} {
		res := readLinks(t, map[string]any{"d": spec}, nil)
		if _, gaps := queriesAndGaps(res); len(res.Queries) != 1 || !readsService(t, res, "dashboard:d", "checkout") || gaps["dashboard:d/links"] != "" {
			t.Errorf("%s: queries %+v, gaps %v", name, res.Queries, gaps)
		}
	}
}

// Links that run nothing on Loki are neither readers nor gaps: other pages, other datasources, an empty
// Explore, and text that only names it.
func TestLinksThatReadNoLogs(t *testing.T) {
	trace := map[string]any{"a": map[string]any{"datasource": "${tempo}", "queries": []any{map[string]any{"queryType": "traceql", "query": `{resource.service.name="$app"}`}}}}
	for name, link := range map[string]string{
		"another page":           "/d/abc/other?var-app=explore",
		"an empty Explore":       "/explore",
		"Explore, only an org":   "/explore?orgId=1",
		"traces":                 "/explore?panes=" + url.QueryEscape(jsonOf(t, trace)),
		"metrics":                exploreURL(t, "panes", "prom", "up"),
		"another app":            "/a/grafana-exploretraces-app/explore?left=x",
		"another app's sub-path": "https://g.example/sub/a/other-app/explore?left=x",
		"Logs Drilldown's start": "/a/grafana-lokiexplore-app/explore?var-ds=loki",
		"Drilldown, no filter":   "/a/grafana-lokiexplore-app/explore?var-ds=loki&var-filters=",
		"a page that ends in it": "https://docs.example/how-to-explore?left=x",
	} {
		text := map[string]any{"id": 2, "type": "text", "options": map[string]any{"content": "Open explore? See /explore or " + link}}
		if res := readLinks(t, map[string]any{"d": panels(linkedPanel(link), text)}, nil); len(res.Queries) > 0 || len(res.Gaps) > 1 { // the query history
			t.Errorf("%s: queries %+v, gaps %+v", name, res.Queries, res.Gaps)
		}
	}
}

// Links that cannot be read are one gap per dashboard, in whichever schema version it is read, and the
// links beside them are still read.
func TestUnreadableLinksAreOneGapPerDashboard(t *testing.T) {
	good := linkedPanel(exploreURL(t, "panes", "loki", `{service_name="checkout"}`))
	bad := []any{linkedPanel("/explore?left={broken"), linkedPanel("/explore?left=[1]"), linkedPanel("/a/grafana-lokiexplore-app/explore?var-filters=" + url.QueryEscape("service_name|!=|x")), good}
	elements := map[string]any{}
	for i, p := range bad {
		elements[string(rune('a'+i))] = map[string]any{"kind": "Panel", "spec": map[string]any{"vizConfig": map[string]any{"spec": p}}}
	}
	res := readLinks(t, map[string]any{"d": panels(bad...)}, map[string]any{"d": map[string]any{"elements": elements}})
	n := 0
	for _, g := range res.Gaps {
		if g.Origin == "dashboard:d/links" {
			n++
			if !strings.HasPrefix(g.Reason, "3 of its links ") || strings.Contains(g.Quiet, "broken") {
				t.Errorf("gap %+v", g)
			}
		}
	}
	if n != 1 || len(res.Queries) != 1 || !readsService(t, res, "dashboard:d", "checkout") {
		t.Errorf("%d gaps, queries %+v", n, res.Queries)
	}
}

// A panel and a link with the same query are two stored queries: rewriting the panel leaves the link.
func TestLinkBesideAPanelWithItsQuery(t *testing.T) {
	const expr = `{service_name="checkout"}`
	panel := map[string]any{"id": 2, "datasource": map[string]any{"uid": "loki"}, "targets": []any{map[string]any{"refId": "A", "expr": expr}}}
	qs, _ := queriesAndGaps(readLinks(t, map[string]any{"d": panels(panel, linkedPanel(exploreURL(t, "panes", "loki", expr)))}, nil))
	if len(qs) != 2 || qs["dashboard:d/panel:2/A"] == "" || qs["dashboard:d/link:0/a/0"] == "" {
		t.Errorf("queries %v", qs)
	}
}

// Library panels, alert annotations, external correlations and datasource settings hold links too, and
// a short link can still be in Explore's first format.
func TestLinksOutsideDashboards(t *testing.T) {
	link := func(service string) string {
		return exploreURL(t, "panes", "loki", `{service_name="`+service+`"} |= "order placed"`)
	}
	logs := map[string]any{"uid": "loki", "name": "Loki", "type": "loki", "url": "http://loki:3100", "jsonData": map[string]any{"derivedFields": []any{
		map[string]any{"name": "order", "matcherRegex": `order=(\w+)`, "url": link("derived")},
		map[string]any{"name": "trace", "matcherRegex": `trace=(\w+)`, "url": "${__value.raw}", "datasourceUid": "tempo"}}}}
	res := readDocs(t, map[string]any{
		"/api/datasources":      []any{logs, promDS},
		"/api/library-elements": map[string]any{"result": map[string]any{"totalCount": 1, "elements": []any{map[string]any{"uid": "lib", "model": linkedPanel(link("library"))}}}},
		"/api/v1/provisioning/alert-rules": []any{map[string]any{"uid": "al", "annotations": map[string]any{"runbook_url": link("alert"), "summary": "see the logs"},
			"data": []any{map[string]any{"datasourceUid": "prom", "model": map[string]any{"expr": "up"}}}}},
		"/api/datasources/correlations": map[string]any{"totalCount": 1, "correlations": []any{
			map[string]any{"uid": "c", "type": "external", "config": map[string]any{"target": map[string]any{"url": link("correlation")}}}}},
		"/apis/shorturl.grafana.app/v1beta1/namespaces/default/shorturls": map[string]any{"items": []any{map[string]any{"metadata": map[string]any{"name": "s"},
			"spec": map[string]any{"path": strings.TrimPrefix(exploreURL(t, "list", "Loki", `{service_name="short"} |= "order placed"`), "/")}}}},
	})
	for service, origin := range map[string]string{"derived": "datasource:loki", "library": "librarypanel:lib", "alert": "alertrule:al", "correlation": "correlation:c", "short": "shorturl:s"} {
		if !readsService(t, res, origin, service) || readsService(t, res, origin, "other") {
			t.Errorf("%s: %+v", origin, res.Queries)
		}
	}
	if len(res.Queries) != 5 || len(res.Gaps) != 1 {
		t.Errorf("queries %+v, gaps %+v", res.Queries, res.Gaps)
	}
	for _, q := range res.Queries {
		if _, err := logql.Parse(q.Expr); err != nil {
			t.Errorf("%s: %v", q.Origin, err)
		}
	}
}
