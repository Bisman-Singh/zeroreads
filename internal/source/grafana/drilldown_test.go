package grafana

import (
	"net/url"
	"strings"
	"testing"
)

// A filter value the app escaped, where __gfc__ stands for a comma, is not the label's value: written
// as it is, the link would be taken to read a stream nobody has. Without another equality filter
// the link is a gap. A filter on a key that is no stream label is left out, and the others still
// select the streams.
func TestDrilldownEscapedValuesAndOtherKeys(t *testing.T) {
	link := func(params string) string { return "a/grafana-lokiexplore-app/explore/service/checkout/logs?" + params }
	res := readDocs(t, map[string]any{
		"/api/datasources": []any{lokiDS, promDS},
		"/apis/shorturl.grafana.app/v1beta1/namespaces/default/shorturls": map[string]any{"items": []any{
			map[string]any{"metadata": map[string]any{"name": "esc"}, "spec": map[string]any{"path": link("var-ds=loki&var-filters=" +
				url.QueryEscape("service_name|=|check__gfc__out"))}},
			map[string]any{"metadata": map[string]any{"name": "key"}, "spec": map[string]any{"path": link("var-ds=loki&var-filters=" +
				url.QueryEscape("service.name|=|x") + "&var-filters=" + url.QueryEscape("app|=|web"))}},
		}},
	})
	qs, gaps := queriesAndGaps(res)
	if qs["shorturl:esc"] != "" || !strings.Contains(gaps["shorturl:esc"], "Drilldown") {
		t.Errorf("escaped value: query %q, gap %q", qs["shorturl:esc"], gaps["shorturl:esc"])
	}
	if qs["shorturl:key"] != `loki {app="web"}` {
		t.Errorf("a key that is no stream label: query %q", qs["shorturl:key"])
	}
}

// A LogQL query that selects no stream, such as vector(1), reads no lines: on a datasource these
// credentials cannot list it is neither a reader nor a gap, while one with a selector reads any Loki.
func TestSelectorlessLogQLReadsNoStreams(t *testing.T) {
	panel := func(id int, expr string) map[string]any {
		return map[string]any{"id": id, "datasource": map[string]any{"uid": "hidden"}, "targets": []any{map[string]any{"refId": "A", "expr": expr}}}
	}
	res := readDocs(t, map[string]any{
		"/api/datasources": []any{lokiDS, promDS},
		"/apis/dashboard.grafana.app/v1/namespaces/default/dashboards": map[string]any{"items": []any{map[string]any{
			"metadata": map[string]any{"name": "d"}, "spec": map[string]any{"panels": []any{panel(1, "vector(1)"), panel(2, `{service_name="checkout"}`)}}}}},
	})
	qs, gaps := queriesAndGaps(res)
	if qs["dashboard:d/panel:1/A"] != "" || gaps["dashboard:d/panel:1/A"] != "" || qs["dashboard:d/panel:2/A"] != `* {service_name="checkout"}` {
		t.Fatalf("queries %v, gaps %v", qs, gaps)
	}
}
