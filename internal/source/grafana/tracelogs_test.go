package grafana

import (
	"strings"
	"testing"
)

// A tracing datasource opens the logs of a span. A query that names its service is a reader; any other
// takes the service from the span and is one gap of its datasource, never a reader of every service.
func TestTraceToLogs(t *testing.T) {
	custom := func(query string) map[string]any {
		return map[string]any{"tracesToLogsV2": map[string]any{"datasourceUid": "loki", "customQuery": true, "query": query}}
	}
	tags := []any{map[string]any{"key": "service.name", "value": "service_name"}}
	for name, tc := range map[string]struct {
		settings any
		reads    bool   // a reader of checkout, and of nothing else
		gap      string // the datasources the gap is about
	}{
		"a service by name":                 {custom(`{service_name="checkout"} |= "order placed"`), true, ""},
		"a service, and the span's trace":   {custom(`{service_name="checkout"} |= "${__trace.traceId}"`), true, ""},
		"a service, and the span's pod":     {custom(`{service_name="checkout", pod="${__span.tags.pod}"}`), true, ""},
		"a service by regex":                {custom(`{service_name=~"check.+"}`), true, ""},
		"the older settings":                {map[string]any{"tracesToLogs": map[string]any{"datasourceUid": "loki", "tags": []any{"service.name"}, "filterByTraceID": true}}, false, "loki"},
		"the newer settings beside older":   {map[string]any{"tracesToLogs": map[string]any{"datasourceUid": "loki"}, "tracesToLogsV2": map[string]any{"customQuery": false}}, false, ""},
		"older settings beside null":        {map[string]any{"tracesToLogs": map[string]any{"datasourceUid": "loki"}, "tracesToLogsV2": nil}, false, "loki"},
		"tags":                              {map[string]any{"tracesToLogsV2": map[string]any{"datasourceUid": "loki", "tags": tags}}, false, "loki"},
		"a query that is switched off":      {map[string]any{"tracesToLogsV2": map[string]any{"datasourceUid": "loki", "customQuery": false, "query": `{service_name="checkout"}`}}, false, "loki"},
		"an empty query":                    {custom(""), false, "loki"},
		"the span's tags":                   {custom(`{${__tags}} |= "${__trace.traceId}"`), false, "loki"},
		"the span's service":                {custom(`{namespace="prod", service_name="${__span.tags.service}"}`), false, "loki"},
		"another label only":                {custom(`{namespace="prod"} |= "${__trace.traceId}"`), false, "loki"},
		"every service":                     {custom(`{service_name=~".+"} |= "${__trace.traceId}"`), false, "loki"},
		"every service but one":             {custom(`{service_name!="cart"}`), false, "loki"},
		"two selectors, one from the span":  {custom(`sum(rate({service_name="checkout"}[5m])) / sum(rate({${__tags}}[5m]))`), false, "loki"},
		"a query that does not parse":       {custom(`{service_name="${__span.tags["service.name"]}"}`), false, "loki"},
		"logs in Elasticsearch":             {map[string]any{"tracesToLogsV2": map[string]any{"datasourceUid": "es"}}, false, ""},
		"logs in a hidden datasource":       {map[string]any{"tracesToLogsV2": map[string]any{"datasourceUid": "hidden"}}, false, AnyLoki},
		"no datasource chosen":              {map[string]any{"tracesToLogsV2": map[string]any{"customQuery": false}}, false, ""},
		"settings of an unknown format":     {map[string]any{"tracesToLogsV2": map[string]any{"datasourceUid": 7}}, false, AnyLoki},
		"other links from a trace":          {map[string]any{"tracesToMetrics": map[string]any{"datasourceUid": "prom", "queries": []any{map[string]any{"query": "up"}}}, "tracesToProfiles": map[string]any{"datasourceUid": "p"}}, false, ""},
		"settings that are no object":       {[]any{}, false, ""},
		"no settings":                       {nil, false, ""},
		"a link of an older format, broken": {map[string]any{"tracesToLogs": "loki"}, false, AnyLoki},
	} {
		tempo := map[string]any{"uid": "tempo", "name": "Tempo", "type": "tempo", "jsonData": tc.settings}
		res := readTraces(t, tempo)
		gap, n := "", 0
		for _, g := range res.Gaps {
			if g.Origin == "tracestologs:tempo" {
				gap, n = strings.Join(g.Datasources, ","), n+1
			}
		}
		if gap != tc.gap || n > 1 || len(res.Gaps) != 1+n { // the query history is the other
			t.Errorf("%s: gap about %q, want %q: %+v", name, gap, tc.gap, res.Gaps)
		}
		if reads := readsService(t, res, "tracestologs:tempo", "checkout"); reads != tc.reads || readsService(t, res, "tracestologs:tempo", "auth") {
			t.Errorf("%s: queries %+v", name, res.Queries)
		}
	}
}

func readTraces(t *testing.T, tempo map[string]any) Result {
	t.Helper()
	es := map[string]any{"uid": "es", "name": "ES", "type": "elasticsearch"}
	srv := docServer(map[string]any{"/api/datasources": []any{lokiDS, promDS, es, tempo}})
	defer srv.Close()
	res, err := (&Client{Base: srv.URL, Token: "tok", ServiceLabel: "service_name"}).Read(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return res
}
