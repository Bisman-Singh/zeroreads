package opensearch

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
)

// readSaved reads the given saved objects beside two index patterns, p1 on logs-* and p2 on traces-*.
func readSaved(t *testing.T, objects ...map[string]any) Result {
	t.Helper()
	f := &fake{auditCfg: fullAudit, saved: append([]map[string]any{
		{"_id": "index-pattern:p1", "type": "index-pattern", "index-pattern": map[string]any{"title": "logs-*"}},
		{"_id": "index-pattern:p2", "type": "index-pattern", "index-pattern": map[string]any{"title": "traces-*"}},
	}, objects...)}
	srv := httptest.NewServer(f)
	defer srv.Close()
	r := &Reader{Client: &Client{Base: srv.URL}, AuditIndex: "security-auditlog-*", DashboardsIndex: ".kibana*"}
	var res Result
	if err := r.readSavedObjects(context.Background(), &res); err != nil {
		t.Fatal(err)
	}
	return res
}

func object(typ string, attrs map[string]any, patterns ...string) map[string]any {
	refs := []map[string]any{}
	for _, p := range patterns {
		refs = append(refs, map[string]any{"name": "ref", "type": "index-pattern", "id": p})
	}
	return map[string]any{"_id": typ + ":s1", "type": typ, typ: attrs, "references": refs}
}

func asJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// withQuery is the attributes of an object that stores this query on this dataset.
func withQuery(t *testing.T, language, query string, dataset map[string]any) map[string]any {
	source := map[string]any{"query": map[string]any{"query": query, "language": language, "dataset": dataset}}
	return map[string]any{"title": "x", "kibanaSavedObjectMeta": map[string]any{"searchSourceJSON": asJSON(t, source)}}
}

// every is what a reader of every index shows as its indices.
const every = "every index"

func TestSavedObjectsReadTheirIndexPatterns(t *testing.T) {
	layers := func(l ...map[string]any) map[string]any { return map[string]any{"layerList": asJSON(t, l)} }
	documents := map[string]any{"type": "documents", "source": map[string]any{"indexPatternId": "p1"}}
	clusters := map[string]any{"type": "cluster", "source": map[string]any{"indexPatternId": "p2"}}
	basemap := map[string]any{"type": "opensearch_vector_tile_map"}
	index := map[string]any{"id": "local::app-1", "title": "app-1", "type": "INDEXES"}
	for name, tc := range map[string]struct {
		object map[string]any
		want   string // the indices read, or "" for no reader
	}{
		"search":                              {object("search", nil, "p1"), "logs-*"},
		"explore":                             {object("explore", nil, "p1"), "logs-*"},
		"explore without a target":            {object("explore", nil), every},
		"explore on a missing pattern":        {object("explore", nil, "gone"), every},
		"explore on an index, by reference":   {object("explore", withQuery(t, "PPL", "", index), "local::app-1"), "app-1"},
		"explore on an index, inline":         {object("explore", withQuery(t, "PPL", "| head", index)), "app-1"},
		"explore on Prometheus":               {object("explore", withQuery(t, "PROMQL", "up", map[string]any{"id": "prom", "title": "prom", "type": "PROMETHEUS"}), "prom"), ""},
		"explore naming another index":        {object("explore", withQuery(t, "PPL", "source = `app-2`, app-3 | where a = 'b'", nil), "p1"), "app-2,app-3,logs-*"},
		"explore in SQL":                      {object("explore", withQuery(t, "SQL", "SELECT * FROM app-2 LIMIT 5", nil), "p1"), "app-2,logs-*"},
		"explore with a lookup":               {object("explore", withQuery(t, "PPL", "| lookup hosts id", nil), "p1"), every},
		"explore with a command in a string":  {object("explore", withQuery(t, "PPL", "| where msg = 'could not join'", nil), "p1"), "logs-*"},
		"explore in KQL":                      {object("explore", withQuery(t, "kuery", "source = app-2 or join", nil), "p1"), "logs-*"},
		"agent traces":                        {object("agentTraces", nil, "p2"), "traces-*"},
		"map, by reference":                   {object("map", layers(basemap), "p1"), "logs-*"},
		"map, by its layers":                  {object("map", layers(basemap, documents, clusters)), "logs-*,traces-*"},
		"map without a data layer":            {object("map", layers(basemap)), ""},
		"map with an unreadable list":         {object("map", map[string]any{"layerList": "[{"}), every},
		"map with a list of another kind":     {object("map", map[string]any{"layerList": 3}), every},
		"unknown type with a reference":       {object("lens", nil, "p1"), "logs-*"},
		"unknown type with a missing pattern": {object("lens", nil, "gone"), every},
		"unknown type, references undecoded":  {map[string]any{"_id": "lens:s1", "type": "lens", "references": "index-pattern"}, every},
		"unknown type without a reference":    {object("workspace", map[string]any{"name": "w"}), ""},
		"dashboard with a filter":             {object("dashboard", nil, "p1"), ""},
	} {
		res := readSaved(t, tc.object)
		got := ""
		if len(res.Uses) > 0 {
			got = every
			if ix := res.Uses[0].Indices; len(ix) > 0 {
				slices.Sort(ix)
				got = strings.Join(ix, ",")
			}
			if !res.Uses[0].Opaque {
				t.Errorf("%s: its query is taken as interpreted", name)
			}
		}
		if got != tc.want || len(res.Gaps) > 0 {
			t.Errorf("%s: reads %q, want %q; gaps %+v", name, got, tc.want, res.Gaps)
		}
	}
}

// A trace-to-logs correlation and a short link to a query read what a saved object cannot say.
func TestSavedObjectsThatAreGaps(t *testing.T) {
	link := func(url string) map[string]any { return object("url", map[string]any{"url": url}) }
	for name, tc := range map[string]struct {
		object map[string]any
		key    string
	}{
		"correlation":              {object("correlations", map[string]any{"correlationType": "trace-to-logs-otel"}, "p2", "p1"), "opensearch-correlations"},
		"link to a query":          {link("/app/data-explorer/discover#?_a=(discover:(columns:!(_source)))&_q=(query:(language:kuery,query:error))"), "opensearch-short-urls"},
		"undecodable link":         {object("url", map[string]any{"url": 3}), "opensearch-short-urls"},
		"link to a dashboard":      {link("/app/dashboards#/view/d1?_g=()&_a=(query:(language:kuery,query:''))"), ""},
		"link to a saved search":   {link("/app/data-explorer/discover#/view/s1"), ""},
		"link to a settings page":  {link("/app/management/opensearch-dashboards/settings"), ""},
		"saved query":              {object("query", nil), "opensearch-saved-queries"},
		"saved query with filters": {object("query", nil, "p1"), "opensearch-saved-queries"},
	} {
		res := readSaved(t, tc.object)
		keys := gapKeys(res)
		if len(res.Uses) > 0 || len(keys) > 1 || (tc.key == "") != (len(keys) == 0) {
			t.Errorf("%s: uses %+v, gaps %v, want %q", name, res.Uses, keys, tc.key)
			continue
		}
		if tc.key != "" && !strings.Contains(keys[tc.key], ":s1 in .kibana_1") {
			t.Errorf("%s: gap %q does not name the object", name, keys[tc.key])
		}
	}
}
