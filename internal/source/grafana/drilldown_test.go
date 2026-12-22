package grafana

import (
	"net/url"
	"strings"
	"testing"

	"github.com/Bisman-Singh/zeroreads/internal/automaton"
	"github.com/Bisman-Singh/zeroreads/internal/logql"
	"github.com/Bisman-Singh/zeroreads/internal/usage"
)

// shortLinks reads a Grafana whose only stored queries are the given short links, by name.
func shortLinks(t *testing.T, paths map[string]string) Result {
	t.Helper()
	var items []any
	for name, path := range paths {
		items = append(items, map[string]any{"metadata": map[string]any{"name": name}, "spec": map[string]any{"path": path}})
	}
	return readDocs(t, map[string]any{
		"/api/datasources": []any{lokiDS, promDS},
		"/apis/shorturl.grafana.app/v1beta1/namespaces/default/shorturls": map[string]any{"items": items},
	})
}

// readsService reports whether a stored query may read a line of the service that says "order placed".
func readsService(t *testing.T, res Result, origin, service string) bool {
	t.Helper()
	lang, err := automaton.Compile(`\Aorder placed\z`)
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range res.Queries {
		if q.Origin != origin && !strings.HasPrefix(q.Origin, origin+"/") {
			continue
		}
		p, err := logql.Parse(q.Expr)
		if err != nil {
			return true
		}
		for _, sel := range p.Selections {
			if usage.Evaluate(sel, usage.Rule{Scope: map[string]string{"service_name": service}, Language: lang}).Used {
				return true
			}
		}
	}
	return false
}

// Logs Drilldown shows the streams of either of two filters on one label, writes a value that came
// from Explore as __CVΩ__value,label, and takes such a value as a regex once it is joined. A link must
// read every service the app shows, or be a gap.
func TestDrilldownLinksReadWhatTheAppShows(t *testing.T) {
	const page = "a/grafana-lokiexplore-app/explore/service/checkout/"
	for name, tc := range map[string]struct {
		page    string
		filters []string
		reads   []string // services the app shows, or nil for a gap
		not     []string // services it does not show, where the link says so
	}{
		"one service":                    {page + "logs", []string{"service_name|=|checkout"}, []string{"checkout"}, []string{"cart", "auth"}},
		"one service with a label":       {page + "logs", []string{"service_name|=|checkout,Checkout"}, []string{"checkout"}, []string{"cart"}},
		"two services":                   {page + "logs", []string{"service_name|=|checkout", "service_name|=|cart"}, []string{"checkout", "cart"}, []string{"auth"}},
		"two of three have an escape":    {page + "logs", []string{"service_name|=|checkout", "service_name|=|a__gfc__b"}, nil, nil},
		"from Explore":                   {page + "logs", []string{"service_name|=|__CVΩ__checkout,checkout"}, []string{"checkout"}, []string{"cart"}},
		"typed, without a label":         {page + "logs", []string{"service_name|=|__CVΩ__checkout"}, []string{"checkout"}, []string{"cart"}},
		"from Explore and picked":        {page + "logs", []string{"service_name|=|__CVΩ__checkout,checkout", "service_name|=|cart"}, []string{"checkout", "cart"}, []string{"auth"}},
		"typed patterns, joined":         {page + "logs", []string{"service_name|=|__CVΩ__check.*", "service_name|=|cart"}, []string{"checkout", "cart"}, []string{"auth"}},
		"regex from Explore":             {page + "logs", []string{"service_name|=~|__CVΩ__checkout__gfp__cart,checkout__gfp__cart"}, []string{"checkout", "cart"}, []string{"auth"}},
		"regex without the mark":         {page + "logs", []string{"service_name|=~|check.+"}, nil, nil},
		"regex beside an equality":       {page + "logs", []string{"service_name|=~|__CVΩ__ca.+", "service_name|=|checkout"}, []string{"checkout", "cart"}, []string{"auth"}},
		"regex that does not parse":      {page + "logs", []string{"service_name|=~|__CVΩ__check(", "service_name|=|cart"}, nil, nil},
		"an empty value":                 {page + "logs", []string{`service_name|=|""`, "service_name|=|cart"}, nil, nil},
		"a backslash":                    {page + "logs", []string{`service_name|=|__CVΩ__a\"b`}, nil, nil},
		"dropping a stream":              {page + "logs", []string{"service_name|=|checkout", "service_name|!=|cart", "pod|!~|x"}, []string{"checkout"}, nil},
		"only dropping streams":          {page + "logs", []string{"service_name|!=|cart"}, nil, nil},
		"an operator of a later version": {page + "logs", []string{"service_name|=__gfp__|checkout|cart"}, nil, nil},
		"an origin":                      {page + "logs", []string{"service_name|=|checkout#dashboard#restorable"}, []string{"checkout"}, []string{"cart"}},
		"a template variable":            {page + "logs", []string{"service_name|=|$app", "service_name|=|cart"}, []string{"checkout", "cart"}, nil},
		"comparing a label's values":     {page + "label/service_name", []string{"service_name|=|checkout", "env|=|prod"}, []string{"checkout", "cart"}, nil},
		"comparing under its short name": {page + "label/service", []string{"service_name|=|checkout", "env|=|prod"}, []string{"checkout", "cart"}, nil},
		"comparing the only filter":      {page + "label/service_name", []string{"service_name|=|checkout"}, []string{"checkout"}, []string{"cart"}},
		"comparing another label":        {page + "label/env", []string{"service_name|=|checkout", "env|=|prod"}, []string{"checkout"}, []string{"cart"}},
	} {
		q := url.Values{"var-ds": {"loki"}, "var-filters": tc.filters, "var-levels": {"detected_level|=|error"}, "var-lineFilters": {"caseSensitive,0|__gfp__=|nothing"}}
		res := shortLinks(t, map[string]string{"s": tc.page + "?" + q.Encode()})
		qs, gaps := queriesAndGaps(res)
		if (tc.reads == nil) != (gaps["shorturl:s"] != "") || tc.reads == nil && qs["shorturl:s"] != "" {
			t.Errorf("%s: query %q, gap %q", name, qs["shorturl:s"], gaps["shorturl:s"])
		}
		for _, svc := range tc.reads {
			if !readsService(t, res, "shorturl:s", svc) {
				t.Errorf("%s: %q does not read %s", name, qs["shorturl:s"], svc)
			}
		}
		for _, svc := range tc.not {
			if readsService(t, res, "shorturl:s", svc) {
				t.Errorf("%s: %q reads %s, which the link leaves out", name, qs["shorturl:s"], svc)
			}
		}
	}
}

// A filter with a semicolon or a stray percent sign in it is still one of the link's filters.
func TestDrilldownLinkKeepsEveryFilter(t *testing.T) {
	const link = "a/grafana-lokiexplore-app/explore/service/a/logs?var-ds=loki&var-filters=service_name|=|cart&var-filters=service_name|=|"
	for _, value := range []string{"a;b", "a%b"} {
		if res := shortLinks(t, map[string]string{"s": link + value}); !readsService(t, res, "shorturl:s", value) || !readsService(t, res, "shorturl:s", "cart") {
			t.Errorf("value %q: read %+v", value, res.Queries)
		}
	}
}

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
