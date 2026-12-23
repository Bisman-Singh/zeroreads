package grafana

import (
	"context"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"testing"
)

// linksOf reads the links of one object and returns the services its queries read and its gaps.
func linksOf(t *testing.T, ctx context.Context, object any) (r *orgReader, services []string) {
	t.Helper()
	r = &orgReader{c: &Client{}, res: &Result{}, lokiByUID: map[string]bool{"loki": true}}
	r.links(ctx, "dashboard:d", object)
	for _, q := range r.res.Queries {
		s := strings.TrimSuffix(strings.TrimPrefix(q.Expr, `{service_name="`), `"}`)
		if !slices.Contains(services, s) {
			services = append(services, s)
		}
	}
	slices.Sort(services)
	return r, services
}

// The links of an object hold a bounded number of bytes for text of its size, whatever the text, and the
// object has a gap when links are left out.
func TestLinksAreBoundedByTheirText(t *testing.T) {
	for _, unit := range []string{"explore?(", "explore?`", "explore?[", "explore?", "/explore?,", "explore%3F(", "explore?left=%5B(", "x?to=explore%3F&", "/explore/?a=%3Fexplore(",
		"a/grafana-lokiexplore-app?(", "explore?&#40;"} {
		for _, field := range []string{"content", "url"} {
			text := strings.Repeat(unit, 100_000/len(unit))
			r := &orgReader{c: &Client{}, res: &Result{}}
			calls := 0
			l := &linkReader{r: r, origin: "o", bytes: spareLinkBytes, stopped: func() error { calls++; return nil }}
			l.walk(map[string]any{field: text}, "")
			if most := spareLinkBytes + maxLinkCopies*len(text); l.bytes < -len(text)-1 || l.bytes > most || l.n > maxLinks {
				t.Errorf("%s %q: %d bytes left of %d, %d links", field, unit, l.bytes, most, l.n)
			}
			if calls > 3*len(text)/len(unit)+10 || len(r.res.Queries) > maxLinks {
				t.Errorf("%s %q: %d steps, %d queries", field, unit, calls, len(r.res.Queries))
			}
		}
	}
	r, _ := linksOf(t, t.Context(), map[string]any{"content": strings.Repeat("explore?(", 10_000)})
	if len(r.res.Gaps) != 1 || r.res.Gaps[0].Reason != errManyLinks.Error() || r.res.Gaps[0].Origin != "dashboard:d/links" {
		t.Errorf("gaps %+v", r.res.Gaps)
	}
	many := strings.Repeat(exploreURL(t, "panes", "loki", `{service_name="checkout"}`)+" ", maxLinks+1)
	if r, _ := linksOf(t, t.Context(), many); len(r.res.Queries) != maxLinks || len(r.res.Gaps) != 1 {
		t.Errorf("%d queries, gaps %+v", len(r.res.Queries), r.res.Gaps)
	}
}

// A link inside another one is read in full, and so is the one around it.
func TestLinksThatHoldLinks(t *testing.T) {
	link := func(service string) string {
		return exploreURL(t, "panes", "loki", `{service_name="`+service+`"}`)
	}
	a, b := link("a"), link("b")
	filter := "/explore?left=" + strings.NewReplacer("%2F", "/", "%3F", "?", "%3D", "=").Replace(url.QueryEscape(`{"datasource":"loki","queries":[{"expr":"{service_name=\"a\"}","note":"GET /explore?x=1"}]}`))
	twice := "https://sso.example/start?next=" + url.QueryEscape("https://g.example/login?redirectTo="+url.QueryEscape(a)) + "&x=1"
	for name, tc := range map[string]struct{ link, want string }{
		"one after another, with a comma": {a + "," + b, "b"}, // the first one's own query does not end where it should
		"one that opens nothing first":    {"/explore?orgId=1," + b, "b"},
		"a redirect":                      {"https://sso.example/start?to=https://g.example" + a, "a"},
		"an encoded redirect":             {"/login?redirectTo=" + url.QueryEscape(a), "a"},
		"a redirect in a redirect":        {twice, "a"},
		"a filter on such a path":         {filter, "a"},
		"a Markdown list":                 {"[a](" + a + ")[b](" + b + ")", "a b"},
		"a Markdown table":                {"|" + a + "|" + b + "|", ""}, // unread, so a gap,
	} {
		r, got := linksOf(t, t.Context(), map[string]any{"content": tc.link})
		for _, want := range strings.Fields(tc.want) {
			if !slices.Contains(got, want) {
				t.Errorf("%s: reads %v, not %s", name, got, want)
			}
		}
		if !slices.Contains(got, "a") && strings.Contains(tc.link, a) && len(r.res.Gaps) == 0 {
			t.Errorf("%s: a link is neither read nor a gap", name)
		}
		if strings.HasPrefix(tc.link, "[") || strings.HasPrefix(tc.link, "|") {
			continue
		}
		if r, inURL := linksOf(t, t.Context(), map[string]any{"url": tc.link}); strings.HasPrefix(name, "a") != slices.Contains(inURL, "a") && len(r.res.Gaps) == 0 {
			t.Errorf("%s, as a URL: reads %v", name, inURL)
		}
	}
	deep := a
	for range maxRedirects + 2 {
		deep = "/login?to=" + url.QueryEscape(deep)
	}
	if r, got := linksOf(t, t.Context(), map[string]any{"url": deep}); len(got) > 0 || len(r.res.Gaps) != 1 {
		t.Errorf("deep: reads %v, gaps %+v", got, r.res.Gaps)
	}
}

// Links are not read after the context ends, and the object is then a gap for an outage.
func TestLinksStopWithTheContext(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	r, got := linksOf(t, ctx, map[string]any{"url": exploreURL(t, "panes", "loki", `{service_name="a"}`)})
	if len(got) > 0 || len(r.res.Gaps) != 1 || !r.res.Gaps[0].Outage {
		t.Errorf("reads %v, gaps %+v", got, r.res.Gaps)
	}
}

// What a link repeats for each of its queries stays short.
func TestLinkNamesAreNotRepeated(t *testing.T) {
	long := strings.Repeat("n", 100_000)
	queries := strings.TrimSuffix(strings.Repeat(`{"expr":"{a=\"b\"} |"},`, 500), ",")
	for name, pane := range map[string]string{
		"pane":            fmt.Sprintf(`{%q:{"datasource":"loki","queries":[%s]}}`, long, queries),
		"datasource":      fmt.Sprintf(`{"a":{"datasource":%q,"queries":[%s]}}`, long, queries),
		"datasource type": fmt.Sprintf(`{"a":{"datasource":{"uid":"x","type":%q},"queries":[%s]}}`, long, queries),
	} {
		r, _ := linksOf(t, t.Context(), map[string]any{"url": "/explore?panes=" + url.QueryEscape(pane)})
		size := 0
		for _, q := range r.res.Queries {
			size += len(q.Origin)
		}
		for _, g := range r.res.Gaps {
			size += len(g.Origin) + len(g.Reason)
		}
		if len(r.res.Queries) != 500 || size > 100_000 {
			t.Errorf("%s: %d queries, %d bytes of names", name, len(r.res.Queries), size)
		}
	}
}

// A link with more parameters than can be parsed is a gap, not an empty page.
func TestLinkWithTooManyParameters(t *testing.T) {
	link := exploreURL(t, "panes", "loki", `{service_name="a"}`) + strings.Repeat("&x=1", 20_000)
	if r, _ := linksOf(t, t.Context(), map[string]any{"url": link}); len(r.res.Queries)+len(r.res.Gaps) != 1 {
		t.Errorf("queries %d, gaps %+v", len(r.res.Queries), r.res.Gaps)
	}
	if r, _ := linksOf(t, t.Context(), map[string]any{"url": link}); len(r.res.Gaps) == 1 && !strings.Contains(r.res.Gaps[0].Reason, "too many parameters") {
		t.Errorf("gaps %+v", r.res.Gaps)
	}
}

// Nor does a panel repeat a long id or name for each of its queries, in either schema version.
func TestPanelNamesAreNotRepeated(t *testing.T) {
	long := strings.Repeat("n", 100_000)
	var targets, queries []any
	for i := range 500 {
		expr := fmt.Sprintf(`{a="b"} | %d`, i) // does not parse, and no two are alike
		targets = append(targets, map[string]any{"expr": expr})
		queries = append(queries, map[string]any{"spec": map[string]any{"query": map[string]any{"group": "loki", "spec": map[string]any{"expr": expr}}}})
	}
	r := &orgReader{c: &Client{}, res: &Result{}, lokiByUID: map[string]bool{"loki": true}}
	r.classicPanels("dashboard:d", []any{map[string]any{"id": long, "datasource": "loki", "targets": targets}, map[string]any{"id": 2, "datasource": long, "targets": targets}})
	r.v2Dashboard("d", map[string]any{"elements": map[string]any{long: map[string]any{"kind": "Panel", "spec": map[string]any{"data": map[string]any{"spec": map[string]any{"queries": queries}}}}}})
	size := 0
	for _, q := range r.res.Queries {
		size += len(q.Origin)
	}
	for _, g := range r.res.Gaps {
		size += len(g.Origin) + len(g.Reason)
	}
	if len(r.res.Queries) != 1500 || size > 200_000 {
		t.Errorf("%d queries, %d bytes of names", len(r.res.Queries), size)
	}
}

// A link that carries a query is a reader or a gap, in whatever form it is written.
func TestNoLinkWithAQueryIsLost(t *testing.T) {
	page := exploreURL(t, "left", "loki", `{service_name="a"}`)
	params := strings.TrimPrefix(page, "/explore?")
	encoded := url.QueryEscape("https://g.example" + page)
	drilldown := "a/grafana-lokiexplore-app/explore/service/a/logs?var-filters=" + url.QueryEscape("service_name|=|a")
	for name, link := range map[string]string{
		"a target in the path":              "https://proxy.example/go/" + encoded,
		"a target as the whole query":       "https://proxy.example/go?" + encoded,
		"a target in a parameter of a pane": "https://sso.example/login?left=" + encoded,
		"Logs Drilldown in a redirect":      "https://sso.example/login?rd=" + url.QueryEscape("/"+drilldown),
		"Logs Drilldown, relative":          drilldown,
		"Grafana under /a":                  "https://g.example/a" + page,
		"no slash":                          "${grafana}explore?" + params,
		"a capital":                         "/Explore?" + params,
		"an empty pane first":               "/explore?left=&" + params,
		"an empty filter first":             strings.Replace("/"+drilldown, "?", "?var-filters=&", 1),
	} {
		for field, value := range map[string]string{"url": link, "content": "see [logs](" + link + ") or ask"} {
			if r, _ := linksOf(t, t.Context(), map[string]any{field: value}); len(r.res.Queries)+len(r.res.Gaps) == 0 {
				t.Errorf("%s, %s: neither read nor a gap", name, field)
			}
		}
	}
	good := exploreURL(t, "left", "loki", `{service_name="a"}`)
	if r, got := linksOf(t, t.Context(), "[a]("+good+") [b](${grafana}explore?"+params+")"); len(got) != 1 || len(r.res.Gaps) != 1 {
		t.Errorf("beside a link that is read: reads %v, gaps %+v", got, r.res.Gaps)
	}
	for name, link := range map[string]string{
		"a target without a query":    "https://proxy.example/go/" + url.QueryEscape("https://g.example/explore?orgId=1"),
		"a page that ends in explore": "https://docs.example/how-to-explore?left=x",
		"another app":                 "https://g.example/a/some-app/explore?left=x",
		"another app, encoded":        "/login?rd=" + url.QueryEscape("/a/some-app/explore?left=x"),
		"a word":                      "what to explore? left=x and panes=y",
	} {
		for _, field := range []string{"url", "content"} {
			if r, _ := linksOf(t, t.Context(), map[string]any{field: link}); len(r.res.Queries)+len(r.res.Gaps) > 0 {
				t.Errorf("%s, %s: queries %+v, gaps %+v", name, field, r.res.Queries, r.res.Gaps)
			}
		}
	}
}
