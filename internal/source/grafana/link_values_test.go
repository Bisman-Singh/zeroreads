package grafana

import (
	"net/url"
	"strings"
	"testing"
)

// A value the app writes as text is text in the joined regex too, so a name with a + is still found.
func TestDrilldownQuotesValues(t *testing.T) {
	q := "var-ds=loki&var-filters=" + url.QueryEscape("service_name|=|a+b") + "&var-filters=" + url.QueryEscape("service_name|=|c")
	res := shortLinks(t, map[string]string{"x": "a/grafana-lokiexplore-app/explore?" + q})
	for _, svc := range []string{"a+b", "c"} {
		if len(res.Queries) != 1 || !readsService(t, res, res.Queries[0].Origin, svc) {
			t.Errorf("%s not read: %+v", svc, res.Queries)
		}
	}
	if readsService(t, res, res.Queries[0].Origin, "aab") {
		t.Error("the + is taken as a regex")
	}
}

// A dashboard that only the v2 list holds has its links read.
func TestLinksOfAV2OnlyDashboard(t *testing.T) {
	p := linkedPanel(exploreURL(t, "panes", "loki", `{service_name="checkout"}`))
	res := readLinks(t, nil, map[string]any{"d": map[string]any{"elements": map[string]any{"a": map[string]any{"kind": "Panel", "spec": map[string]any{"vizConfig": map[string]any{"spec": p}}}}}})
	found := false
	for _, q := range res.Queries {
		found = found || strings.Contains(q.Origin, "/link:")
	}
	if !found {
		t.Errorf("link not read: %+v gaps %+v", res.Queries, res.Gaps)
	}
}
