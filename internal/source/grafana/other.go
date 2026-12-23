package grafana

import (
	"context"
	"fmt"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/Bisman-Singh/zeroreads/internal/fetch"
)

func (r *orgReader) loadLibraries(ctx context.Context) {
	if r.libraries != nil {
		return
	}
	r.libraries = map[string]bool{}
	for page := 1; ; page++ {
		var resp struct {
			Result struct {
				TotalCount int `json:"totalCount"`
				Elements   []struct {
					UID   string         `json:"uid"`
					Model map[string]any `json:"model"`
				} `json:"elements"`
			} `json:"result"`
		}
		if err := r.do(ctx, fmt.Sprintf("/api/library-elements?kind=1&perPage=100&page=%d", page), &resp); err != nil {
			r.unread("librarypanels", err, "list: %v", err)
			return
		}
		for _, e := range resp.Result.Elements {
			r.libraries[e.UID] = true
			r.classicPanels("librarypanel:"+e.UID, []any{withoutLibraryRef(e.Model)})
		}
		if len(resp.Result.Elements) == 0 || page*100 >= resp.Result.TotalCount {
			return
		}
	}
}

// libraryPanels is read together with dashboards (loadLibraries) so references can be checked.
func (r *orgReader) libraryPanels(ctx context.Context) { r.loadLibraries(ctx) }

func withoutLibraryRef(m map[string]any) map[string]any {
	c := map[string]any{}
	for k, v := range m {
		if k != "libraryPanel" {
			c[k] = v
		}
	}
	if _, ok := c["id"]; !ok {
		c["id"] = "model"
	}
	return c
}

// alertRules reads Grafana-managed alert and recording rules.
func (r *orgReader) alertRules(ctx context.Context) {
	var rules []struct {
		UID    string `json:"uid"`
		Title  string `json:"title"`
		Record *struct {
			Metric string `json:"metric"`
		} `json:"record"`
		Data []struct {
			DatasourceUID string         `json:"datasourceUid"`
			Model         map[string]any `json:"model"`
		} `json:"data"`
	}
	if err := r.do(ctx, "/api/v1/provisioning/alert-rules", &rules); err != nil {
		r.unread("alertrules", err, "list: %v", err)
		return
	}
	for _, rule := range rules {
		kind := "alertrule"
		if rule.Record != nil {
			kind = "recordingrule"
		}
		for i, d := range rule.Data {
			if d.DatasourceUID == "__expr__" || d.DatasourceUID == "-100" {
				continue // server-side expressions do not read logs
			}
			// The model's datasource carries the type, which tells a Loki datasource the credentials
			// cannot list from one of another kind.
			ref := map[string]any{"uid": d.DatasourceUID}
			if m, ok := d.Model["datasource"].(map[string]any); ok {
				ref["type"] = m["type"]
			}
			uids, _ := r.resolve(ref)
			expr, _ := d.Model["expr"].(string)
			r.addQuery(fmt.Sprintf("%s:%s/%d", kind, rule.UID, i), ref, uids, expr, false)
		}
	}
}

// shortURLs reads stored short links. Explore links carry their queries in the path, in the
// current "panes" format or the legacy "left"/"right" format.
func (r *orgReader) shortURLs(ctx context.Context) {
	items, err := r.listK8sStable(ctx, "shorturl.grafana.app", "v1beta1", "shorturls")
	if err != nil {
		r.unread("shorturls", err, "list: %v", err)
		return
	}
	for _, raw := range items {
		var s struct {
			Metadata struct {
				Name string `json:"name"`
			} `json:"metadata"`
			Spec struct {
				Path string `json:"path"`
			} `json:"spec"`
		}
		if err := fetch.Decode(raw, &s); err != nil {
			r.gap("shorturls", "a listed short link: %v", err)
			continue
		}
		origin := "shorturl:" + s.Metadata.Name
		path := strings.TrimPrefix(s.Spec.Path, "/")
		drilldown := strings.HasPrefix(path, drilldownApp)
		if !strings.HasPrefix(path, "explore") && !drilldown {
			continue // links to dashboards are covered by the dashboards themselves
		}
		u, err := url.Parse("/" + path)
		if err != nil {
			r.gap(origin, "bad path: %v", err)
			continue
		}
		if drilldown {
			r.drilldownLink(origin, u.Query())
			continue
		}
		q := u.Query()
		found := false
		if panes := q.Get("panes"); panes != "" {
			var m map[string]explorePane
			if err := fetch.Decode([]byte(panes), &m); err != nil {
				r.gap(origin, "panes: %v", err)
				continue
			}
			for name, pane := range m {
				found = r.explorePane(origin+"/"+name, pane) || found
			}
		}
		for _, side := range []string{"left", "right"} {
			if v := q.Get(side); v != "" {
				var pane explorePane
				if err := fetch.Decode([]byte(v), &pane); err != nil {
					r.gap(origin, "%s: %v", side, err)
					continue
				}
				found = r.explorePane(origin+"/"+side, pane) || found
			}
		}
		if !found {
			r.gap(origin, "explore link without readable queries")
		}
	}
}

// drilldownApp is the path prefix of Logs Drilldown links.
const drilldownApp = "a/grafana-lokiexplore-app/"

// streamLabel is a label name that may be written into a stream selector as it is.
var streamLabel = regexp.MustCompile(`\A[a-zA-Z_][a-zA-Z0-9_]*\z`)

// drilldownLink reads a Logs Drilldown link. The app builds its queries from the link's variables:
// var-ds names the datasource and each var-filters a stream filter, key|operator|value. Only filters
// on equality are read; leaving out any other filter, and the line, field, level and pattern filters,
// can only widen what the link is taken to read. A link with no such filter is a gap.
func (r *orgReader) drilldownLink(origin string, q url.Values) {
	ds := []string{AnyLoki} // no datasource: the one the user last picked
	if uids, _ := r.resolve(q.Get("var-ds")); len(uids) > 0 {
		ds = uids
	}
	var matchers []string
	for _, f := range q["var-filters"] {
		key, rest, _ := strings.Cut(f, "|")
		op, value, ok := strings.Cut(rest, "|")
		// __gf marks the app's own escaping of separators in a value, which is not decoded here.
		if ok && op == "=" && streamLabel.MatchString(key) && !strings.Contains(value, "__gf") {
			matchers = append(matchers, key+"="+strconv.Quote(value))
		}
	}
	if len(matchers) == 0 {
		r.gap(origin, "Logs Drilldown link without an equality stream filter, so the streams it shows are unknown")
		return
	}
	r.add(origin, ds, "{"+strings.Join(matchers, ", ")+"}", false)
}

// explorePane is one pane of an Explore link: its datasource and its queries.
type explorePane struct {
	Datasource any              `json:"datasource"`
	Queries    []map[string]any `json:"queries"`
}

// explorePane adds a pane's queries and reports whether it had any.
func (r *orgReader) explorePane(origin string, pane explorePane) bool {
	for i, q := range pane.Queries {
		r.exploreQuery(fmt.Sprintf("%s/%d", origin, i), pane.Datasource, q)
	}
	return len(pane.Queries) > 0
}

// exploreQuery adds one query of an Explore pane or history entry whose own datasource is paneRef.
func (r *orgReader) exploreQuery(origin string, paneRef any, q map[string]any) {
	ref := q["datasource"]
	ds, inherit := r.resolve(ref)
	if inherit {
		ref = paneRef
		ds, _ = r.resolve(ref)
	}
	expr, _ := q["expr"].(string)
	r.addQuery(origin, ref, ds, expr, false)
}

// queryHistory reads the Explore history visible to the credentials' user. Other users' history is
// not readable through the API; that is reported as a gap.
func (r *orgReader) queryHistory(ctx context.Context) {
	for page := 1; ; page++ {
		var resp struct {
			Result struct {
				TotalCount   int `json:"totalCount"`
				QueryHistory []struct {
					UID           string           `json:"uid"`
					DatasourceUID string           `json:"datasourceUid"`
					Queries       []map[string]any `json:"queries"`
				} `json:"queryHistory"`
			} `json:"result"`
		}
		if err := r.do(ctx, fmt.Sprintf("/api/query-history?limit=100&page=%d", page), &resp); err != nil {
			r.unread("queryhistory", err, "list: %v", err)
			return
		}
		for _, h := range resp.Result.QueryHistory {
			for i, q := range h.Queries {
				r.exploreQuery(fmt.Sprintf("queryhistory:%s/%d", h.UID, i), h.DatasourceUID, q)
			}
		}
		if len(resp.Result.QueryHistory) == 0 || page*100 >= resp.Result.TotalCount {
			break
		}
	}
	r.gap("queryhistory", "only the history of the user these credentials belong to is readable")
}

// correlations reads query correlations that target a Loki datasource.
func (r *orgReader) correlations(ctx context.Context) {
	for page := 1; ; page++ {
		var resp struct {
			Correlations []struct {
				UID       string `json:"uid"`
				TargetUID string `json:"targetUID"`
				Type      string `json:"type"`
				Config    struct {
					Target map[string]any `json:"target"`
				} `json:"config"`
			} `json:"correlations"`
			TotalCount int `json:"totalCount"`
		}
		if err := r.do(ctx, fmt.Sprintf("/api/datasources/correlations?limit=100&page=%d", page), &resp); err != nil {
			r.unread("correlations", err, "list: %v", err)
			return
		}
		for _, c := range resp.Correlations {
			if c.Type != "" && c.Type != "query" {
				continue // external links do not run queries
			}
			ds, _ := r.resolve(c.TargetUID)
			expr, _ := c.Config.Target["expr"].(string)
			r.addQuery("correlation:"+c.UID, c.TargetUID, ds, expr, false)
		}
		if len(resp.Correlations) == 0 || page*100 >= resp.TotalCount {
			return
		}
	}
}
