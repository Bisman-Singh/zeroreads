package grafana

import (
	"encoding/json"
	"fmt"
	"html"
	"maps"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/Bisman-Singh/zeroreads/internal/fetch"
)

// explorePane is one pane of an Explore link: its datasource and its queries.
type explorePane struct {
	Datasource any              `json:"datasource"`
	Queries    []map[string]any `json:"queries"`
}

// decodePane decodes one pane, written as an object or in Explore's first format, a list of the start,
// the end, the datasource and then the queries.
func decodePane(raw string) (explorePane, error) {
	var pane explorePane
	if !strings.HasPrefix(strings.TrimSpace(raw), "[") {
		return pane, decodeState(raw, &pane)
	}
	var parts []json.RawMessage
	if err := decodeState(raw, &parts); err != nil {
		return pane, err
	}
	if len(parts) < 4 {
		return pane, fetch.Unexpected("a pane written as a list holds a time range, a datasource and queries, and this one has %d parts", len(parts))
	}
	if err := fetch.Decode(parts[2], &pane.Datasource); err != nil {
		return pane, err
	}
	for _, p := range parts[3:] {
		var q map[string]any
		if err := fetch.Decode(p, &q); err != nil {
			return pane, err
		}
		pane.Queries = append(pane.Queries, q)
	}
	return pane, nil
}

// quotedVariable matches a template variable with quotes in it, such as ${__data.fields["HTTP Method"]}.
var quotedVariable = regexp.MustCompile(`\$\{[^{}"]*"[^{}]*\}`)

// decodeState decodes the JSON of a link. Grafana fills in a data link's variables before it opens the
// link, so quotes inside one break no JSON there. They are dropped when the text does not decode as it is.
func decodeState(raw string, out any) error {
	err := fetch.Decode([]byte(raw), out)
	if err == nil {
		return nil
	}
	filled := quotedVariable.ReplaceAllStringFunc(raw, func(v string) string { return strings.NewReplacer(`"`, "", `\`, "").Replace(v) })
	if filled == raw || fetch.Decode([]byte(filled), out) != nil {
		return err
	}
	return nil
}

// exploreParams are the link parameters that hold Explore's queries: the current format and the older one.
var exploreParams = []string{"panes", "left", "right"}

// exploreLink reads the queries of an Explore link. found reports whether it held any, and why lists what
// could not be read.
func (r *orgReader) exploreLink(origin string, q url.Values) (found bool, why []error) {
	for _, param := range exploreParams {
		raw := q.Get(param)
		if raw == "" {
			continue
		}
		if param == "panes" {
			var panes map[string]explorePane
			if err := decodeState(raw, &panes); err != nil {
				why = append(why, fmt.Errorf("panes: %w", err))
				continue
			}
			for name, pane := range panes {
				found = r.explorePane(origin+"/"+name, pane) || found
			}
			continue
		}
		pane, err := decodePane(raw)
		if err != nil {
			why = append(why, fmt.Errorf("%s: %w", param, err))
			continue
		}
		found = r.explorePane(origin+"/"+param, pane) || found
	}
	return found, why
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

// linkPage splits a link to Explore or to Logs Drilldown into the page and its parameters. What comes
// before the page can be anything: a host, a sub-path or a template variable. The other apps have pages
// named explore too, and those are none of these.
var linkPage = regexp.MustCompile(`\A((?:[^?#]*?/)?)(a/grafana-lokiexplore-app(?:/[^?#]*)?|explore/?)\?([^#]*)`)

// otherApp matches the path of an app page.
var otherApp = regexp.MustCompile(`(?:\A|/)a/`)

// links reads the links to Explore and Logs Drilldown stored anywhere in an object: data links, panel and
// dashboard links, links in a text panel. A link that carries no query opens an empty page, so it is no
// reader. What cannot be read is one gap per object, since Grafana serves a dashboard in two versions and
// a dashboard often repeats one link.
func (r *orgReader) links(origin string, object any) {
	var why []error
	n := 0
	walkLinks(object, "", func(link string) {
		m := linkPage.FindStringSubmatch(link)
		if m == nil || otherApp.MatchString(m[1]) {
			return
		}
		q := linkParams(m[3])
		at := fmt.Sprintf("%s/link:%d", origin, n)
		n++
		if strings.HasPrefix(m[2], drilldownApp) {
			if filters := q["var-filters"]; len(filters) > 0 && filters[0] != "" && !r.drilldown(at, m[2], q) {
				why = append(why, errDrilldown)
			}
			return
		}
		_, bad := r.exploreLink(at, q)
		why = append(why, bad...)
	}, func(ref any, q map[string]any) {
		r.exploreQuery(fmt.Sprintf("%s/link:%d", origin, n), ref, q)
		n++
	})
	if len(why) == 0 || r.linkGaps[origin] {
		return
	}
	if r.linkGaps == nil {
		r.linkGaps = map[string]bool{}
	}
	r.linkGaps[origin] = true
	r.gap(origin+"/links", "%d of its links open Explore or Logs Drilldown with a query that cannot be read: %v", len(why), why[0])
}

// queryFields hold an object's own queries, which are read where they are. A string in one is no link.
var queryFields = []string{"targets", "data", "templating", "variables", "snapshotData"}

// urlFields hold one URL. Any other string can hold links inside text.
var urlFields = []string{"url", "linkUrl"}

// walkLinks calls link for every link in v, in a fixed order, and query for every internal link, which
// holds its datasource and query as they are.
func walkLinks(v any, field string, link func(string), query func(ref any, q map[string]any)) {
	switch v := v.(type) {
	case map[string]any:
		if internal, ok := v["internal"].(map[string]any); ok {
			if q, ok := internal["query"].(map[string]any); ok {
				query(internal["datasourceUid"], q)
			}
		}
		for _, k := range slices.Sorted(maps.Keys(v)) {
			if !slices.Contains(queryFields, k) {
				walkLinks(v[k], k, link, query)
			}
		}
	case []any:
		for _, e := range v {
			walkLinks(e, field, link, query)
		}
	case string:
		switch {
		case !strings.Contains(v, "explore"):
		case slices.Contains(urlFields, field):
			link(v)
		default:
			for _, l := range linksInText(v) {
				link(l)
			}
		}
	}
}

// textLink finds where a link to either page starts in text.
var textLink = regexp.MustCompile("[^\\s\"'<>()\\[\\]`]*(?:explore/?|a/grafana-lokiexplore-app[^\\s\"'<>()\\[\\]`?]*)\\?")

// linksInText are the links in Markdown or HTML text. A link ends at a space, a quote, an angle bracket
// or the parenthesis that closes a Markdown link around it.
func linksInText(text string) []string {
	text = html.UnescapeString(text)
	var out []string
	for _, at := range textLink.FindAllStringIndex(text, -1) {
		end, open := at[1], 0
		for end < len(text) && !strings.ContainsRune(" \t\r\n\"'<>", rune(text[end])) {
			if text[end] == '(' {
				open++
			}
			if text[end] == ')' {
				if open--; open < 0 {
					break
				}
			}
			end++
		}
		out = append(out, text[at[0]:end])
	}
	return out
}
