package grafana

import (
	"context"
	"encoding/json"
	"errors"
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

var errRepeated = errors.New("the link holds it more than once")

// exploreLink reads the queries of an Explore link. found reports whether it held any, and why lists what
// could not be read.
func (r *orgReader) exploreLink(origin string, q url.Values) (found bool, why []error) {
	for _, param := range exploreParams {
		if len(q[param]) > 1 {
			why = append(why, fmt.Errorf("%s: %w", param, errRepeated))
		}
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
			for i, name := range slices.Sorted(maps.Keys(panes)) {
				found = r.explorePane(origin+"/"+shortName(name, i), panes[name]) || found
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

// maxName is more than the longest name or UID Grafana gives a datasource or a pane.
const maxName = 200

// shortName is the name, or its position when it is too long to repeat in the origin of every query.
func shortName(name string, i int) string {
	if len(name) > maxName {
		return fmt.Sprint(i)
	}
	return name
}

// boundedRef is a datasource reference that is cheap to resolve for every query of a pane. No datasource
// has a longer name, so such a reference is taken as a variable, which can be any Loki.
func boundedRef(ref any) any {
	name, _ := ref.(string)
	var typ string
	if m, ok := ref.(map[string]any); ok {
		name, _ = m["uid"].(string)
		typ, _ = m["type"].(string)
	}
	if len(name) > maxName || len(typ) > maxName {
		return "$datasource"
	}
	return ref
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
	ref := boundedRef(q["datasource"])
	ds, inherit := r.resolve(ref)
	if inherit {
		ref = boundedRef(paneRef)
		ds, _ = r.resolve(ref)
	}
	expr, _ := q["expr"].(string)
	r.addQuery(origin, ref, ds, expr, false)
}

// linkPage splits a link to Explore or to Logs Drilldown into the page and its parameters. What comes
// before the page can be anything: a host, a sub-path or a template variable. The other apps have pages
// named explore too, and those are none of these.
var linkPage = regexp.MustCompile(`\A((?:[^?#]*?/)??)(a/grafana-lokiexplore-app(?:/[^?#]*)?|explore/?)\?([^#]*)`)

// otherApp matches the path of an app page, which has the app's ID after a/.
var otherApp = regexp.MustCompile(`(?:\A|/)a/[^/]+/`)

// maxLinks bounds the links read in one object. maxLinkCopies and spareLinkBytes bound the bytes of
// links read in it, for text of its own size: links can overlap, since a link's parameters can hold
// another link.
const (
	maxLinks       = 1000
	maxLinkCopies  = 4
	spareLinkBytes = 16 << 10
	maxRedirects   = 3
)

var (
	errManyLinks = errors.New("it holds more links to Explore or Logs Drilldown than are read in one object, so what the rest of them read is unknown")
	errUnread    = errors.New("a link in a form that is not read")
	errRedirects = errors.New("a link to Explore or Logs Drilldown is encoded inside too many other links")
)

// linkReader reads the links of one object.
type linkReader struct {
	r       *orgReader
	origin  string
	n       int // the links read
	pages   int // the links to a page that is known, another app's included
	bytes   int // the bytes of links that may still be read
	over    bool
	why     []error
	stopped func() error
}

// links reads the links to Explore and Logs Drilldown stored anywhere in an object: data links, panel and
// dashboard links, links in a text panel. A link that carries no query opens an empty page, so it is no
// reader. What cannot be read is one gap per object, since Grafana serves a dashboard in two versions and
// a dashboard often repeats one link.
func (r *orgReader) links(ctx context.Context, origin string, object any) {
	l := &linkReader{r: r, origin: origin, bytes: spareLinkBytes, stopped: ctx.Err}
	l.walk(object, "")
	if err := ctx.Err(); err != nil {
		r.unread(origin+"/links", err, "its links to Explore and Logs Drilldown: %v", err)
		return
	}
	if len(l.why) == 0 && !l.over || r.linkGaps[origin] {
		return
	}
	if r.linkGaps == nil {
		r.linkGaps = map[string]bool{}
	}
	r.linkGaps[origin] = true
	if l.over {
		r.gap(origin+"/links", "%v", errManyLinks)
	}
	if len(l.why) > 0 {
		r.gap(origin+"/links", "%d of its links open Explore or Logs Drilldown with a query that cannot be read: %v", len(l.why), l.why[0])
	}
}

// done reports whether no further link is read.
func (l *linkReader) done() bool { return l.over || l.stopped() != nil }

// take counts a link to a page and returns its origin. ok is false when it is one too many.
func (l *linkReader) take() (at string, ok bool) {
	if l.n == maxLinks {
		l.over = true
		return "", false
	}
	l.n++
	return fmt.Sprintf("%s/link:%d", l.origin, l.n-1), true
}

// spend counts the bytes of a link before it is read, and reports whether they are within the bound.
func (l *linkReader) spend(n int) bool {
	l.bytes -= n
	l.over = l.over || l.bytes < 0
	return !l.done()
}

// page reads a link to Explore or to Logs Drilldown. ok is false for any other link.
func (l *linkReader) page(link string) (ok bool) {
	m := linkPage.FindStringSubmatch(link)
	if m == nil {
		return false
	}
	l.pages++
	if otherApp.MatchString(m[1]) {
		return true
	}
	at, ok := l.take()
	if !ok {
		return true
	}
	q, err := linkParams(m[3])
	switch {
	case err != nil:
		l.why = append(l.why, err)
	case strings.HasPrefix(m[2], drilldownApp):
		if filters := q["var-filters"]; strings.Join(filters, "") != "" && !l.r.drilldown(at, m[2], q) {
			l.why = append(l.why, errDrilldown)
		}
	default:
		_, bad := l.r.exploreLink(at, q)
		l.why = append(l.why, bad...)
	}
	return true
}

// link reads a link. When it opens another page, a link to Explore can still be in its parameters, as
// in a sign-in page that redirects there, written as it is or percent-encoded.
func (l *linkReader) link(link string, redirects int) {
	if !l.spend(len(link)) || l.page(link) {
		return
	}
	params := link
	if _, after, ok := strings.Cut(link, "?"); ok {
		params = after
	}
	for _, at := range textLink.FindAllStringIndex(params, -1) {
		if inner := params[at[0]:]; params[at[1]-1] == '?' && l.spend(len(inner)) {
			l.page(inner)
		}
	}
	for param := range strings.SplitSeq(params, "&") {
		name, value, _ := strings.Cut(param, "=")
		if !encodedPage.MatchString(value) || slices.Contains(exploreParams, name) {
			continue
		}
		if redirects == maxRedirects {
			l.why = append(l.why, errRedirects)
			return
		}
		if q, err := linkParams("to=" + value); err == nil {
			l.link(q.Get("to"), redirects+1)
		}
	}
}

// text reads the links in Markdown or HTML text. A link ends at a space, a quote, an angle bracket or the
// parenthesis that closes a Markdown link around it. Links that follow each other without one of those
// are each read to that end, so none is cut short.
func (l *linkReader) text(text string) {
	text = html.UnescapeString(text)
	checked := 0
	for _, at := range textLink.FindAllStringIndex(text, -1) {
		end, open := at[1], 0
		for end < len(text) && end-at[0] <= l.bytes && !strings.ContainsRune(" \t\r\n\"'<>", rune(text[end])) {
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
		pages := l.pages
		if l.link(text[at[0]:end], 0); l.done() {
			return
		}
		if l.pages > pages && end > checked {
			l.unread(text[min(checked, at[0]):at[0]])
			checked = end
		}
	}
	l.unread(text[checked:])
}

// unread records text that holds a link with a query to either page when no page was read from it.
func (l *linkReader) unread(text string) {
	if !l.done() && unreadPage.MatchString(text) {
		l.why = append(l.why, errUnread)
	}
}

// queryFields hold an object's own queries, which are read where they are. A string in one is no link.
var queryFields = []string{"targets", "data", "templating", "variables", "snapshotData"}

// urlFields hold one URL. Any other string can hold links inside text.
var urlFields = []string{"url", "linkUrl"}

// walk reads the links in v, in a fixed order. An internal link holds its datasource and query as they
// are.
func (l *linkReader) walk(v any, field string) {
	if l.done() {
		return
	}
	switch v := v.(type) {
	case map[string]any:
		if internal, ok := v["internal"].(map[string]any); ok {
			if q, ok := internal["query"].(map[string]any); ok {
				if at, ok := l.take(); ok {
					l.r.exploreQuery(at, internal["datasourceUid"], q)
				}
			}
		}
		for _, k := range slices.Sorted(maps.Keys(v)) {
			if !slices.Contains(queryFields, k) {
				l.walk(v[k], k)
			}
		}
	case []any:
		for _, e := range v {
			l.walk(e, field)
		}
	case string:
		if !strings.Contains(strings.ToLower(v), "explore") {
			return
		}
		l.bytes += maxLinkCopies * len(v)
		if slices.Contains(urlFields, field) {
			pages := l.pages
			if l.link(v, 0); l.pages == pages {
				l.unread(v)
			}
		} else {
			l.text(v)
		}
	}
}

// textLink finds where a link to either page starts in text, its question mark written as it is or
// percent-encoded once or more. encodedPage finds the encoded form alone.
var (
	textLink = regexp.MustCompile("[^\\s\"'<>()\\[\\]`?]*(?:explore(?:/|%(?:25)*2[Ff])?|a/grafana-lokiexplore-app[^\\s\"'<>()\\[\\]`?]*)(?:\\?|%(?:25)*3[Ff])")
	// unreadPage finds a link to either page that carries a query, however it is written. The name of the
	// Explore page stands alone, so a page such as how-to-explore is none.
	unreadPage = regexp.MustCompile(`(?i)(?:(?:\A|[^a-z0-9_-]|%(?:25)*[0-9a-f]{2})explore(?:/|%(?:25)*2f)?|grafana-lokiexplore-app[^\s"'<>?]*?)(?:\?|%(?:25)*3f)` +
		`(?:[^\s"'<>]*?(?:&|%(?:25)*26))?(?:panes|left|right|var-filters)(?:=|%(?:25)*3d)`)
	encodedPage = regexp.MustCompile(`explore[^?&]*%(?:25)*3[Ff]`)
)
