package grafana

import (
	"errors"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

// drilldownApp is the path prefix of Logs Drilldown links.
const drilldownApp = "a/grafana-lokiexplore-app"

// customValue marks a filter value the user typed, or that came from Explore, a panel or an alert. The
// app writes it into the query as it is, so in a regex it is a regex.
const customValue = "__CVΩ__"

// emptyValue is how the app writes an empty filter value.
const emptyValue = `""`

// streamLabel is a label name that may be written into a stream selector as it is.
var streamLabel = regexp.MustCompile(`\A[a-zA-Z_][a-zA-Z0-9_]*\z`)

// strayPercent matches a percent sign, with the two hex digits when it encodes a byte.
var strayPercent = regexp.MustCompile(`%(?:[0-9a-fA-F]{2})?`)

// linkParams decodes a link's query as a browser does. url.ParseQuery drops a parameter that holds a
// semicolon or a stray percent sign, and a filter lost from a link would change what it is taken to read.
// A link with more parameters than the parser takes is an error.
func linkParams(query string) (url.Values, error) {
	query = strings.ReplaceAll(query, ";", "%3B")
	query = strayPercent.ReplaceAllStringFunc(query, func(m string) string {
		if m == "%" {
			return "%25"
		}
		return m
	})
	q, err := url.ParseQuery(query)
	if err != nil {
		return nil, errParams // only their number is left to refuse
	}
	return q, nil
}

// drilldownLink reads a Logs Drilldown link. The app builds its queries from the link's variables:
// var-ds names the datasource and each var-filters a stream filter. Filters that keep streams are read,
// and every other filter is left out: a filter that drops streams, and the level, metadata, field, line
// and pattern filters, only narrow what the app shows. A link with no filter that can be read is a gap.
func (r *orgReader) drilldownLink(origin, path string, q url.Values) {
	if !r.drilldown(origin, path, q) {
		r.gap(origin, "%v", errDrilldown)
	}
}

var errParams = errors.New("a link with too many parameters")

var errDrilldown = errors.New("a Logs Drilldown link without a stream filter that can be read, so the streams it shows are unknown")

// drilldown adds the query of a Logs Drilldown link and reports whether it could be read.
func (r *orgReader) drilldown(origin, path string, q url.Values) bool {
	ds := []string{AnyLoki} // no datasource: the one the user last picked
	if uids, _ := r.resolve(q.Get("var-ds")); len(uids) > 0 {
		ds = uids
	}
	matchers := drilldownMatchers(path, q["var-filters"])
	if len(matchers) == 0 {
		return false
	}
	r.add(origin, ds, "{"+strings.Join(matchers, ", ")+"}", false)
	return true
}

// drilldownFilter is one stream filter of a Logs Drilldown link.
type drilldownFilter struct {
	key, op, value string
	custom         bool // the value is written into the query as it is
}

// parseDrilldownFilter reads key|operator|value. The key, the operator and the value can each carry a
// display label after a comma, and a # starts where the filter came from.
func parseDrilldownFilter(s string) drilldownFilter {
	s, _, _ = strings.Cut(s, "#")
	parts := append(strings.Split(s, "|"), "", "")
	for i := range parts {
		parts[i], _, _ = strings.Cut(parts[i], ",")
		parts[i] = strings.ReplaceAll(parts[i], "__gfp__", "|") // the app's own escaping of the separator
	}
	value, custom := strings.CutPrefix(parts[2], customValue)
	return drilldownFilter{key: parts[0], op: parts[1], value: value, custom: custom}
}

// readable reports whether the link says which value the filter holds. An empty value keeps streams
// without the label, and __gf marks an escaped comma or hash, which is not decoded. A regex the user did
// not type is escaped by some versions of the app and not by others, and a backslash in a typed value can
// be an escape or part of it.
func (f drilldownFilter) readable() bool {
	switch {
	case f.value == "" || f.value == emptyValue || strings.Contains(f.value, "__gf"):
		return false
	case f.op == "=~":
		return f.custom
	}
	return !f.custom || !strings.Contains(f.value, `\`)
}

// drilldownMatchers are the stream matchers of a link's filters, one per label. Two filters that keep
// streams by one label show the streams of either, so they are one matcher with every value. A label
// with a value that cannot be read is left out whole: leaving out one of its values would narrow.
func drilldownMatchers(path string, filters []string) []string {
	var keys []string
	byKey := map[string][]drilldownFilter{}
	others := map[string]bool{}
	for _, s := range filters {
		f := parseDrilldownFilter(s)
		others[f.key] = true
		if f.op != "=" && f.op != "=~" {
			continue
		}
		if len(byKey[f.key]) == 0 {
			keys = append(keys, f.key)
		}
		byKey[f.key] = append(byKey[f.key], f)
	}
	var out []string
	compared := brokenDownLabel(path)
	for _, key := range keys {
		if key == compared && len(others) > 1 {
			continue // the page compares the label's values, so it leaves the filters on it out
		}
		if m, ok := drilldownMatcher(key, byKey[key]); ok {
			out = append(out, m)
		}
	}
	return out
}

// brokenDownLabel is the label whose values a link's page compares, as in
// explore/service/checkout/label/namespace, or "".
func brokenDownLabel(path string) string {
	parts := strings.Split(strings.TrimRight(path, "/"), "/")
	if len(parts) < 2 || parts[len(parts)-2] != "label" {
		return ""
	}
	if label := parts[len(parts)-1]; label != "service" {
		return label
	}
	return "service_name" // the app's links call this label service
}

// drilldownMatcher is the matcher of the filters on one label. ok is false when it cannot be read.
func drilldownMatcher(key string, filters []drilldownFilter) (matcher string, ok bool) {
	if !streamLabel.MatchString(key) {
		return "", false
	}
	var values []string
	for _, f := range filters {
		if !f.readable() {
			return "", false
		}
		switch {
		case len(filters) == 1 && f.op == "=":
			return key + "=" + strconv.Quote(f.value), true
		case f.custom || isVariable(f.value): // a template variable stays one, since what it holds is unknown
			values = append(values, f.value)
		default:
			values = append(values, regexp.QuoteMeta(f.value))
		}
	}
	joined := strings.Join(values, "|")
	if _, err := regexp.Compile(joined); err != nil && !isVariable(joined) {
		return "", false
	}
	return key + "=~" + strconv.Quote(joined), true
}
