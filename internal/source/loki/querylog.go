package loki

import (
	"cmp"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Bisman-Singh/zeroreads/internal/logfmt"
	"github.com/Bisman-Singh/zeroreads/internal/logql"
)

// QueryLog reads the queries Loki executed from Loki's own logs. Loki writes one line per range and
// instant query from metrics.go at info level; the line from the query-frontend carries the query
// exactly as the user sent it, the querier lines carry split and re-formatted sub-queries.
type QueryLog struct {
	// Logs is where Loki's own logs can be read: a Loki that ingests them.
	Logs *Client
	// Selector is a LogQL stream selector for Loki's own log streams, e.g. {k8s_container_name="loki"}.
	Selector string
	// Silence is the shortest stretch without a query-log line that Read reports; 0 means an hour.
	Silence time.Duration
}

// ExecutedQuery is one distinct query text seen in the query log.
type ExecutedQuery struct {
	Query     string
	Type      string // metric | filter | limited | series | labels ...
	Count     int
	First     time.Time
	Last      time.Time
	Component string // frontend, or querier when the deployment has no frontend
	Sources   []string
}

// Result is what the query log proves.
type Result struct {
	Queries []ExecutedQuery
	// Component the queries were taken from.
	Component string
	// Oldest is the oldest query-log line found; usage before it is unknown.
	Oldest time.Time
	// Lines is how many query-log lines were read.
	Lines int
	// Unparsed counts query-log lines whose logfmt could not be parsed. They are reported, and any
	// such line makes the evidence incomplete.
	Unparsed int
	// Metadata counts labels, series, stats and volume requests: they read the index, not lines.
	Metadata int
	// Tails and Patterns count live tails and pattern requests (Logs Drilldown) read as usage.
	Tails, Patterns int
	// Foreign counts query lines that carry the analyzer's tag but select streams it never queries:
	// another client sends the tag, so its reads, and any that look like the analyzer's, are hidden.
	Foreign int
	// Silences are the stretches after Oldest, up to the end of the window, longer than
	// QueryLog.Silence without any query-log line: the log cannot tell whether nobody queried or
	// nothing was logged.
	Silences []Silence
	// SilenceUnknown is set when the log holds queries but none of its lines has the shape Silences are
	// found by, so whether it was silent for a while is unknown.
	SilenceUnknown bool
}

// Silence is a stretch of the window without any query-log line.
type Silence struct{ Start, End time.Time }

// defaultSilence is the shortest silence reported when QueryLog.Silence is not set.
const defaultSilence = time.Hour

// silences finds the stretches of [start, end) longer than q.Silence without a line that shows the
// query log was written, the analyzer's own included: they show the log was written and collected
// as much as anyone's, so leaving them out of the read must not make a quiet log look silent. Loki
// counts the lines in steps of half that length, so every such stretch holds at least one whole step
// without a line; the lines on each side of a run of empty steps are then found exactly, through the
// same filter. The stretch before the first line is the window check's. It is not alive when no line
// shows that it was written.
func (q *QueryLog) silences(ctx context.Context, start, end time.Time) (out []Silence, alive bool, err error) {
	shortest := cmp.Or(q.Silence, defaultSilence)
	steps, err := q.Logs.BusySteps(ctx, q.liveExpr(), start, end, max((shortest/2).Truncate(time.Second), time.Second))
	if err != nil {
		return nil, false, fmt.Errorf("counting query-log lines: %w", err)
	}
	near := 2 * steps.Step
	if !slices.Contains(steps.Busy, true) {
		return nil, false, nil
	}
	for k := slices.Index(steps.Busy, true) + 1; k > 0 && k < len(steps.Busy); k++ {
		if steps.Busy[k] {
			continue
		}
		j := k
		for j < len(steps.Busy) && !steps.Busy[j] {
			j++
		}
		if j == len(steps.Busy) {
			break // silent to the end of the window: measured from the last line below
		}
		prev, err := q.edge(ctx, start, steps.End(k-1).Add(time.Nanosecond), near, true)
		if err != nil {
			return nil, false, err
		}
		next, err := q.edge(ctx, steps.End(j-1), end, near, false)
		if err != nil {
			return nil, false, err
		}
		if err := cmp.Or(steps.holds(k-1, prev), steps.holds(j, next)); err != nil {
			return nil, false, fmt.Errorf("reading the query log around a silence: %w", err)
		}
		if next.IsZero() {
			break // the step after holds lines only after the window: the end is measured below
		}
		if !prev.IsZero() && next.Sub(prev) > shortest {
			out = append(out, Silence{prev.UTC(), next.UTC()})
		}
		k = j
	}
	last, err := q.edge(ctx, start, end, near, true)
	if err != nil {
		return nil, false, err
	}
	for k, busy := range steps.Busy {
		if err := steps.holds(k, last); busy && last.IsZero() && err != nil {
			return nil, false, fmt.Errorf("reading the query log around a silence: %w", err)
		}
	}
	if !last.IsZero() && end.Sub(last) > shortest {
		out = append(out, Silence{last.UTC(), end.UTC()})
	}
	return out, true, nil
}

// edge is the time of the last line before end when backward, otherwise of the first from start, of
// the lines that show the query log was written, or zero when there is none.
func (q *QueryLog) edge(ctx context.Context, start, end time.Time, near time.Duration, backward bool) (time.Time, error) {
	read := q.Logs.FirstLine
	if backward {
		read = q.Logs.LastLine
	}
	ts, err := read(ctx, q.liveExpr(), start, end, near)
	if err != nil {
		return time.Time{}, fmt.Errorf("reading the query log around a silence: %w", err)
	}
	return ts, nil
}

// queryLogLines selects the three kinds of query-log line: metrics.go lines are range and instant
// queries; live tails and pattern requests are logged elsewhere: "starting to tail logs" by the
// querier, and the frontend's query stats line (frontend.query_stats_enabled) for
// /loki/api/v1/patterns. It is written so that a line quoting it holds none of the three: Loki also
// announces each query before it runs, and those lines need no reading.
const queryLogLines = ` |~ "` + queryLogPattern + `"`

// queryLogPattern is the regular expression in queryLogLines, and oldQueryLogPattern the one in the
// reads zeroreads sent up to 0.1.2, which a query log can still hold.
const (
	queryLogPattern    = `caller=metrics[.]go|starting to tail log[s]|path=/loki/api/v1/pattern[s] `
	oldQueryLogPattern = `caller=metrics\.go|starting to tail logs|path=/loki/api/v1/patterns `
)

// EvidenceExpr selects every line the query log is read from, the marker lines included. Removing
// any of them would hide the reads it records, so no rule may.
func (q *QueryLog) EvidenceExpr() string { return q.Selector + queryLogLines }

// liveExpr selects the lines that show the query log was written.
func (q *QueryLog) liveExpr() string { return q.Selector + queryLogLines + liveLines }

// liveLines keeps the lines whose own keys make them a query, a tail or a pattern request. A line that
// only quotes one, in the text of a query say, does not show the query log was written. It reads a line
// from its first byte: Loki writes the caller, msg and path before any text or tag of a client's, so
// the first of each is Loki's. What a shipper puts before them can be anything that is no key among the
// three. Labels of the stream do not count, whatever they are called.
const liveLines = " |~ `^[ \\t]*(?:" + liveStart + liveItem + ")*caller=(?:metrics[.]go|" + liveItem + "(?:" + liveKey + ")*(?:msg=\"starting to tail log[s]\"" +
	`|(?:msg=` + liveItem + "(?:" + liveKey + ")*)?path=/loki/api/v1/patterns)(?:[ \\t]|$))`"

const (
	// liveItem is the rest of a word or key up to the next one: quotes are around a whole value.
	liveItem = `[^ \t"\x{212a}]*(?:"(?:[^"\\\x{212a}]|\\.)*")?[ \t]+`
	// liveStart begins a word or key before the caller, and liveKey is one between the caller and Loki's
	// msg or path. Two letters tell them apart from those: more make the pattern long.
	liveStart = `(?:[^ \t"=c\x{212a}]|c[^ \t"a\x{212a}])`
	liveKey   = `(?:[^ \t"=cmp\x{212a}]|c[^ \t"a\x{212a}]|m[^ \t"s\x{212a}]|p[^ \t"a\x{212a}])` + liveItem
)

// matching and without are line filters that keep, and drop, the lines pattern matches. A pattern is
// written between backquotes, so the lines that log it are shorter.
func matching(pattern string) string { return " |~ " + backquoted(pattern) }
func without(pattern string) string  { return " !~ " + backquoted(pattern) }

func backquoted(pattern string) string { return "`" + strings.ReplaceAll(pattern, "`", `\x60`) + "`" }

// readExpr selects the lines Read downloads: every line of the query log but the routine ones. Line
// filters alone decide, so a line of any shape, one Loki cannot parse included, is read unless the whole
// of it is routine.
func (q *QueryLog) readExpr() string {
	return q.Selector + queryLogLines + without(q.routine())
}

// ownExpr selects the routine lines of the analyzer's own queries, all of which readExpr leaves in Loki.
func (q *QueryLog) ownExpr() string {
	return q.Selector + queryLogLines + matching(q.routineOwn())
}

// byFrontend keeps the lines among ownExpr's that the frontend logged: their first component names it.
const byFrontend = atCaller + `[!#-~µ]* (?:(?:[^ "=c]|c[^ "=o]|co[^ "=m])[!#-~µ]* )*component=frontend `

// Read collects executed queries between start and end. Queries the analyzer itself sent (tagged
// with Tag) are excluded. When a request fails, it returns the queries read until then with the error.
func (q *QueryLog) Read(ctx context.Context, start, end time.Time) (Result, error) {
	// Executions are folded per component as they stream in: a query log can hold millions of lines.
	r := &logReader{byComponent: map[string]executions{}, other: executions{}, foreign: map[string]int{}}
	if err := q.Logs.EachWindow(ctx, q.readExpr(), start, end, MaxLines, r.line); err != nil {
		return r.result(), err
	}
	if err := q.leftInLoki(ctx, r, start, end); err != nil {
		return r.result(), err
	}
	res := r.result()
	var err error
	var alive bool
	if res.Silences, alive, err = q.silences(ctx, start, end); err != nil {
		return res, err
	}
	res.SilenceUnknown = !alive && !res.Oldest.IsZero()
	return res, nil
}

// leftInLoki adds what the routine lines left in Loki say: how far back the log reaches, since the
// analyzer's own queries show it was written too, and whether a frontend logged them.
func (q *QueryLog) leftInLoki(ctx context.Context, r *logReader, start, end time.Time) error {
	before := end
	if !r.res.Oldest.IsZero() {
		before = r.res.Oldest
	}
	first, err := q.Logs.FirstLine(ctx, q.ownExpr(), start, before, 0)
	if err != nil {
		return err
	}
	if !first.IsZero() {
		r.seen(first)
	}
	if r.hasFrontend() || len(r.foreign) == 0 {
		return nil // which component logged them decides only which foreign queries are counted
	}
	first, err = q.Logs.FirstLine(ctx, q.ownExpr()+matching(byFrontend), start, end, 0)
	r.ownFrontend = !first.IsZero()
	return err
}

// executions are the executions of each distinct query text.
type executions map[string]*ExecutedQuery

// add records one execution of query at ts.
func (x executions) add(query, typ, component string, ts time.Time) *ExecutedQuery {
	eq := x[query]
	if eq == nil {
		eq = &ExecutedQuery{Query: query, Type: typ, First: ts, Last: ts, Component: component}
		x[query] = eq
	}
	eq.Count++
	eq.absorbTime(ts, ts)
	return eq
}

func (eq *ExecutedQuery) absorbTime(first, last time.Time) {
	if first.Before(eq.First) {
		eq.First = first
	}
	if last.After(eq.Last) {
		eq.Last = last
	}
}

// logReader classifies query-log lines as they stream in.
type logReader struct {
	res         Result
	byComponent map[string]executions // range and instant queries, by the component that logged them
	other       executions            // tails and pattern requests: logged once each, by one component
	foreign     map[string]int        // own-tagged queries the analyzer does not send, by component
	ownFrontend bool                  // an own query was logged by the frontend
}

// lineKeys are the keys of a query-log line in the order written. Loki 3.7.8 writes its own keys first
// and then the tags the client sent in X-Query-Tags, whatever they are called, so the first of a
// repeated key is Loki's.
type lineKeys []logfmt.Pair

func parseKeys(line string) (lineKeys, error) {
	pairs, err := logfmt.Pairs(line)
	return pairs, err
}

// first is the value Loki gave key, and whether the line has it.
func (l lineKeys) first(key string) (string, bool) {
	i := l.index(key)
	if i < 0 {
		return "", false
	}
	return l[i].Value, true
}

// get is the value Loki gave key, or "".
func (l lineKeys) get(key string) string {
	v, _ := l.first(key)
	return v
}

func (l lineKeys) index(key string) int {
	return slices.IndexFunc(l, func(p logfmt.Pair) bool { return p.Key == key })
}

// before is the keys written before key, none when the line does not have it.
func (l lineKeys) before(key string) lineKeys { return l[:max(l.index(key), 0)] }

// isQuery reports whether metrics.go logged the line for a query.
func (l lineKeys) isQuery() bool {
	return strings.HasPrefix(l.get("caller"), "metrics.go") && l.get("query") != ""
}

// component is what logged the query. Loki names it before the query, so one named only after it is a
// client's tag.
func (l lineKeys) component() string { return l.before("query").get("component") }

// sources are the values of the source key, which only tags set.
func (l lineKeys) sources() []string {
	var out []string
	for _, p := range l {
		if p.Key == "source" {
			out = append(out, p.Value)
		}
	}
	return out
}

func (r *logReader) line(e Entry) error {
	r.res.Lines++
	m, err := parseKeys(e.Line)
	if err != nil {
		r.res.Unparsed++
		return nil
	}
	// The caller comes first: a query's line can carry tags named like a tail's or a pattern request's.
	switch {
	case strings.HasPrefix(m.get("caller"), "metrics.go"):
		if !m.isQuery() {
			return nil
		}
		r.seen(e.TS)
		if isOwnQuery(m.sources()) {
			r.res.Lines--
			r.own(m)
		} else {
			r.query(m, e.TS)
		}
	case m.get("msg") == "starting to tail logs" && m.get("selectors") != "":
		r.seen(e.TS)
		if q := m.get("selectors"); !isProbe(q) {
			r.res.Tails++
			r.other.add(q, "tail", "tail", e.TS) // a person watching lines arrive
		}
	case m.get("path") == "/loki/api/v1/patterns" && m.get("param_query") != "":
		r.seen(e.TS)
		if q := m.get("param_query"); !isProbe(q) {
			r.res.Patterns++
			r.other.add(q, "patterns", "patterns", e.TS) // pattern counts change with the lines
		}
	}
	return nil
}

// own checks one of the analyzer's own query lines: a query it never sends came from another client.
func (r *logReader) own(m lineKeys) {
	if m.component() == "frontend" {
		r.ownFrontend = true
	}
	if q := m.get("query"); !indexOnly(m) && !isProbe(q) && !sends(q) {
		r.foreign[m.component()]++
	}
}

// sends reports whether query is one the analyzer sends, under this configuration or an earlier one:
// each selection selects one service by one label, or reads a query log. Which label and which
// query-log selector are not checked, since the log still holds queries sent before either was
// corrected. Matchers on Loki's internal __ labels are left aside.
func sends(query string) bool {
	q, err := logql.Parse(query)
	if err != nil {
		return false // the analyzer sends only queries it parses
	}
	return !slices.ContainsFunc(q.Selections, func(sel logql.Selection) bool { return !selectsService(sel) && !readsQueryLog(sel) })
}

// selectsService reports whether sel selects streams by one label's exact value.
func selectsService(sel logql.Selection) bool {
	ms := slices.DeleteFunc(slices.Clone(sel.Matchers), func(m logql.Matcher) bool { return strings.HasPrefix(m.Name, "__") })
	return len(ms) == 1 && ms[0].Op == "="
}

// readsQueryLog reports whether sel keeps only query-log lines, by the line filter every read of the
// query log starts with, or only those naming a marker.
func readsQueryLog(sel logql.Selection) bool {
	if len(sel.Stages) == 0 || sel.Stages[0].Negative || len(sel.Stages[0].Alternatives) != 1 {
		return false
	}
	f := sel.Stages[0].Alternatives[0]
	return f.Kind == "regex" && (f.Value == queryLogPattern || f.Value == oldQueryLogPattern) || f.Kind == "contains" && strings.HasPrefix(f.Value, probePrefix)
}

// hasFrontend reports whether a frontend logged any query.
func (r *logReader) hasFrontend() bool { return r.ownFrontend || r.byComponent["frontend"] != nil }

// seen extends how far back the query log is known to reach.
func (r *logReader) seen(ts time.Time) {
	if r.res.Oldest.IsZero() || ts.Before(r.res.Oldest) {
		r.res.Oldest = ts
	}
}

// query records one range or instant query line.
func (r *logReader) query(m lineKeys, ts time.Time) {
	if isProbe(m.get("query")) {
		return // liveness markers are not usage
	}
	if indexOnly(m) {
		// These read the index, never a line: label names and values, series label sets, size
		// estimates and volumes. Removal changes them only by emptying a stream, which analysis
		// checks directly. They carry no query tags, so the analyzer's own cannot be told apart anyway.
		r.res.Metadata++
		return
	}
	comp := m.component()
	if r.byComponent[comp] == nil {
		r.byComponent[comp] = executions{}
	}
	eq := r.byComponent[comp].add(m.get("query"), m.get("query_type"), comp, ts)
	for _, src := range m.sources() {
		if src != "" && !slices.Contains(eq.Sources, src) {
			eq.Sources = append(eq.Sources, src)
		}
	}
}

// indexOnly reports whether a query-log line is a request that reads only the index. Loki 3.7.8 logs
// query_type=volume for /index/volume and /index/volume_range, but also for detected_labels, with
// api=detected_labels, and for detected_fields: only the volume line carries step and limit, and
// anything else stays a reader. Loki writes both before the status, so a tag of either name does not
// count, while an api from anywhere keeps the line a reader.
func indexOnly(m lineKeys) bool {
	switch m.get("query_type") {
	case "labels", "series", "stats":
		return true
	case "volume":
		own := m.before("status")
		_, step := own.first("step")
		_, limit := own.first("limit")
		_, api := m.first("api")
		return step && limit && !api
	}
	return false
}

// result folds every component's executions into distinct queries. The frontend logs each query
// once, as sent; queriers log it again split by time (with an offset) and the ruler logs its own
// evaluations re-formatted. A line whose canonical form matches a frontend query adds to that
// query, and so does a leg of one; anything else is its own reader: a query that bypassed the
// frontend is still a query.
func (r *logReader) result() Result {
	res := r.res
	res.Component = "querier"
	distinct := map[string]*ExecutedQuery{} // by canonical form
	merge := func(x executions) {
		for _, k := range slices.Sorted(maps.Keys(x)) {
			c := logql.Canonical(k)
			if prev, ok := distinct[c]; ok {
				prev.Count += x[k].Count
				prev.absorbTime(x[k].First, x[k].Last)
				continue
			}
			distinct[c] = x[k]
		}
	}
	frontend, frontendRead := r.byComponent["frontend"]
	if frontendRead {
		res.Component = "frontend"
		merge(frontend)
	}
	fronts := frontendQueries(frontend)
	for _, comp := range slices.Sorted(maps.Keys(r.byComponent)) {
		if comp == "frontend" {
			continue
		}
		own := executions{}
		for k, eq := range r.byComponent[comp] {
			if parent, ok := legOf(fronts, k, eq); ok {
				distinct[parent].Count += eq.Count
				continue
			}
			own[k] = eq
		}
		merge(own)
	}
	merge(r.other)
	// The frontend logs a query once, as sent: when there is one, its lines are the ones checked.
	if r.hasFrontend() {
		res.Foreign = r.foreign["frontend"]
	} else {
		for _, n := range r.foreign {
			res.Foreign += n
		}
	}
	for _, eq := range distinct {
		res.Queries = append(res.Queries, *eq)
	}
	sort.Slice(res.Queries, func(i, j int) bool { return res.Queries[i].Query < res.Queries[j].Query })
	return res
}

// frontendQuery is a query as the frontend logged it, kept to recognise its legs.
type frontendQuery struct {
	canonical   string
	padded      string // canonical form with a space at each end, so only whole tokens match
	selections  []logql.Selection
	first, last time.Time
}

func frontendQueries(x executions) []frontendQuery {
	var out []frontendQuery
	for _, k := range slices.Sorted(maps.Keys(x)) {
		q, err := logql.Parse(k)
		if err != nil {
			continue // it cannot be shown to contain any leg
		}
		c := logql.Canonical(k)
		out = append(out, frontendQuery{canonical: c, padded: " " + c + " ", selections: q.Selections, first: x[k].First, last: x[k].Last})
	}
	return out
}

// legWindow is how far from its frontend query a leg can be logged: legs run while the query runs.
const legWindow = 2 * time.Minute

// legOf returns the canonical form of the frontend query that query k is a leg of. The frontend
// splits a query into legs (each side of a binary operation, each time range) and queriers log
// every leg; a leg executed around the same time is part of that execution, not a query of its
// own: someone who ran it alone went through the frontend too. A leg must appear in the query's
// text and read nothing the query does not read (each of its selections is one of the query's),
// so folding it can never hide a reader.
func legOf(fronts []frontendQuery, k string, eq *ExecutedQuery) (string, bool) {
	leg, err := logql.Parse(k)
	if err != nil || len(leg.Selections) == 0 {
		return "", false
	}
	padded := " " + logql.Canonical(k) + " "
	for _, f := range fronts {
		if strings.Contains(f.padded, padded) && !eq.First.Before(f.first.Add(-legWindow)) && !eq.Last.After(f.last.Add(legWindow)) &&
			selectionsWithin(leg.Selections, f.selections) {
			return f.canonical, true
		}
	}
	return "", false
}

// selectionsWithin reports whether every selection in leg is one of query's.
func selectionsWithin(leg, query []logql.Selection) bool {
	for _, l := range leg {
		if !slices.ContainsFunc(query, l.Same) {
			return false
		}
	}
	return true
}

// probePrefix starts every liveness marker. The marker selects a label no stream carries, so it
// reads nothing, and it is never counted as usage.
const probePrefix = "zeroreads_probe_"

// isProbe reports whether a logged query is a liveness marker: every selection names the marker label
// with a marker value, so it reads no stream. A query that only mentions the prefix, in a line filter
// say, is usage like any other.
func isProbe(query string) bool {
	q, err := logql.Parse(query)
	if err != nil || len(q.Selections) == 0 {
		return false
	}
	for _, sel := range q.Selections {
		marked := false
		for _, m := range sel.Matchers {
			if m.Name == "zeroreads_probe" && m.Op == "=" && strings.HasPrefix(m.Value, probePrefix) {
				marked = true
			}
		}
		if !marked {
			return false
		}
	}
	return true
}

// isOwnQuery recognises the analyzer's tag. Loki 3.7.8 logs a tag's key lower-cased and its value as
// sent, so a value that differs from ownSource only in case is another client's: its query is usage.
// The analyzer sends the tag alone, so any other source beside it is another client's too.
func isOwnQuery(sources []string) bool {
	return len(sources) > 0 && !slices.ContainsFunc(sources, func(s string) bool { return s != ownSource })
}

// ProveLive sends a unique marker query to target and waits until it shows up in the query log.
// It proves the query log is being written and is readable, end to end. The marker is sent without
// the analyzer's tag so it is logged like a user query.
func (q *QueryLog) ProveLive(ctx context.Context, target *Client, timeout time.Duration) error {
	marker, err := newMarker()
	if err != nil {
		return err
	}
	probe := *target
	probe.untagged = true
	sent := time.Now().Add(-time.Second)
	if _, err := probe.QueryRange(ctx, `{zeroreads_probe="`+marker+`"}`, sent.Add(-time.Minute), sent.Add(time.Minute), 1); err != nil {
		return unanswered{fmt.Errorf("sending marker query: %w", err)}
	}
	return q.waitFor(ctx, marker, timeout, func(m lineKeys) bool {
		return m.isQuery() && strings.Contains(m.get("query"), marker)
	}, "Loki logs each query at info level, so check that its log level is info or debug and that "+q.Selector+" selects the logs of its query frontend and queriers")
}

// ErrNotServed means the target does not serve the endpoint at all, so nobody can use it.
var ErrNotServed = fmt.Errorf("loki: endpoint not served")

// ErrUnanswered marks a proof that could not run because a request to Loki failed, unlike one that
// ran and did not find its marker.
var ErrUnanswered = errors.New("loki: a request of the proof failed")

// unanswered is a failed request of a proof, with its own message.
type unanswered struct{ err error }

func (u unanswered) Error() string        { return u.err.Error() }
func (u unanswered) Unwrap() error        { return u.err }
func (u unanswered) Is(target error) bool { return target == ErrUnanswered }

// ProveTail opens a live tail with a unique marker and waits until the query log records it.
// ErrNotServed means the target refuses tails.
func (q *QueryLog) ProveTail(ctx context.Context, target *Client, timeout time.Duration) error {
	marker, err := newMarker()
	if err != nil {
		return err
	}
	probe := *target
	probe.untagged = true
	if err := probe.OpenTail(ctx, `{zeroreads_probe="`+marker+`"}`); err != nil {
		if errors.Is(err, ErrNotServed) {
			return err
		}
		return unanswered{err}
	}
	return q.waitFor(ctx, marker, timeout, func(m lineKeys) bool {
		return m.get("msg") == "starting to tail logs" && strings.Contains(m.get("selectors"), marker)
	}, "live tails are not logged (they need info-level logs from the queriers)")
}

// ProvePatterns sends a unique marker pattern request, as Logs Drilldown does, and waits until the
// query log records it. ErrNotServed means the target does not serve patterns.
func (q *QueryLog) ProvePatterns(ctx context.Context, target *Client, timeout time.Duration) error {
	marker, err := newMarker()
	if err != nil {
		return err
	}
	probe := *target
	probe.untagged = true
	v := url.Values{}
	v.Set("query", `{zeroreads_probe="`+marker+`"}`)
	v.Set("start", strconv.FormatInt(time.Now().Add(-time.Hour).UnixNano(), 10))
	v.Set("end", strconv.FormatInt(time.Now().UnixNano(), 10))
	if _, err := probe.get(ctx, "/loki/api/v1/patterns", v); err != nil {
		var he *HTTPError
		if errors.As(err, &he) && (he.Status == 404 || he.Status == 501) {
			return ErrNotServed
		}
		return unanswered{fmt.Errorf("sending marker pattern request: %w", err)}
	}
	return q.waitFor(ctx, marker, timeout, func(m lineKeys) bool {
		return m.get("path") == "/loki/api/v1/patterns" && strings.Contains(m.get("param_query"), marker)
	}, "pattern requests are not logged (set frontend.query_stats_enabled: true)")
}

func newMarker() (string, error) {
	nonce := make([]byte, 8)
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	return probePrefix + hex.EncodeToString(nonce), nil
}

func (q *QueryLog) waitFor(ctx context.Context, marker string, timeout time.Duration, match func(lineKeys) bool, why string) error {
	sent := time.Now().Add(-time.Minute)
	deadline := time.Now().Add(timeout)
	for {
		entries, err := q.Logs.QueryRange(ctx, q.Selector+` |= "`+marker+`"`, sent, time.Now().Add(time.Minute), 100)
		if err != nil {
			return unanswered{fmt.Errorf("reading the query log: %w", err)}
		}
		for _, e := range entries {
			if m, err := parseKeys(e.Line); err == nil && match(m) {
				return nil
			}
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("marker %s never appeared in the query log within %s: %s", marker, timeout, why)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(2 * time.Second):
		}
	}
}
