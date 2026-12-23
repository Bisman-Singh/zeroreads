package loki

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"
)

type fakeLine struct {
	stream string
	ts     int64
	line   string
}

// fakeLoki answers query_range like Loki: lines with start <= ts < end, oldest first for
// direction=forward, at most limit lines, grouped by stream.
func fakeLoki(t *testing.T, lines []fakeLine, calls *int) *httptest.Server {
	t.Helper()
	return httptest.NewServer(fakeLokiHandler(t, lines, calls))
}

func fakeLokiHandler(t *testing.T, lines []fakeLine, calls *int) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		*calls++
		if r.Header.Get("X-Query-Tags") != Tag {
			t.Errorf("missing query tag")
		}
		q := r.URL.Query()
		start, _ := strconv.ParseInt(q.Get("start"), 10, 64)
		end, _ := strconv.ParseInt(q.Get("end"), 10, 64)
		if countLines(w, q, lines) {
			return
		}
		limit, _ := strconv.Atoi(q.Get("limit"))
		var sel []fakeLine
		for _, l := range lines {
			if l.ts >= start && l.ts < end {
				sel = append(sel, l)
			}
		}
		sort.SliceStable(sel, func(i, j int) bool { return sel[i].ts < sel[j].ts })
		if q.Get("direction") == "backward" {
			slices.Reverse(sel)
		}
		if len(sel) > limit {
			sel = sel[:limit]
		}
		byStream := map[string][][2]string{}
		for _, l := range sel {
			byStream[l.stream] = append(byStream[l.stream], [2]string{strconv.FormatInt(l.ts, 10), l.line})
		}
		type res struct {
			Stream map[string]string `json:"stream"`
			Values [][2]string       `json:"values"`
		}
		var out []res
		for s, v := range byStream {
			out = append(out, res{Stream: map[string]string{"s": s}, Values: v})
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"status": "success", "data": map[string]any{"resultType": "streams", "result": out}})
	}
}

// countRange is the range of a sum(count_over_time(... [Ns])) query, as BusySteps sends it.
var countRange = regexp.MustCompile(`\Asum\(count_over_time\(.* \[([0-9]+)s\]\)\)(?:#[0-9a-f]{16})?\z`)

// countLines answers a range count query as Loki does: at each step t from start to end, the lines
// after t-range up to and including t, and no point where there are none. It reports whether the
// query was one.
func countLines(w http.ResponseWriter, q url.Values, lines []fakeLine) bool {
	m := countRange.FindStringSubmatch(q.Get("query"))
	if m == nil {
		return false
	}
	rng, _ := strconv.ParseInt(m[1], 10, 64)
	step, _ := strconv.ParseInt(q.Get("step"), 10, 64)
	start, _ := strconv.ParseInt(q.Get("start"), 10, 64)
	end, _ := strconv.ParseInt(q.Get("end"), 10, 64)
	var values [][2]any
	for t := start; t <= end; t += step * int64(time.Second) {
		n := 0
		for _, l := range lines {
			if l.ts > t-rng*int64(time.Second) && l.ts <= t {
				n++
			}
		}
		if n > 0 {
			values = append(values, [2]any{json.Number(strconv.FormatFloat(float64(t)/1e9, 'f', 3, 64)), strconv.Itoa(n)})
		}
	}
	result := []any{}
	if len(values) > 0 {
		result = append(result, map[string]any{"metric": map[string]string{}, "values": values})
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"status": "success", "data": map[string]any{"resultType": "matrix", "result": result}})
	return true
}

// Loki remembers what a query counted and which ranges were empty. Lines that arrive later, from a shipper
// that was down, are read by the next run all the same.
func TestLateLinesAreReadPastLokisCaches(t *testing.T) {
	start := time.Unix(1_797_000_000, 0)
	lines := []fakeLine{{"a", start.Add(time.Minute).UnixNano(), "early"}}
	known := map[string][]byte{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		answer, ok := known[r.URL.String()]
		if !ok {
			rec, calls := httptest.NewRecorder(), 0
			fakeLokiHandler(t, lines, &calls)(rec, r)
			answer = rec.Body.Bytes()
			known[r.URL.String()] = answer
		}
		_, _ = w.Write(answer)
	}))
	defer srv.Close()
	c := &Client{Base: srv.URL}
	for run := range 2 {
		got, err := c.QueryWindow(context.Background(), `{s="a"}`, start, start.Add(24*time.Hour), MaxLines)
		if err != nil {
			t.Fatal(err)
		}
		if len(got) != len(lines) {
			t.Errorf("run %d: read %d lines of %d", run, len(got), len(lines))
		}
		steps, err := c.BusySteps(context.Background(), `{s="a"}`, start, start.Add(24*time.Hour), time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		if late := steps.Busy[10]; late != (run == 1) {
			t.Errorf("run %d: the hour of the late lines is counted busy: %v", run, late)
		}
		for i := range 900 {
			lines = append(lines, fakeLine{"a", start.Add(9*time.Hour + time.Duration(i*4)*time.Second).UnixNano(), strconv.Itoa(i)})
		}
	}
}

func multiset(entries []Entry) map[string]int {
	m := map[string]int{}
	for _, e := range entries {
		m[fmt.Sprintf("%s|%d|%s", e.Labels["s"], e.TS.UnixNano(), e.Line)]++
	}
	return m
}

func TestQueryRangePagesWithoutLossOrDuplication(t *testing.T) {
	r := rand.New(rand.NewPCG(5, 6))
	var lines []fakeLine
	for i := 0; i < 2000; i++ {
		ts := int64(1000 + r.IntN(300)) // many lines share timestamps
		lines = append(lines, fakeLine{stream: []string{"a", "b", "c"}[r.IntN(3)], ts: ts, line: fmt.Sprintf("l%d", r.IntN(50))})
	}
	// Identical duplicates at one timestamp, straddling page boundaries.
	for i := 0; i < 30; i++ {
		lines = append(lines, fakeLine{stream: "a", ts: 1150, line: "dup"})
	}
	want := map[string]int{}
	for _, l := range lines {
		want[fmt.Sprintf("%s|%d|%s", l.stream, l.ts, l.line)]++
	}
	for _, page := range []int{7, 50, 64, 333, 5000} {
		calls := 0
		srv := fakeLoki(t, lines, &calls)
		c := &Client{Base: srv.URL}
		got, err := c.QueryRange(context.Background(), `{s=~".+"}`, time.Unix(0, 0), time.Unix(0, 5000), page)
		srv.Close()
		if err != nil {
			t.Fatalf("page %d: %v", page, err)
		}
		g := multiset(got)
		if len(got) != len(lines) {
			t.Fatalf("page %d: got %d lines, want %d", page, len(got), len(lines))
		}
		for k, n := range want {
			if g[k] != n {
				t.Fatalf("page %d: %s got %d want %d", page, k, g[k], n)
			}
		}
		for i := 1; i < len(got); i++ {
			if got[i].TS.Before(got[i-1].TS) {
				t.Fatalf("page %d: not oldest first", page)
			}
		}
	}
}

// A timestamp holding more lines than a page is read on its own with a larger limit.
func TestQueryRangeCrowdedTimestamp(t *testing.T) {
	var lines []fakeLine
	for i := 0; i < 200; i++ {
		lines = append(lines, fakeLine{stream: "a", ts: 100, line: fmt.Sprint(i)})
	}
	lines = append(lines, fakeLine{stream: "a", ts: 99, line: "before"}, fakeLine{stream: "a", ts: 101, line: "after"})
	calls := 0
	srv := fakeLoki(t, lines, &calls)
	defer srv.Close()
	c := &Client{Base: srv.URL}
	got, err := c.QueryRange(context.Background(), `{s="a"}`, time.Unix(0, 0), time.Unix(0, 1000), 5)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 202 {
		t.Fatalf("got %d lines, want 202", len(got))
	}
}

func TestHTTPErrorsSurface(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "parse error", http.StatusBadRequest)
	}))
	defer srv.Close()
	c := &Client{Base: srv.URL}
	_, err := c.QueryRange(context.Background(), `{a="b"}`, time.Unix(0, 0), time.Unix(0, 10), 5)
	he, ok := err.(*HTTPError)
	if !ok || he.Status != 400 {
		t.Fatalf("got %v", err)
	}
}

func TestQueryRangeTruncatedAtCap(t *testing.T) {
	var lines []fakeLine
	for i := 0; i < 100; i++ {
		lines = append(lines, fakeLine{stream: "a", ts: 100, line: fmt.Sprint(i)})
	}
	calls := 0
	srv := fakeLoki(t, lines, &calls)
	defer srv.Close()
	c := &Client{Base: srv.URL, MaxPage: 40}
	if _, err := c.QueryRange(context.Background(), `{s="a"}`, time.Unix(0, 0), time.Unix(0, 1000), 5); err != ErrTruncated {
		t.Fatalf("got %v, want ErrTruncated", err)
	}
}

func TestQueryWindowChunks(t *testing.T) {
	var lines []fakeLine
	for i := int64(0); i < 1000; i += 3 {
		lines = append(lines, fakeLine{stream: "a", ts: i, line: fmt.Sprint(i)})
	}
	calls := 0
	srv := fakeLoki(t, lines, &calls)
	defer srv.Close()
	c := &Client{Base: srv.URL, Chunk: 100}
	got, err := c.QueryWindow(context.Background(), `{s="a"}`, time.Unix(0, 0), time.Unix(0, 1000), 7)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != len(lines) {
		t.Fatalf("got %d want %d", len(got), len(lines))
	}
	if calls < 10 {
		t.Fatalf("expected chunked requests, got %d calls", calls)
	}
}

func TestQueryLogSkipsIndexOnlyRequests(t *testing.T) {
	base := time.Now().Add(-time.Minute).UnixNano()
	line := func(typ, query string) string {
		return `level=info caller=metrics.go:340 component=frontend org_id=fake query_type=` + typ + ` query="` + query + `"`
	}
	lines := []fakeLine{
		{"loki", base, line("labels", `{service_name=\"checkout\"}`)},
		{"loki", base + 1, line("series", `{service_name=\"checkout\"}`)},
		{"loki", base + 2, line("stats", `{service_name=\"checkout\"}`)},
		{"loki", base + 3, line("filter", `{service_name=\"checkout\"} |= \"x\"`)},
		{"loki", base + 4, line("metric", `sum(count_over_time({service_name=\"checkout\"}[5m]))`)},
	}
	calls := 0
	srv := fakeLoki(t, lines, &calls)
	defer srv.Close()
	ql := &QueryLog{Logs: &Client{Base: srv.URL}, Selector: `{s="loki"}`}
	res, err := ql.Read(context.Background(), time.Unix(0, base-1), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if res.Metadata != 3 || len(res.Queries) != 2 {
		t.Fatalf("metadata %d, queries %+v", res.Metadata, res.Queries)
	}
}

// Volume requests read the index, as labels, series and stats do. The lines are shaped as Loki
// 3.7.8 logs /index/volume, /index/volume_range and detected_labels; the last line is shaped as its
// detected_fields line, which reads lines. Both detected_* lines say query_type=volume and stay readers.
func TestQueryLogSkipsVolumeRequests(t *testing.T) {
	base := time.Now().Add(-time.Minute).UnixNano()
	all := `query="{service_name=~\".+\"}" query_hash=961019704`
	checkout := `query="{service_name=\"checkout\"}" query_hash=3949125695`
	lines := []fakeLine{
		{"loki", base, `level=info caller=metrics.go:533 component=frontend org_id=fake latency=fast query_type=volume ` + all + ` range_type=instant step=0s limit=100 length=1h1m0s duration=3ms status=200 splits=1 total_entries=1`},
		{"loki", base + 1, `level=info caller=metrics.go:533 org_id=fake latency=fast query_type=volume ` + all + ` range_type=instant step=0s limit=100 length=59s duration=1ms status=200 splits=0 total_entries=1`},
		{"loki", base + 2, `level=info caller=metrics.go:533 component=frontend org_id=fake latency=fast query_type=volume ` + all + ` range_type=range step=1m0s limit=100 length=1h1m0s duration=17ms status=200 splits=62 total_entries=1`},
		{"loki", base + 3, `level=info caller=metrics.go:713 component=frontend org_id=fake api=detected_labels latency=fast query_type=volume ` + checkout + ` range_type=range length=1h1m0s duration=1ms status=200 splits=0 total_entries=1`},
		{"loki", base + 4, `level=info caller=metrics.go:576 org_id=fake latency=fast query_type=volume ` + checkout + ` length=1h0m0s status=200`},
	}
	calls := 0
	srv := fakeLoki(t, lines, &calls)
	defer srv.Close()
	res, err := (&QueryLog{Logs: &Client{Base: srv.URL}, Selector: `{s="loki"}`}).Read(context.Background(), time.Unix(0, base-1), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if res.Metadata != 3 || len(res.Queries) != 1 || res.Queries[0].Query != `{service_name="checkout"}` || res.Queries[0].Count != 2 {
		t.Fatalf("metadata %d, queries %+v", res.Metadata, res.Queries)
	}
}

// A stretch without any query-log line is reported exactly, also at the end of the window; the
// stretch before the oldest line is the window check's, and short ones are not reported.
func TestQueryLogFindsSilentStretches(t *testing.T) {
	start := time.Now().Add(-10 * time.Hour).Truncate(time.Second)
	line := `level=info caller=metrics.go:285 component=frontend org_id=fake query_type=filter query="{a=\"b\"} |= \"x\""`
	at := func(d time.Duration) int64 { return start.Add(d).UnixNano() }
	lines := []fakeLine{
		{"loki", at(30 * time.Minute), line}, {"loki", at(50 * time.Minute), line}, // 20 minutes: not reported
		{"loki", at(3 * time.Hour), line}, {"loki", at(3*time.Hour + time.Minute), line},
		{"loki", at(7 * time.Hour), line},
	}
	calls := 0
	srv := fakeLoki(t, lines, &calls)
	defer srv.Close()
	end := start.Add(10 * time.Hour)
	res, err := (&QueryLog{Logs: &Client{Base: srv.URL}, Selector: `{s="loki"}`}).Read(context.Background(), start, end)
	if err != nil {
		t.Fatal(err)
	}
	want := []Silence{
		{start.Add(50 * time.Minute).UTC(), start.Add(3 * time.Hour).UTC()},
		{start.Add(3*time.Hour + time.Minute).UTC(), start.Add(7 * time.Hour).UTC()},
		{start.Add(7 * time.Hour).UTC(), end.UTC()},
	}
	if len(res.Silences) != len(want) {
		t.Fatalf("silences %v, want %v", res.Silences, want)
	}
	for i, w := range want {
		if !res.Silences[i].Start.Equal(w.Start) || !res.Silences[i].End.Equal(w.End) {
			t.Fatalf("silence %d: %v, want %v", i, res.Silences[i], w)
		}
	}
}

func TestQueryLogWithoutFrontend(t *testing.T) {
	base := time.Now().Add(-time.Minute).UnixNano()
	lines := []fakeLine{
		{"loki", base, `level=info caller=metrics.go:227 org_id=fake query_type=filter query="{a=\"b\"} |= \"x\""`},
		{"loki", base + 1, `level=info caller=metrics.go:227 org_id=fake query_type=filter query="{a=\"b\"} |= \"x\""`},
	}
	calls := 0
	srv := fakeLoki(t, lines, &calls)
	defer srv.Close()
	res, err := (&QueryLog{Logs: &Client{Base: srv.URL}, Selector: `{s="loki"}`}).Read(context.Background(), time.Unix(0, base-1), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if res.Component != "querier" || len(res.Queries) != 1 || res.Queries[0].Count != 2 {
		t.Fatalf("%+v", res)
	}
}

func TestProofsOfTailAndPatterns(t *testing.T) {
	// A Loki that serves neither endpoint: nobody can tail or ask for patterns.
	none := httptest.NewServer(http.NotFoundHandler())
	defer none.Close()
	ql := &QueryLog{Logs: &Client{Base: none.URL}, Selector: `{s="loki"}`}
	if err := ql.ProvePatterns(context.Background(), &Client{Base: none.URL}, time.Second); !errors.Is(err, ErrNotServed) {
		t.Fatalf("patterns on a server without them: %v", err)
	}
	if err := ql.ProveTail(context.Background(), &Client{Base: none.URL}, time.Second); !errors.Is(err, ErrNotServed) {
		t.Fatalf("tail on a server without it: %v", err)
	}
	// A Loki that serves patterns but never logs them: the proof must fail, not pass.
	quiet := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/loki/api/v1/patterns" {
			w.Write([]byte(`{"status":"success","data":[]}`))
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"status": "success", "data": map[string]any{"resultType": "streams", "result": []any{}}})
	}))
	defer quiet.Close()
	ql = &QueryLog{Logs: &Client{Base: quiet.URL}, Selector: `{s="loki"}`}
	if err := ql.ProvePatterns(context.Background(), &Client{Base: quiet.URL}, 100*time.Millisecond); err == nil || errors.Is(err, ErrNotServed) {
		t.Fatalf("patterns served but never logged must fail the proof: %v", err)
	}
}

// Every component counts; copies of a frontend query (a querier's time split, the ruler's own
// formatting) fold into it, and a query only a querier logged stays a reader of its own.
func TestQueryLogKeepsEveryComponent(t *testing.T) {
	base := time.Now().Add(-time.Minute).UnixNano()
	line := func(comp, query string) string {
		c := ""
		if comp != "" {
			c = " component=" + comp
		}
		return `level=info caller=metrics.go:237` + c + ` org_id=fake query_type=metric query=` + strconv.Quote(query)
	}
	lines := []fakeLine{
		{"loki", base, line("frontend", `sum(count_over_time({a="b"} |= "x" [5m])) > 1`)},
		{"loki", base + 1, line("querier", `sum(count_over_time({a="b"} |= "x"[5m] offset 1h0m0s)) > 1`)},
		{"loki", base + 2, line("ruler", `(sum(count_over_time({a="b"} |= "x"[5m])) > 1)`)},
		{"loki", base + 3, line("querier", `{a="direct"}`)},
		{"loki", base + 4, line("", `{a="nocomponent"}`)},
	}
	calls := 0
	srv := fakeLoki(t, lines, &calls)
	defer srv.Close()
	res, err := (&QueryLog{Logs: &Client{Base: srv.URL}, Selector: `{s="loki"}`}).Read(context.Background(), time.Unix(0, base-1), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]int{}
	for _, q := range res.Queries {
		got[q.Query] = q.Count
	}
	if len(got) != 3 || got[`sum(count_over_time({a="b"} |= "x" [5m])) > 1`] != 3 || got[`{a="direct"}`] != 1 || got[`{a="nocomponent"}`] != 1 {
		t.Fatalf("%v", got)
	}
}

// Queriers log each leg of a frontend query; a leg logged around the frontend execution is part of
// it, a leg logged at another time is a query of its own.
func TestQueryLogFoldsLegsOfFrontendQueries(t *testing.T) {
	now := time.Now().Add(-10 * time.Minute)
	at := func(d time.Duration) int64 { return now.Add(d).UnixNano() }
	line := func(comp, query string) string {
		return `level=info caller=metrics.go:237 component=` + comp + ` org_id=fake query_type=metric query=` + strconv.Quote(query)
	}
	full := `(sum(count_over_time({a="b"} != "x" | zeroreads_rule="" [5m])) + sum(count_over_time({a="b"} |~ "y" [5m])))`
	leg := `sum(count_over_time({a="b"} |~ "y"[5m] offset 1m0s))`
	lines := []fakeLine{
		{"loki", at(0), line("querier", leg)},
		{"loki", at(time.Second), line("frontend", full)},
		{"loki", at(8 * time.Minute), line("querier", `sum(count_over_time({a="b"} |~ "y"[5m]))`)},
	}
	calls := 0
	srv := fakeLoki(t, lines, &calls)
	defer srv.Close()
	res, err := (&QueryLog{Logs: &Client{Base: srv.URL}, Selector: `{s="loki"}`}).Read(context.Background(), now.Add(-time.Minute), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]int{}
	for _, q := range res.Queries {
		got[q.Query] = q.Count
	}
	if len(got) != 2 || got[full] != 2 || got[`sum(count_over_time({a="b"} |~ "y"[5m]))`] != 1 {
		t.Fatalf("%v", got)
	}
}

// Only the ruler's own "no rule groups found" means no rules. A 404 from anything that does not
// route the ruler API (Loki 3.7.8 answers "404 page not found") leaves the rules unknown, so the
// ruler's alerts are never taken as absent without a gap.
func TestRulesOnlyTrustTheRulersOwn404(t *testing.T) {
	for body, empty := range map[string]bool{"no rule groups found\n": true, "404 page not found\n": false, "": false} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusNotFound)
			io.WriteString(w, body)
		}))
		rules, err := (&Client{Base: srv.URL}).Rules(context.Background())
		srv.Close()
		if empty && (err != nil || len(rules) != 0) {
			t.Fatalf("%q: %v %v, want no rules", body, rules, err)
		}
		if !empty && err == nil {
			t.Fatalf("%q: read as no rules", body)
		}
	}
}

// A querier line is folded into a frontend query only when the frontend query reads everything it
// reads. {a="b"} |= "x" appears, token for token, inside {a="b"} |= "x" |= "y", but it reads lines
// without "y", so it is not folded into it and stays a reader.
func TestQueryLogKeepsQueriesThatReadMoreThanTheirHost(t *testing.T) {
	now := time.Now().Add(-10 * time.Minute)
	at := func(d time.Duration) int64 { return now.Add(d).UnixNano() }
	line := func(comp, typ, query string) string {
		return `level=info caller=metrics.go:237 component=` + comp + ` org_id=fake query_type=` + typ + ` query=` + strconv.Quote(query)
	}
	host := `{a="b"} |= "x" |= "y"`
	lines := []fakeLine{
		{"loki", at(0), line("frontend", "filter", host)},
		{"loki", at(time.Second), line("querier", "filter", `{a="b"} |= "x"`)},
		{"loki", at(2 * time.Second), line("querier", "filter", `{a="b"}`)},
		{"loki", at(3 * time.Second), line("querier", "filter", host+` offset 1m0s`)},
		{"loki", at(4 * time.Second), line("querier", "metric", `sum(count_over_time({a="b"} |= "x" |= "y" [5m]))`)},
	}
	calls := 0
	srv := fakeLoki(t, lines, &calls)
	defer srv.Close()
	res, err := (&QueryLog{Logs: &Client{Base: srv.URL}, Selector: `{s="loki"}`}).Read(context.Background(), now.Add(-time.Minute), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]int{}
	for _, q := range res.Queries {
		got[q.Query] = q.Count
	}
	want := map[string]int{host: 2, `{a="b"} |= "x"`: 1, `{a="b"}`: 1, `sum(count_over_time({a="b"} |= "x" |= "y" [5m]))`: 1}
	if !maps.Equal(got, want) {
		t.Fatalf("got %v\nwant %v", got, want)
	}
}

// A proxy or cache that answers with lines outside the requested range must not send the paging
// cursor backwards, or such a page repeats forever.
func TestEachRefusesLinesOutsideTheRange(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var vals [][2]string
		for i := 0; i < 5; i++ {
			vals = append(vals, [2]string{"50", "stale"}) // always the same old page
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"status": "success", "data": map[string]any{"resultType": "streams",
			"result": []any{map[string]any{"stream": map[string]string{"s": "a"}, "values": vals}}}})
	}))
	defer srv.Close()
	done := make(chan error, 1)
	go func() {
		_, err := (&Client{Base: srv.URL}).QueryRange(context.Background(), `{s="a"}`, time.Unix(0, 100), time.Unix(0, 1000), 5)
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "outside the requested range") {
			t.Fatalf("got %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("paging did not stop")
	}
}

// One transient failure must not turn a multi-day query-log read into a gap: a single 503 is retried
// and the read goes on.
func TestTransientFailuresAreRetried(t *testing.T) {
	calls := 0
	lines := []fakeLine{{"a", 10, "x"}, {"a", 20, "y"}}
	inner := fakeLoki(t, lines, new(int))
	defer inner.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls++; calls <= 2 {
			w.Header().Set("Retry-After", "0")
			http.Error(w, "upstream restarting", http.StatusServiceUnavailable)
			return
		}
		req, _ := http.NewRequest(http.MethodGet, inner.URL+r.URL.RequestURI(), nil)
		req.Header = r.Header
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Error(err)
			return
		}
		defer resp.Body.Close()
		io.Copy(w, resp.Body)
	}))
	defer srv.Close()
	got, err := (&Client{Base: srv.URL}).QueryRange(context.Background(), `{s="a"}`, time.Unix(0, 0), time.Unix(0, 100), 10)
	if err != nil || len(got) != 2 || calls != 3 {
		t.Fatalf("%v, %d lines after %d calls", err, len(got), calls)
	}
}

// A live tail over TLS uses the HTTP client's TLS settings (its CA), and stops when the context does.
func TestOpenTailOverTLS(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Scope-OrgID") != "t1" || r.Header.Get("Upgrade") != "websocket" {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		conn, buf, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		buf.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
		buf.Flush()
		time.Sleep(3 * time.Second)
	}))
	defer srv.Close()
	c := &Client{Base: srv.URL, OrgID: "t1", HTTP: srv.Client()}
	if err := c.OpenTail(context.Background(), `{a="b"}`); err != nil {
		t.Fatalf("tail with the client's CA: %v", err)
	}
	if err := (&Client{Base: srv.URL, OrgID: "t1"}).OpenTail(context.Background(), `{a="b"}`); err == nil {
		t.Fatal("tail to an untrusted certificate succeeded")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := c.OpenTail(ctx, `{a="b"}`); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled tail: %v", err)
	}
}

// Only the marker query is the analyzer's own. A query that mentions the marker prefix, the natural way
// to watch the query log without the probes, is a reader.
func TestQueryLogSkipsOnlyMarkerQueries(t *testing.T) {
	base := time.Now().Add(-time.Minute).UnixNano()
	line := func(query string) string {
		return `level=info caller=metrics.go:340 component=frontend org_id=fake query_type=filter query=` + strconv.Quote(query)
	}
	lines := []fakeLine{
		{"loki", base, line(`{zeroreads_probe="zeroreads_probe_0a1b2c"}`)},
		{"loki", base + 1, line(`{service_name="loki"} |= "caller=metrics.go" != "zeroreads_probe_"`)},
		{"loki", base + 2, `level=info msg="starting to tail logs" selectors="{zeroreads_probe=\"zeroreads_probe_0a1b2c\"}"`},
		{"loki", base + 3, `level=info msg="starting to tail logs" selectors="{service_name=\"loki\"} != \"zeroreads_probe_\""`},
	}
	calls := 0
	srv := fakeLoki(t, lines, &calls)
	defer srv.Close()
	ql := &QueryLog{Logs: &Client{Base: srv.URL}, Selector: `{s="loki"}`}
	res, err := ql.Read(context.Background(), time.Unix(0, base-1), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Queries) != 2 || res.Tails != 1 {
		t.Fatalf("want the filtered query and the filtered tail as readers, got tails %d, queries %+v", res.Tails, res.Queries)
	}
}

// grpcLimit is Loki's default gRPC message limit.
const grpcLimit = 4 << 20

// limitedLoki answers like fakeLoki, except that an answer larger than maxBody is refused by
// refuse, as a querier fails to hand an answer above the gRPC message limit to the frontend.
func limitedLoki(t *testing.T, lines []fakeLine, maxBody int, refuse func(http.ResponseWriter, *http.Request, int)) (*httptest.Server, *[]int) {
	t.Helper()
	inner := fakeLoki(t, lines, new(int))
	t.Cleanup(inner.Close)
	var asked []int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
		asked = append(asked, limit)
		req, _ := http.NewRequest(http.MethodGet, inner.URL+r.URL.RequestURI(), nil)
		req.Header = r.Header
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Error(err)
			return
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		if len(body) > maxBody {
			refuse(w, r, len(body))
			return
		}
		w.Write(body)
	}))
	t.Cleanup(srv.Close)
	return srv, &asked
}

// exhausted answers as a querier does when the gRPC hand-over fails outright.
func exhausted(w http.ResponseWriter, _ *http.Request, n int) {
	http.Error(w, fmt.Sprintf("rpc error: code = ResourceExhausted desc = grpc: received message larger than max (%d vs. %d)", n, grpcLimit), http.StatusInternalServerError)
}

// longLines are short lines, then a burst of long ones, then short ones again, many sharing a
// timestamp, so pages shrink and grow across the read.
func longLines() []fakeLine {
	r := rand.New(rand.NewPCG(7, 8))
	var lines []fakeLine
	for i := 0; i < 9000; i++ {
		size := 80
		if i >= 3000 && i < 6000 {
			size = 1200 + r.IntN(4000)
		}
		ts := int64(1000 + i/3) // three lines a timestamp
		lines = append(lines, fakeLine{stream: []string{"a", "b"}[r.IntN(2)], ts: ts, line: fmt.Sprintf("%d %s", i, strings.Repeat("x", size))})
	}
	return lines
}

func wantExactly(t *testing.T, got []Entry, lines []fakeLine) {
	t.Helper()
	if len(got) != len(lines) {
		t.Fatalf("got %d lines, want %d", len(got), len(lines))
	}
	g := multiset(got)
	for _, l := range lines {
		if k := fmt.Sprintf("%s|%d|%s", l.stream, l.ts, l.line); g[k] != 1 {
			t.Fatalf("%.40s read %d times", k, g[k])
		}
	}
	for i := 1; i < len(got); i++ {
		if got[i].TS.Before(got[i-1].TS) {
			t.Fatal("not oldest first")
		}
	}
}

// Pages of 5,000 lines are larger than Loki's default gRPC limit once lines average about 840 bytes,
// so pages are sized to fit it and such reads succeed.
func TestPagesFitLokisMessageLimit(t *testing.T) {
	lines := longLines()
	srv, asked := limitedLoki(t, lines, grpcLimit, exhausted)
	got, err := (&Client{Base: srv.URL}).QueryRange(context.Background(), `{s=~".+"}`, time.Unix(0, 0), time.Unix(0, 1<<40), 5000)
	if err != nil {
		t.Fatal(err)
	}
	wantExactly(t, got, lines)
	if slices.Max(*asked) <= (*asked)[0] {
		t.Fatalf("pages never grew past the first: %v", *asked)
	}
}

// Loki itself does not report the size: the querier's answer never reaches the frontend and the
// request times out. A page that times out is asked again with half the lines.
func TestPagesShrinkWhenAnAnswerTimesOut(t *testing.T) {
	lines := longLines()
	srv, asked := limitedLoki(t, lines, grpcLimit/4, func(w http.ResponseWriter, r *http.Request, _ int) { <-r.Context().Done() })
	c := &Client{Base: srv.URL, HTTP: &http.Client{Timeout: 500 * time.Millisecond}}
	var got []Entry
	err := c.EachWindow(context.Background(), `{s=~".+"}`, time.Unix(0, 0), time.Unix(0, 1<<40), 5000, func(e Entry) error { got = append(got, e); return nil })
	if err != nil {
		t.Fatal(err)
	}
	wantExactly(t, got, lines)
	halved := false
	for i := 1; i < len(*asked); i++ {
		halved = halved || (*asked)[i] == (*asked)[i-1]/2
	}
	if !halved {
		t.Fatalf("no page was halved: %v", *asked)
	}
}

func TestSampleFitsLokisMessageLimit(t *testing.T) {
	lines := longLines()[3000:6000]
	srv, _ := limitedLoki(t, lines, grpcLimit, exhausted)
	got, err := (&Client{Base: srv.URL}).Sample(context.Background(), `{s=~".+"}`, time.Unix(0, 0), time.Unix(0, 1<<40), 2000)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2000 || len(multiset(got)) != 2000 {
		t.Fatalf("got %d lines, %d distinct, want 2000", len(got), len(multiset(got)))
	}
}

// When even one line is refused, the error names the cause and the Loki settings to change.
func TestPageRefusedAtEverySizeNamesTheLimit(t *testing.T) {
	srv, asked := limitedLoki(t, longLines(), 0, exhausted)
	_, err := (&Client{Base: srv.URL}).QueryRange(context.Background(), `{s=~".+"}`, time.Unix(0, 0), time.Unix(0, 1<<40), 5000)
	if err == nil || !strings.Contains(err.Error(), "grpc_server_max_recv_msg_size") || !strings.Contains(err.Error(), "larger than max") {
		t.Fatalf("got %v", err)
	}
	if last := (*asked)[len(*asked)-1]; last != 1 {
		t.Fatalf("gave up at %d lines, want 1: %v", last, *asked)
	}
}

// The query log is read the same way: busy query logs hold long lines.
func TestQueryLogFitsLokisMessageLimit(t *testing.T) {
	base := time.Now().Add(-time.Hour).UnixNano()
	var lines []fakeLine
	for i := 0; i < 3000; i++ {
		q := fmt.Sprintf(`sum(count_over_time({service_name=\"svc%d\"} |= \"%s\" [5m]))`, i%40, strings.Repeat("y", 1500))
		lines = append(lines, fakeLine{"loki", base + int64(i)*1000, `level=info caller=metrics.go:340 component=frontend org_id=fake query_type=metric query="` + q + `"`})
	}
	srv, _ := limitedLoki(t, lines, grpcLimit, exhausted)
	res, err := (&QueryLog{Logs: &Client{Base: srv.URL}, Selector: `{s="loki"}`}).Read(context.Background(), time.Unix(0, base-1), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if res.Lines != 3000 || len(res.Queries) != 40 {
		t.Fatalf("lines %d, queries %d", res.Lines, len(res.Queries))
	}
}

// The analyzer's own queries stay out of the read's pages: after a handful of runs most of what a
// query-log read brings back can be its own. One of them is read alone, the oldest, which shows how far
// back the log goes, and lines that show the log was written are, around a silence.
func TestQueryLogLeavesOwnQueriesInLoki(t *testing.T) {
	base := time.Now().Add(-time.Hour).UnixNano()
	line := func(tags, query string) string {
		return `level=info caller=metrics.go:285 component=frontend org_id=fake latency=fast query=` + strconv.Quote(query) + ` query_type=filter` + tags
	}
	own := []fakeLine{
		{"loki", base, line(" source=zeroreads", `{service_name="checkout"}`)},
		{"loki", base + 5, line(" source=zeroreads", `{service_name="checkout"} |= "y"`)},
	}
	other := []fakeLine{
		// Loki logs a tag's value as sent, so ZeroReads was sent by another client.
		{"loki", base + 7, line(" source=ZeroReads", `{service_name="checkout"} |= "x"`)},
		{"loki", base + 10, line(" source=grafana", `{service_name="checkout"} |= "a"`)},
		{"loki", base + 11, line("", `{service_name="checkout"} |= "b"`)},
		{"loki", base + 12, line(" source=zeroreads source=grafana", `{service_name="checkout"} |= "c"`)},
		{"loki", base + 13, `level=info msg="starting to tail logs" selectors="{service_name=\"checkout\"}" source=zeroreads`},
	}
	srv, served := queryLogFake(t, `{s="loki"}`, append(slices.Clone(own), other...))
	res, err := (&QueryLog{Logs: &Client{Base: srv.URL}, Selector: `{s="loki"}`}).Read(context.Background(), time.Unix(0, base-1), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if res.Lines != len(other) || served.paged["read"] != len(other) || len(served.paged) != 1 ||
		served.singles["routine"] != 1 || served.singles["live"] == 0 || len(served.singles) != 2 {
		t.Fatalf("read %d lines, served %v in pages and %v alone; want pages of the %d that are not the analyzer's own, "+
			"its oldest own line, and single lines around the silence at the end", res.Lines, served.paged, served.singles, len(other))
	}
	if len(res.Queries) != 5 || res.Tails != 1 {
		t.Fatalf("want 4 queries and a tail as readers, got tails %d, queries %+v", res.Tails, res.Queries)
	}
	if !res.Oldest.Equal(time.Unix(0, base)) {
		t.Fatalf("oldest %v, want the analyzer's own first query at %v", res.Oldest, time.Unix(0, base))
	}
}

// filteredLoki is a queryLogFake of own and other lines on {s="loki"}. Each own line must be one the
// own filter keeps, and each other line one it leaves out.
func filteredLoki(t *testing.T, own, other []fakeLine) *httptest.Server {
	t.Helper()
	for _, l := range own {
		if !filters["own"](l.line) {
			t.Fatalf("not an own line: %s", l.line)
		}
	}
	for _, l := range other {
		if filters["own"](l.line) {
			t.Fatalf("an own line: %s", l.line)
		}
	}
	srv, _ := queryLogFake(t, `{s="loki"}`, append(slices.Clone(own), other...))
	return srv
}

// Leaving the analyzer's own lines out of the read must not make a quiet log look silent: they show
// it was written and collected. A stretch with no line at all, the analyzer's own included, still is.
func TestQueryLogOwnLinesKeepItAlive(t *testing.T) {
	end := time.Now().Truncate(time.Second)
	start := end.Add(-24 * time.Hour)
	ownLine := ownQuery("frontend", `{a="b"}`)
	var own []fakeLine
	for at := start.Add(time.Minute); at.Before(end); at = at.Add(20 * time.Minute) {
		if at.Before(start.Add(5*time.Hour)) || at.After(start.Add(13*time.Hour)) {
			own = append(own, fakeLine{"loki", at.UnixNano(), ownLine})
		}
	}
	other := []fakeLine{{"loki", start.Add(2 * time.Minute).UnixNano(), `level=info caller=metrics.go:285 component=frontend org_id=fake query_type=filter query="{a=\"c\"}" source=grafana`}}
	srv := filteredLoki(t, own, other)
	res, err := (&QueryLog{Logs: &Client{Base: srv.URL}, Selector: `{s="loki"}`}).Read(context.Background(), start, end)
	if err != nil {
		t.Fatal(err)
	}
	var lastBefore, firstAfter time.Time
	for _, l := range own {
		at := time.Unix(0, l.ts).UTC()
		if at.Before(start.Add(5 * time.Hour)) {
			lastBefore = at
		} else if firstAfter.IsZero() {
			firstAfter = at
		}
	}
	if len(res.Silences) != 1 || !res.Silences[0].Start.Equal(lastBefore) || !res.Silences[0].End.Equal(firstAfter) {
		t.Fatalf("silences %v, want only %v to %v", res.Silences, lastBefore, firstAfter)
	}
	if len(res.Queries) != 1 || res.Lines != 1 {
		t.Fatalf("read %d lines, queries %+v: the analyzer's own are not usage", res.Lines, res.Queries)
	}
}
