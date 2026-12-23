//go:build lokilive

package loki

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"net/url"
	"os"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Bisman-Singh/zeroreads/internal/logfmt"
)

// The query log's filters run inside Loki, so only a real Loki shows which lines they keep. Run with
// -tags lokilive, ZR_LIVE_LOKI set to the base URL of a Loki 3.x that accepts pushes and ZR_LIVE_LOG to
// the file its log goes to.

// livePush writes lines, oldest first, to a new stream of service_name="loki" and returns the
// selector of that stream.
func livePush(t *testing.T, base string, at []time.Time, lines []string) string {
	t.Helper()
	run := fmt.Sprint(time.Now().UnixNano())
	var values [][2]string
	for i, l := range lines {
		values = append(values, [2]string{fmt.Sprint(at[i].UnixNano()), l})
	}
	body, _ := json.Marshal(map[string]any{"streams": []any{map[string]any{"stream": map[string]string{"service_name": "loki", "zr_run": run}, "values": values}}})
	resp, err := http.Post(base+"/loki/api/v1/push", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		t.Fatalf("push: %s", resp.Status)
	}
	return `{service_name="loki", zr_run="` + run + `"}`
}

func liveBase(t *testing.T) string {
	t.Helper()
	base := os.Getenv("ZR_LIVE_LOKI")
	if base == "" {
		t.Fatal("ZR_LIVE_LOKI is not set")
	}
	return base
}

// readUntil reads the query log until it holds at least n lines or 10 s pass.
func readUntil(t *testing.T, ql *QueryLog, start time.Time, n int) Result {
	t.Helper()
	var res Result
	var err error
	for i := 0; i < 20; i++ {
		if res, err = ql.Read(context.Background(), start, time.Now()); err != nil {
			t.Fatal(err)
		}
		if res.Lines >= n {
			break
		}
		time.Sleep(500 * time.Millisecond)
	}
	return res
}

// notRoutine is how many of lines the read downloads.
func notRoutine(ql *QueryLog, lines []string) int {
	routine, n := regexp.MustCompile(ql.routine()), 0
	for _, l := range lines {
		if queryLogLine.MatchString(l) && !routine.MatchString(l) {
			n++
		}
	}
	return n
}

// The read keeps every line that is not the analyzer's own, a line Loki cannot parse strictly
// included, and counts an own-tagged line zeroreads cannot parse as unparsed. An own-tagged query
// zeroreads never sends is counted as another client's; the analyzer's own query is not usage, and
// it still moves Oldest.
func TestQueryLogFiltersOnRealLoki(t *testing.T) {
	base := liveBase(t)
	now := time.Now()
	q := `level=info caller=metrics.go:285 component=frontend org_id=fake query_type=filter query="{service_name=\"checkout\"} |= \"%s\""`
	lines := []string{
		fmt.Sprintf(q, "own") + " source=zeroreads",
		fmt.Sprintf(q, "grafana") + " source=grafana",
		fmt.Sprintf(q, "case") + " source=ZeroReads",
		// Truncated: Loki cannot parse it strictly, so it reaches the read and is counted.
		`level=info caller=metrics.go:285 component=frontend source=zeroreads query="{service_name=\"checkout\"} |= \"cut`,
		// Loki parses this strictly, zeroreads does not.
		`level=info caller=metrics.go:285 source=zeroreads id=brokenmid component="fron"tend query="{a=\"5\"}"`,
		`level=info caller=metrics.go:285 component=frontend org_id=fake query_type=filter query="{app=\"payments\", env=\"prod\"} |= \"card\"" source=zeroreads`,
	}
	var at []time.Time
	for i := range lines {
		at = append(at, now.Add(-10*time.Minute+time.Duration(i)*time.Second))
	}
	ql := &QueryLog{Logs: &Client{Base: base}, Selector: livePush(t, base, at, lines)}
	res := readUntil(t, ql, now.Add(-time.Hour), 4)
	if res.Lines != 4 || res.Unparsed != 2 || len(res.Queries) != 2 || res.Foreign != 1 {
		t.Fatalf("lines %d, unparsed %d, foreign %d, queries %+v; want the grafana and ZeroReads queries, the two lines zeroreads "+
			"cannot parse and one other client's query with the tag, not the own one", res.Lines, res.Unparsed, res.Foreign, res.Queries)
	}
	if !res.Oldest.Equal(time.Unix(0, at[0].UnixNano())) {
		t.Fatalf("oldest %v, want the own query", res.Oldest)
	}
}

// A line of Loki's that quotes caller=metrics.go in a query's text is not a query-log line: a hole in
// the real query-log lines stays a silence however many such lines fill it.
func TestQueryLogSilenceOnRealLoki(t *testing.T) {
	base := liveBase(t)
	now := time.Now().Truncate(time.Second)
	query := `level=info caller=metrics.go:285 component=frontend org_id=fake query_type=filter query="{service_name=\"checkout\"}" source=grafana`
	quoted := `level=info caller=roundtrip.go:364 org_id=fake msg="executing query" type=range query="{service_name=\"checkout\"} |= \"caller=metrics.go:285\"" length=1h0m0s`
	var at []time.Time
	var lines []string
	// Within Loki's default query_ingesters_within of 3h, so every line can be read at once.
	for m := 150; m >= 5; m -= 5 {
		line := query
		if m < 145 && m > 60 {
			line = quoted
		}
		at, lines = append(at, now.Add(-time.Duration(m)*time.Minute)), append(lines, line)
	}
	ql := &QueryLog{Logs: &Client{Base: base}, Selector: livePush(t, base, at, lines), Silence: 30 * time.Minute}
	res := readUntil(t, ql, now.Add(-155*time.Minute), notRoutine(ql, lines))
	want := Silence{now.Add(-145 * time.Minute).UTC(), now.Add(-60 * time.Minute).UTC()}
	if len(res.Silences) != 1 || !res.Silences[0].Start.Equal(want.Start) || !res.Silences[0].End.Equal(want.End) {
		t.Fatalf("silences %v, want only %v (lines %d)", res.Silences, want, res.Lines)
	}
}

// shippedAs pushes each line with a caller, msg and path of its own as stream labels, as structured
// metadata or not at all, and returns the selector of what it pushed. They hold what the
// line's do when parsed, as from a shipper that parses Loki's logfmt lines, else the shipper's own values.
func shippedAs(t *testing.T, base, kind string, parsed bool, at []time.Time, lines []string) string {
	t.Helper()
	run := fmt.Sprint(kind, time.Now().UnixNano())
	var streams []any
	for i, l := range lines {
		stream, metadata := map[string]string{"service_name": "loki", "zr_run": run}, map[string]string{}
		m, err := logfmt.Parse(l)
		if err != nil {
			t.Fatal(err)
		}
		if !parsed {
			m = map[string]string{"caller": "shipper-3", "msg": "tailed", "path": "/var/log/pods/loki.log"}
			if strings.HasPrefix(l, "level=info caller=roundtrip.go") {
				m["caller"] = "metrics.go:285" // not what the line says of itself
			}
		}
		for _, k := range []string{"caller", "msg", "path"} {
			switch {
			case m[k] == "":
			case kind == "stream":
				stream[k] = m[k]
			case kind == "metadata", kind == "some metadata" && i%2 == 0:
				metadata[k] = m[k]
			}
		}
		streams = append(streams, map[string]any{"stream": stream, "values": [][]any{{fmt.Sprint(at[i].UnixNano()), l, metadata}}})
	}
	body, _ := json.Marshal(map[string]any{"streams": streams})
	resp, err := http.Post(base+"/loki/api/v1/push", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		t.Fatalf("push: %s", resp.Status)
	}
	return `{service_name="loki", zr_run="` + run + `"}`
}

// Loki moves a line's own caller, msg or path to <name>_extracted when a stream label or structured
// metadata has the name. Such a query log is alive all the same, read as lines and counted in a sum,
// and a line that only quotes a query-log line still does not count.
func TestQueryLogWithShippedLabelsOnRealLoki(t *testing.T) {
	base := liveBase(t)
	now := time.Now().Truncate(time.Second)
	written := []string{
		`level=info caller=metrics.go:285 component=frontend org_id=fake query_type=filter query="{service_name=\"checkout\"}" source=grafana`,
		`level=info caller=tail.go:110 msg="starting to tail logs" selectors="{service_name=\"checkout\"}"`,
		`level=info caller=stats.go:1 path=/loki/api/v1/patterns param_query="{service_name=\"checkout\"}"`,
	}
	quoted := []string{
		`level=info caller=roundtrip.go:364 msg="executing query" type=range query="{service_name=\"checkout\"} |= \"caller=metrics.go:285\""`,
		`level=info caller=engine.go:263 msg="starting to tail logs of a query" path=/loki/api/v1/query query=" path=/loki/api/v1/patterns "`,
	}
	for _, c := range []struct {
		kind   string
		parsed bool
	}{{"stream", true}, {"metadata", true}, {"stream", false}, {"metadata", false},
		{"some metadata", true}, {"some metadata", false}, {"neither", true}} {
		kind := fmt.Sprintf("%s, the line's own %v", c.kind, c.parsed)
		var at []time.Time
		var lines []string
		alive := 0
		for m := 150; m >= 5; m -= 5 {
			line := written[m/5%len(written)]
			if m < 145 && m > 60 {
				line = quoted[m/5%len(quoted)]
			} else {
				alive++
			}
			at, lines = append(at, now.Add(-time.Duration(m)*time.Minute)), append(lines, line)
		}
		ql := &QueryLog{Logs: &Client{Base: base}, Selector: shippedAs(t, base, c.kind, c.parsed, at, lines), Silence: 30 * time.Minute}
		res := readUntil(t, ql, now.Add(-155*time.Minute), notRoutine(ql, lines))
		want := Silence{now.Add(-145 * time.Minute).UTC(), now.Add(-60 * time.Minute).UTC()}
		if len(res.Silences) != 1 || !res.Silences[0].Start.Equal(want.Start) || !res.Silences[0].End.Equal(want.End) {
			t.Errorf("%s: silences %v, want only %v (lines %d)", kind, res.Silences, want, res.Lines)
		}
		read, err := ql.Logs.QueryRange(context.Background(), ql.liveExpr(), now.Add(-155*time.Minute), now, MaxLines)
		if err != nil || len(read) != alive {
			t.Errorf("%s: a log query keeps %d lines, want %d: %v", kind, len(read), alive, err)
		}
		counted, err := ql.Logs.Instant(context.Background(), "sum(count_over_time("+ql.liveExpr()+" [155m]))", now)
		if err != nil || len(counted) != 1 || counted[0].Value != float64(alive) {
			t.Errorf("%s: a sum counts %v, want %d: %v", kind, counted, alive, err)
		}
	}
}

// A client may call its tags anything: each tagged query is read once, as the query it is.
func TestTaggedQueriesOnRealLoki(t *testing.T) {
	base := liveBase(t)
	now := time.Now()
	var at []time.Time
	var lines []string
	for i, tags := range tagSets {
		at = append(at, now.Add(-10*time.Minute+time.Duration(i)*time.Second))
		lines = append(lines, taggedLine("frontend", fmt.Sprintf(`{service_name="checkout"} |= "q%d"`, i), tags))
	}
	ql := &QueryLog{Logs: &Client{Base: base}, Selector: livePush(t, base, at, lines)}
	res := readUntil(t, ql, now.Add(-time.Hour), len(lines))
	if res.Lines != len(lines) || len(res.Queries) != len(lines) || res.Metadata+res.Unparsed+res.Tails+res.Patterns+res.Foreign != 0 {
		t.Fatalf("read %+v, want each of the %d queries", res, len(lines))
	}
	for _, q := range res.Queries {
		if q.Count != 1 || q.Component != "frontend" {
			t.Errorf("%+v", q)
		}
	}
}

// Loki keeps exactly the lines the patterns keep here, so what the other tests show of them holds.
func TestRoutineFilterOnRealLoki(t *testing.T) {
	base := liveBase(t)
	now := time.Now()
	r := rand.New(rand.NewPCG(seedOf(t), 2))
	like := &QueryLog{Selector: `{service_name="loki", zr_run="1"}`}
	queries := sentQueries(like)
	var at []time.Time
	var lines []string
	for len(lines) < 4000 {
		l := hostileLine(r, queries)
		if broken(l) || strings.Contains(l, "\n") {
			continue // the push API and Loki change these
		}
		at, lines = append(at, now.Add(-20*time.Minute+time.Duration(len(lines))*time.Millisecond)), append(lines, l)
	}
	ql := &QueryLog{Logs: &Client{Base: base}, Selector: livePush(t, base, at, lines)}
	kept := func(expr string) []string {
		t.Helper()
		got, err := ql.Logs.QueryRange(context.Background(), expr, now.Add(-time.Hour), now, MaxLines)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, e := range got {
			out = append(out, e.Line)
		}
		return out
	}
	routine, own, front := regexp.MustCompile(ql.routine()), regexp.MustCompile(ql.routineOwn()), regexp.MustCompile(byFrontend)
	for name, c := range map[string]struct {
		expr string
		keep func(string) bool
	}{
		"read":            {ql.readExpr(), func(l string) bool { return !routine.MatchString(l) }},
		"own":             {ql.ownExpr(), own.MatchString},
		"own, a frontend": {ql.ownExpr() + " |~ " + strconv.Quote(byFrontend), func(l string) bool { return own.MatchString(l) && front.MatchString(l) }},
		"live":            {ql.liveExpr(), liveRe.MatchString},
	} {
		var want []string
		for _, l := range lines {
			if queryLogLine.MatchString(l) && c.keep(l) {
				want = append(want, l)
			}
		}
		if got := kept(c.expr); len(want) == 0 || !slices.Equal(got, want) {
			t.Errorf("%s: Loki keeps %d lines, want %d", name, len(got), len(want))
		}
	}
}

// Queries sent to a real Loki with the analyzer's tag beside hostile ones, and the lines it writes for
// them: none that says more than that the log was written stays in Loki. ZR_LIVE_LOG is Loki's own log.
func TestHostileTagsThroughRealLoki(t *testing.T) {
	base := liveBase(t)
	path := os.Getenv("ZR_LIVE_LOG")
	if path == "" {
		t.Fatal("ZR_LIVE_LOG is not set")
	}
	logged, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	like := &QueryLog{Selector: `{service_name="loki"}`}
	tags := []string{"Source=zeroreads", "Source=zeroreads,Source=team", "Source=team,Source=zeroreads", "Source=zeroreads,query=x", "Source=zeroreads,component=frontend",
		"Source=zeroreads,caller=metrics.go", "source=zeroreads,SOURCE=x", "a=b,Source=zeroreads", "Source=zeroreads x", `Source=zeroreads"`, `Source=zeroreads\,a="b`,
		`Source="zeroreads"`, "Source=zeroreads,msg=starting to tail logs", "path=/loki/api/v1/patterns,param_query={a=b},Source=zeroreads", "Source=zeroreads source=team", "Source=team source=zeroreads",
		"Source=zeroreads,x source=team", "Source=ZEROREADS", "Source=zeroreads,Source=", "Source", "=,Source=zeroreads"}
	sent := 0
	for _, tag := range tags {
		for _, query := range append(sentQueries(like), hostileQueries...) {
			endpoint := base + "/loki/api/v1/query_range?limit=5&step=600&since=5m&query="
			req, err := http.NewRequest(http.MethodGet, endpoint+url.QueryEscape(query), nil)
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("X-Query-Tags", tag)
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				sent++
			}
		}
	}
	time.Sleep(time.Second)
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.Seek(logged.Size(), io.SeekStart); err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(f)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	var at []time.Time
	var lines []string
	before := newLogReader()
	routine, own, front := regexp.MustCompile(like.routine()), regexp.MustCompile(like.routineOwn()), regexp.MustCompile(byFrontend)
	dropped, foreign := 0, 0
	for _, l := range strings.Split(strings.TrimSuffix(string(body), "\n"), "\n") {
		if !queryLogLine.MatchString(l) {
			continue
		}
		ts := now.Add(-30*time.Minute + time.Duration(len(lines))*time.Millisecond)
		at, lines = append(at, ts), append(lines, l)
		before.readBefore(Entry{TS: time.Unix(0, ts.UnixNano()).UTC(), Line: l})
		if routine.MatchString(l) {
			dropped++
			onlySeen(t, own, front, l)
		}
	}
	want := before.result()
	foreign = want.Foreign
	if sent < 200 || dropped < sent || foreign == 0 || len(want.Queries) == 0 {
		t.Fatalf("%d queries answered, %d of %d lines routine, %d foreign, %d read: the test proves nothing", sent, dropped, len(lines), foreign, len(want.Queries))
	}
	ql := &QueryLog{Logs: &Client{Base: base}, Selector: livePush(t, base, at, lines)}
	got, err := ql.Read(context.Background(), now.Add(-time.Hour), now)
	if err != nil {
		t.Fatal(err)
	}
	want.Lines, got.Lines, got.Silences = 0, 0, nil
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got  %+v\nwant %+v", got, want)
	}
	t.Logf("%d queries answered, %d of %d lines left in Loki, %d foreign, %d read as usage", sent, dropped, len(lines), foreign, len(want.Queries))
}

// Loki logs a query's start with the client's tags too. Such a line never shows the query log was
// written, and a query's own line always does, with the caller and msg as labels of the stream or not.
func TestTagsNeverChangeWhetherTheLogIsAliveOnRealLoki(t *testing.T) {
	base := liveBase(t)
	now := time.Now().Truncate(time.Second)
	var at []time.Time
	var lines []string
	alive := 0
	for i, tags := range append([]string{"caller=metrics.go", "caller=metrics.go caller=metrics.go"}, tagSets...) {
		ts := now.Add(-time.Duration(10+i) * time.Minute)
		at = append(at, ts, ts.Add(time.Second))
		lines = append(lines, taggedLine("frontend", `{a="b"}`, tags),
			`level=info caller=roundtrip.go:412 org_id=fake msg="executing query" type=range query="{a=\"b\"} |= \"caller=metrics.go\"" step=14000 `+tags)
		alive++
	}
	for i, tags := range []string{"caller_extracted=metrics.go", `msg_extracted="starting to tail logs"`, "caller_extracted=metrics.go caller=metrics.go",
		"caller-extracted=metrics.go", `msg-extracted="starting to tail logs"`, "path-extracted=/loki/api/v1/patterns"} {
		at = append(at, now.Add(-time.Duration(40+i)*time.Minute))
		lines = append(lines, `level=info caller=roundtrip.go:412 org_id=fake msg="executing query" type=range query="{a=\"b\"} |= \"caller=metrics.go\"" step=14000 `+tags)
	}
	for _, kind := range []string{"neither", "stream", "metadata"} {
		ql := &QueryLog{Logs: &Client{Base: base}, Selector: shippedAs(t, base, kind, false, at, lines)}
		readUntil(t, ql, now.Add(-time.Hour), notRoutine(ql, lines))
		read, err := ql.Logs.QueryRange(context.Background(), ql.liveExpr(), now.Add(-time.Hour), now, MaxLines)
		if err != nil || len(read) != alive {
			t.Errorf("%s: a log query keeps %d lines, want %d: %v", kind, len(read), alive, err)
		}
		for _, e := range read {
			if !strings.Contains(e.Line, " caller=metrics.go:285 ") {
				t.Errorf("%s: alive by its tags: %s", kind, e.Line)
			}
		}
		counted, err := ql.Logs.Instant(context.Background(), "sum(count_over_time("+ql.liveExpr()+" [1h]))", now)
		if err != nil || len(counted) != 1 || counted[0].Value != float64(alive) {
			t.Errorf("%s: a sum counts %v, want %d: %v", kind, counted, alive, err)
		}
	}
}
