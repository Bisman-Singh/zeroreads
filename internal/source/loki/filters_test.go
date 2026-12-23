package loki

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Bisman-Singh/zeroreads/internal/logfmt"
)

// The filters the query log is read through, written out here so that a change to any of them is a
// query the fakes below refuse.
const (
	pinnedLines = ` |~ "caller=metrics[.]go|starting to tail log[s]|path=/loki/api/v1/pattern[s] "`
	pinnedLive  = `^[ \t]*(?:(?:[^ \t"=c\x{212a}]|c[^ \t"a\x{212a}])[^ \t"\x{212a}]*(?:"(?:[^"\\\x{212a}]|\\.)*")?[ \t]+)*caller=(?:metrics[.]go|[^ \t"\x{212a}]*(?:"(?:[^"\\\x{212a}]|\\.)*")?[ \t]+(?:(?:[^ \t"=cmp\x{212a}]|c[^ \t"a\x{212a}]|m[^ \t"s\x{212a}]|p[^ \t"a\x{212a}])[^ \t"\x{212a}]*(?:"(?:[^"\\\x{212a}]|\\.)*")?[ \t]+)*(?:msg="starting to tail log[s]"|(?:msg=[^ \t"\x{212a}]*(?:"(?:[^"\\\x{212a}]|\\.)*")?[ \t]+(?:(?:[^ \t"=cmp\x{212a}]|c[^ \t"a\x{212a}]|m[^ \t"s\x{212a}]|p[^ \t"a\x{212a}])[^ \t"\x{212a}]*(?:"(?:[^"\\\x{212a}]|\\.)*")?[ \t]+)*)?path=/loki/api/v1/patterns)(?:[ \t]|$))`
)

// The patterns of the routine lines for a selector of one label, written out for the same reason. A
// change to one must be looked at for lines it would hide.
const (
	pinnedRoutine    = `^(?:(?:[^ "=cmpqs]|s[^ "o])[!#-~µ]* )*caller=(?:metrics\.go[!#-~µ]* (?:(?:[^ "=qs]|s[^ "o])[!#-~µ]* )*query="(?:{[A-Za-z]\w*=\\"[^"\\\n\x{212a}\x{fffd}]+\\"}(?: |(?:![=~]|\|(?:[=~]| (?:json z\w+=|z\w+[=!]~|__error__=))) ?(?:\\"[^"\\\n\x{212a}\x{fffd}]*\\(?:\\(?:[nrt]|\\["\\])[^"\\\n\x{212a}\x{fffd}]*\\)*"|\x60[^"\\\n\x60\x{212a}\x{fffd}]*(?:\\["\\nt][^"\\\n\x60\x{212a}\x{fffd}]*)*\x60))*|sum(?: (?:by \([A-Za-z_]\w*(?:, ?[A-Za-z_]\w*)*\) ?)?)?\((?:count|bytes)_over_time\({[A-Za-z]\w*=\\"[^"\\\n\x{212a}\x{fffd}]+\\"}(?: |(?:![=~]|\|(?:[=~]| (?:json z\w+=|z\w+[=!]~|__error__=))) ?(?:\\"[^"\\\n\x{212a}\x{fffd}]*\\(?:\\(?:[nrt]|\\["\\])[^"\\\n\x{212a}\x{fffd}]*\\)*"|\x60[^"\\\n\x60\x{212a}\x{fffd}]*(?:\\["\\nt][^"\\\n\x60\x{212a}\x{fffd}]*)*\x60))*\[\w+\](?: offset (?:\d[\d.]*(?:h|ms?|s))+)?\)\)|count\(sum by \([A-Za-z_]\w*(?:, ?[A-Za-z_]\w*)*\) ?\((?:count|bytes)_over_time\({[A-Za-z]\w*=\\"[^"\\\n\x{212a}\x{fffd}]+\\"}(?: |(?:![=~]|\|(?:[=~]| (?:json z\w+=|z\w+[=!]~|__error__=))) ?(?:\\"[^"\\\n\x{212a}\x{fffd}]*\\(?:\\(?:[nrt]|\\["\\])[^"\\\n\x{212a}\x{fffd}]*\\)*"|\x60[^"\\\n\x60\x{212a}\x{fffd}]*(?:\\["\\nt][^"\\\n\x60\x{212a}\x{fffd}]*)*\x60))*\[\w+\](?: offset (?:\d[\d.]*(?:h|ms?|s))+)?\)\)\))(?:#[0-9a-f]+)?" (?:[^ "=s][!#-~µ]* )*s(?:[^ "o][!#-~µ]* (?:[^ "=s][!#-~µ]* )*s)*ource=zeroreads(?: (?:[^ "=s]|s[^ "o])[!#-~µ]*)*$|(?:engine|roundtrip|handler)\.go[!#-~µ]* (?:[^ "=mp][!#-~µ]* )*msg="(?:executing query"|query stats" component=[\w-]+ method=\w+ path=/loki/api/v1/q\w*)(?: (?:[^ "=p]|p(?:[^ "=a]|a[^ "=t]))[!#-<>-~µ]*(?:=(?:"(?:[^"\\\n\x{212a}]|\\["\\nrt])*"|[!#-~µ]*))?)*$)`
	pinnedOwn        = `^(?:(?:[^ "=cmpqs]|s[^ "o])[!#-~µ]* )*caller=metrics\.go[!#-~µ]* (?:(?:[^ "=qs]|s[^ "o])[!#-~µ]* )*query="(?:{[A-Za-z]\w*=\\"[^"\\\n\x{212a}\x{fffd}]+\\"}(?: |(?:![=~]|\|(?:[=~]| (?:json z\w+=|z\w+[=!]~|__error__=))) ?(?:\\"[^"\\\n\x{212a}\x{fffd}]*\\(?:\\(?:[nrt]|\\["\\])[^"\\\n\x{212a}\x{fffd}]*\\)*"|\x60[^"\\\n\x60\x{212a}\x{fffd}]*(?:\\["\\nt][^"\\\n\x60\x{212a}\x{fffd}]*)*\x60))*|sum(?: (?:by \([A-Za-z_]\w*(?:, ?[A-Za-z_]\w*)*\) ?)?)?\((?:count|bytes)_over_time\({[A-Za-z]\w*=\\"[^"\\\n\x{212a}\x{fffd}]+\\"}(?: |(?:![=~]|\|(?:[=~]| (?:json z\w+=|z\w+[=!]~|__error__=))) ?(?:\\"[^"\\\n\x{212a}\x{fffd}]*\\(?:\\(?:[nrt]|\\["\\])[^"\\\n\x{212a}\x{fffd}]*\\)*"|\x60[^"\\\n\x60\x{212a}\x{fffd}]*(?:\\["\\nt][^"\\\n\x60\x{212a}\x{fffd}]*)*\x60))*\[\w+\](?: offset (?:\d[\d.]*(?:h|ms?|s))+)?\)\)|count\(sum by \([A-Za-z_]\w*(?:, ?[A-Za-z_]\w*)*\) ?\((?:count|bytes)_over_time\({[A-Za-z]\w*=\\"[^"\\\n\x{212a}\x{fffd}]+\\"}(?: |(?:![=~]|\|(?:[=~]| (?:json z\w+=|z\w+[=!]~|__error__=))) ?(?:\\"[^"\\\n\x{212a}\x{fffd}]*\\(?:\\(?:[nrt]|\\["\\])[^"\\\n\x{212a}\x{fffd}]*\\)*"|\x60[^"\\\n\x60\x{212a}\x{fffd}]*(?:\\["\\nt][^"\\\n\x60\x{212a}\x{fffd}]*)*\x60))*\[\w+\](?: offset (?:\d[\d.]*(?:h|ms?|s))+)?\)\)\))(?:#[0-9a-f]+)?" (?:[^ "=s][!#-~µ]* )*s(?:[^ "o][!#-~µ]* (?:[^ "=s][!#-~µ]* )*s)*ource=zeroreads(?: (?:[^ "=s]|s[^ "o])[!#-~µ]*)*$`
	pinnedByFrontend = `^(?:(?:[^ "=cmpqs]|s[^ "o])[!#-~µ]* )*caller=[!#-~µ]* (?:(?:[^ "=c]|c[^ "=o]|co[^ "=m])[!#-~µ]* )*component=frontend `
)

var (
	queryLogLine  = regexp.MustCompile(`caller=metrics\.go|starting to tail logs|path=/loki/api/v1/patterns `)
	metricsCaller = regexp.MustCompile(`\A(?s:metrics\.go.*)\z`)
	routineRe     = regexp.MustCompile(pinnedRoutine)
	routineOwnRe  = regexp.MustCompile(pinnedOwn)
	byFrontendRe  = regexp.MustCompile(pinnedByFrontend)
	liveRe        = regexp.MustCompile(pinnedLive)
	countOf       = regexp.MustCompile(`\Asum\(count_over_time\((.*) \[[0-9]+m?s\]\)\)\z`)
	cacheMiss     = regexp.MustCompile(`#[0-9a-f]{16}\z`) // what uncached adds
)

// unquoted is the pattern of a line filter.
func unquoted(filter string) string {
	v, err := strconv.Unquote(strings.TrimPrefix(filter, " |~ "))
	if err != nil {
		panic(err)
	}
	return v
}

// fields parses a line as logfmt --strict does for these fakes. zeroreads' parser refuses a little
// more than Loki does; the live test runs the real filters.
func fields(line string) (map[string]string, bool) {
	m, err := logfmt.Parse(line)
	return m, err == nil
}

// filters are what each pinned filter keeps, written as Go. own and notOwn are how a line's tag decides:
// they split every line in two, and the analyzer's own queries are among the first.
var filters = map[string]func(string) bool{
	"evidence": func(string) bool { return true },
	"notOwn": func(l string) bool {
		m, ok := fields(l)
		return !ok || m["msg"] == "starting to tail logs" || m["path"] == "/loki/api/v1/patterns" ||
			!metricsCaller.MatchString(m["caller"]) || m["source"] != "zeroreads"
	},
	"own": func(l string) bool {
		m, ok := fields(l)
		return ok && m["msg"] != "starting to tail logs" && m["path"] != "/loki/api/v1/patterns" &&
			metricsCaller.MatchString(m["caller"]) && m["source"] == "zeroreads"
	},
	"live":           liveRe.MatchString,
	"read":           func(l string) bool { return !routineRe.MatchString(l) },
	"routine":        routineOwnRe.MatchString,
	"routine, front": func(l string) bool { return routineOwnRe.MatchString(l) && byFrontendRe.MatchString(l) },
}

// filterOf names the pinned filter of a query-log expression on selector sel.
func filterOf(sel, expr string) (string, bool) {
	rest, ok := strings.CutPrefix(expr, sel+pinnedLines)
	if !ok {
		return "", false
	}
	for name, f := range map[string]string{"evidence": "", "live": " |~ `" + pinnedLive + "`", "read": " !~ `" + pinnedRoutine + "`",
		"routine": " |~ `" + pinnedOwn + "`", "routine, front": " |~ `" + pinnedOwn + "` |~ `" + pinnedByFrontend + "`"} {
		if rest == f {
			return name, true
		}
	}
	return "", false
}

// asked is what a queryLogFake served: lines by filter, in pages and in one-line reads.
type asked struct {
	mu             sync.Mutex
	paged, singles map[string]int
}

func (a *asked) add(filter string, limit, n int) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if limit == 1 {
		a.singles[filter] += n
	} else {
		a.paged[filter] += n
	}
}

// queryLogFake is a Loki whose query log on selector sel holds lines. It reads the filter from the
// query it is asked, keeps the lines Loki would, and fails the test on any query it does not know.
func queryLogFake(t *testing.T, sel string, lines []fakeLine) (*httptest.Server, *asked) {
	t.Helper()
	a := &asked{paged: map[string]int{}, singles: map[string]int{}}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		expr := cacheMiss.ReplaceAllString(q.Get("query"), "")
		if m := countOf.FindStringSubmatch(expr); m != nil {
			expr = m[1]
		}
		name, ok := filterOf(sel, expr)
		if !ok {
			t.Errorf("unexpected query %q", q.Get("query"))
			http.Error(w, "parse error", http.StatusBadRequest)
			return
		}
		var kept []fakeLine
		for _, l := range lines {
			if queryLogLine.MatchString(l.line) && filters[name](l.line) {
				kept = append(kept, l)
			}
		}
		rec := httptest.NewRecorder()
		fakeLokiHandler(t, kept, new(int))(rec, r)
		if q.Get("step") == "" {
			var body struct {
				Data struct {
					Result []struct{ Values [][2]string } `json:"result"`
				} `json:"data"`
			}
			_ = json.Unmarshal(rec.Body.Bytes(), &body)
			n := 0
			for _, s := range body.Data.Result {
				n += len(s.Values)
			}
			limit, _ := strconv.Atoi(q.Get("limit"))
			a.add(name, limit, n)
		}
		w.WriteHeader(rec.Code)
		_, _ = w.Write(rec.Body.Bytes())
	}))
	t.Cleanup(srv.Close)
	return srv, a
}

// The fake keeps what the filters keep: the pinned copies are the read's.
func TestPinnedFiltersAreTheReads(t *testing.T) {
	q := &QueryLog{Selector: `{s="loki"}`}
	for name, expr := range map[string]string{"evidence": q.EvidenceExpr(), "live": q.liveExpr(),
		"read": q.readExpr(), "routine": q.ownExpr(), "routine, front": q.ownExpr() + matching(byFrontend)} {
		if got, ok := filterOf(q.Selector, expr); !ok || got != name {
			t.Fatalf("%s: %q is not the pinned filter", name, expr)
		}
	}
}

// Loki writes several lines about every query that quote it. None of them may pass the query log's
// filter for quoting the filter: they would be most of what the read has to look through.
func TestQuotedReadsAreNotQueryLogLines(t *testing.T) {
	keeps := regexp.MustCompile(queryLogPattern)
	for _, sel := range []string{`{s="loki"}`, `{namespace="logging", container=~"loki.*"}`} {
		q := &QueryLog{Selector: sel}
		for _, expr := range []string{q.EvidenceExpr(), q.liveExpr(), q.readExpr(), q.ownExpr(), q.ownExpr() + matching(byFrontend)} {
			for _, l := range []string{expr, strconv.Quote(expr), strconv.Quote(strconv.Quote(expr))} {
				if keeps.MatchString("level=info caller=engine.go:263 component=querier msg=\"executing query\" query=" + l + " type=range") {
					t.Errorf("kept for quoting %s", l)
				}
			}
		}
	}
}

// ownQuery is a frontend query line tagged as the analyzer's.
func ownQuery(component, query string) string {
	return `level=info caller=metrics.go:285 component=` + component + ` org_id=fake latency=fast query=` + strconv.Quote(query) + ` query_type=filter source=zeroreads`
}

// A query tagged as the analyzer's that selects streams it never queries was sent by another client
// with its tag: it is counted, so the hidden reads do not go unseen. The analyzer selects one service
// by one label, or the query log by its line filter. The label and the query-log selector may be ones
// configured earlier. With a frontend, its lines are the ones checked.
func TestQueryLogCountsOwnTagsOnOtherQueries(t *testing.T) {
	base := time.Now().Add(-time.Hour).UnixNano()
	queries := []struct {
		query   string
		foreign bool
	}{
		{`{service_name="checkout"}`, false},
		{`{service_name="checkout"} |~ "\\Aheartbeat ok\\z"`, false},
		{`count(sum by (service_name) (count_over_time({service_name="checkout"} !~ "x" | json zeroreads_f0="msg" | zeroreads_f0!~"y" | __error__="" [5h])))`, false},
		{`sum(bytes_over_time({service_name="checkout"} |~ "a" [1h])) + sum(count_over_time({service_name="auth"} [1h]))`, false},
		{`{s="loki"} |= "zeroreads_probe_x"`, false},
		{`{zeroreads_probe="zeroreads_probe_0123"}`, false},
		{`vector(1)`, false},
		{`{app="payments"} |= "card"`, false},
		{`{service_name="checkout", __tenant_id__="a"}`, false},
		{`{service_name="loki", container="loki"} |~ "caller=metrics\\.go|starting to tail logs|path=/loki/api/v1/patterns " | logfmt --strict | __error__=""`, false},
		{`{service_name="loki", container="loki"} |~ "caller=metrics[.]go|starting to tail log[s]|path=/loki/api/v1/pattern[s] " !~ "x"`, false},
		{`{service_name="loki", container="loki"} |~ "caller=metrics[.]go|starting to tail log[s]"`, true},
		{`{service_name="loki", container="loki"} |= "zeroreads_probe_0a"`, false},
		{`{service_name="loki", container="loki"} |= "caller=metrics.go"`, true},
		{`{service_name="loki", container="loki"} !~ "caller=metrics\\.go|starting to tail logs|path=/loki/api/v1/patterns "`, true},
		{`{service_name="loki", container="loki"} |= "x" or "zeroreads_probe_0a"`, true},
		{`{__tenant_id__="a"}`, true},
		{`{app="payments", env="prod"} |= "card"`, true},
		{`{service_name!="checkout"}`, true},
		{`{service_name="checkout", level="error"}`, true},
		{`{service_name=~"checkout|auth"}`, true},
		{`sum(count_over_time({service_name="checkout"} [1h])) / sum(count_over_time({namespace="prod"} [1h]))`, false},
		{`sum(count_over_time({service_name="checkout"} [1h])) / sum(count_over_time({namespace="prod", app="a"} [1h]))`, true},
		{`{service_name="checkout"`, true},
	}
	var lines []fakeLine
	want := 0
	for i, q := range queries {
		lines = append(lines, fakeLine{"loki", base + int64(i), ownQuery("frontend", q.query)})
		if q.foreign {
			want++
		}
	}
	// A querier leg of a query the frontend logged is not checked twice.
	lines = append(lines, fakeLine{"loki", base + 100, ownQuery("querier", `{app="payments", env="prod"} |= "card"`)})
	srv, _ := queryLogFake(t, `{s="loki"}`, lines)
	read := func() Result {
		t.Helper()
		res, err := (&QueryLog{Logs: &Client{Base: srv.URL}, Selector: `{s="loki"}`}).Read(context.Background(), time.Unix(0, base-1), time.Now())
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	if res := read(); res.Foreign != want || len(res.Queries) != 0 || res.Lines != 0 || !res.Oldest.Equal(time.Unix(0, base)) {
		t.Fatalf("foreign %d, want %d; queries %v, lines %d, oldest %v", res.Foreign, want, res.Queries, res.Lines, res.Oldest)
	}
	// Without a frontend the querier logs each query as it was sent.
	srv, _ = queryLogFake(t, `{s="loki"}`, []fakeLine{{"loki", base, ownQuery("querier", `{app="payments", env="prod"}`)}, {"loki", base + 1, ownQuery("querier", `{service_name="checkout"}`)}})
	if res := read(); res.Foreign != 1 {
		t.Fatalf("querier only: foreign %d, want 1", res.Foreign)
	}
}

// Every read of the query log is recognised as the analyzer's own, whatever selector it is sent with.
func TestQueryLogReadsAreOwn(t *testing.T) {
	q := &QueryLog{Selector: `{namespace="logging", container=~"loki.*"}`}
	for _, expr := range []string{q.EvidenceExpr(), q.liveExpr(), q.readExpr(), q.ownExpr(), q.ownExpr() + matching(byFrontend)} {
		for _, sent := range []string{expr, "sum(count_over_time(" + expr + " [10800s]))"} {
			if !sends(sent) {
				t.Errorf("%s counts as another client's", sent)
			}
		}
	}
}

// Every query 0.1.2 sent is recognised, whatever label and query-log selector it was configured with:
// a query log holds a month of them after an upgrade.
func TestQueriesOfTheLastReleaseAreOwn(t *testing.T) {
	const svc = `{app="checkout"}`
	for name, q := range map[string]string{
		"sample":             svc,
		"lines":              svc + " |~ `\\Aheartbeat ok\\z`",
		"field lines":        svc + ` | json zeroreads_field="msg" | zeroreads_field=~` + "`ok`",
		"line count":         "sum(count_over_time(" + svc + " |~ `ok` [86400s]))",
		"byte count":         "sum(bytes_over_time(" + svc + " |~ `ok` [86400s]))",
		"field count":        "sum(count_over_time(" + svc + ` | json zeroreads_field="msg" | zeroreads_field=~` + "`ok` [86400s]))",
		"streams":            "count(sum by (app, pod) (count_over_time(" + svc + " [86400s])))",
		"streams without":    "count(sum by (app, pod) (count_over_time(" + svc + " !~ `ok` !~ `done` [86400s])))",
		"streams, fields":    "count(sum by (app) (count_over_time(" + svc + ` | json zeroreads_f0="msg" | zeroreads_f0!~` + "`ok`" + ` | __error__="" [86400s])))`,
		"drift":              "sum(count_over_time(" + svc + " |~ `ok.*` !~ `ok` [86400s]))",
		"drift lines":        svc + " |~ `ok.*` !~ `ok`",
		"drift, field":       "sum(count_over_time(" + svc + ` | json zeroreads_field="msg" | zeroreads_field=~` + "`ok.*` | zeroreads_field!~`ok` [86400s]))",
		"drift lines, field": svc + ` | json zeroreads_field="msg" | zeroreads_field=~` + "`ok.*` | zeroreads_field!~`ok`",
		"rollup records":     "sum(sum_over_time(" + svc + " |= `zeroreads_rollup` " + `| zeroreads_rule="r-0123" | unwrap zeroreads_dedup_count [3600s]))`,
		"query log":          `{namespace="logging", container=~"loki.*"} |~ "caller=metrics\\.go|starting to tail logs|path=/loki/api/v1/patterns "`,
		"query log, 0.1.3":   `{namespace="logging", container=~"loki.*"} |~ "caller=metrics[.]go|starting to tail log[s]|path=/loki/api/v1/pattern[s] "`,
		"query-log marker":   `{namespace="logging", container=~"loki.*"} |= "zeroreads_probe_0123456789abcdef"`,
	} {
		if !sends(q) {
			t.Errorf("%s: %s counts as another client's", name, q)
		}
	}
}

// A line Loki parses as one of the analyzer's own but zeroreads cannot parse cannot be told apart, so
// it is counted as unparsed.
func TestOwnLineZeroreadsCannotParseIsUnparsed(t *testing.T) {
	r := &logReader{byComponent: map[string]executions{}, other: executions{}, foreign: map[string]int{}}
	at := time.Unix(0, 1000)
	_ = r.line(Entry{TS: at, Line: `level=info caller=metrics.go:285 source=zeroreads component="fron"tend query="{a=\"5\"}"`})
	if r.res.Unparsed != 1 || r.res.Lines != 1 || !r.res.Oldest.IsZero() {
		t.Fatalf("unparsed %d, lines %d, oldest %v", r.res.Unparsed, r.res.Lines, r.res.Oldest)
	}
}

// Only a query, a tail or a pattern request moves Oldest: no empty query and no other caller's line does,
// even when one is tagged, whether the line is read or left in Loki.
func TestOnlyQueryLinesMoveOldest(t *testing.T) {
	base := time.Now().Add(-time.Hour).UnixNano()
	lines := []fakeLine{
		{"loki", base, `level=info caller=metrics.go:285 component=frontend query_type=labels query="" source=zeroreads note="caller=metrics.go"`},
		{"loki", base + 1, `level=info caller=roundtrip.go:364 org_id=fake msg="executing query" query="{service_name=\"checkout\"} |= \"caller=metrics.go\"" source=zeroreads`},
		{"loki", base + 2, `level=info caller=roundtrip.go:364 org_id=fake msg="executed" query="{service_name=\"checkout\"} |= \"caller=metrics.go\"" source=zeroreads`},
		{"loki", base + 500, ownQuery("frontend", `{service_name="checkout"}`)},
		{"loki", base + 600, ownQuery("frontend", `{service_name="checkout"}`)},
	}
	srv, _ := queryLogFake(t, `{s="loki"}`, lines)
	res, err := (&QueryLog{Logs: &Client{Base: srv.URL}, Selector: `{s="loki"}`}).Read(context.Background(), time.Unix(0, base-1), time.Now())
	if err != nil || !res.Oldest.Equal(time.Unix(0, base+500)) {
		t.Fatalf("oldest %v, want the own query line at %v: %v", res.Oldest, time.Unix(0, base+500), err)
	}
}

// A marker query that never shows up names what to check: Loki's log level and the selector.
func TestProveLiveSaysWhatToCheck(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"status":"success","data":{"resultType":"streams","result":[]}}`))
	}))
	defer srv.Close()
	err := (&QueryLog{Logs: &Client{Base: srv.URL}, Selector: `{s="loki"}`}).ProveLive(context.Background(), &Client{Base: srv.URL}, time.Millisecond)
	if err == nil || !strings.Contains(err.Error(), "check that its log level is info or debug and that {s=\"loki\"} selects the logs of its query frontend and queriers") ||
		strings.Contains(err.Error(), "log_queries_longer_than") {
		t.Fatalf("%v", err)
	}
}
