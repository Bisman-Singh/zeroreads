package loki

import (
	"cmp"
	"context"
	"fmt"
	"math/rand/v2"
	"os"
	"reflect"
	"regexp"
	"regexp/syntax"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode"
	"unicode/utf8"
)

// lokiLine is a query line with every key Loki 3.7.8 writes, tags where it writes a client's.
func lokiLine(component, query, tags string) string {
	return `level=info ts=2026-12-22T17:18:20.97926Z caller=metrics.go:285 component=` + component + ` org_id=fake latency=fast query=` + strconv.Quote(query) +
		` query_hash=881736781 query_type=filter range_type=range length=18m15.925249s start_delta=696h18m20.979241s step=5m45s duration=2.838715ms status=200 limit=500` +
		` splits=0 shards=1 queue_time=132.524µs index_bloom_filter_ratio=0.00 index_chunk_refs_lookup_time=0s` + strings.TrimRight(" "+tags, " ") +
		` disable_pipeline_wrappers=false has_labelfilter_before_parser=false approx_result_size=1.5kB`
}

// announced are the lines Loki writes about a query beside its query line.
func announced(query, tags string) []string {
	q := strconv.Quote(query)
	tags = strings.TrimRight(" "+tags, " ")
	return []string{
		`level=info ts=2026-12-22T17:18:20.976341Z caller=engine.go:274 component=querier org_id=fake msg="executing query" query=` + q + ` query_hash=881736781 type=range length=18m15.925249s step=5m45s` + tags,
		`level=info ts=2026-12-22T17:18:20.967187Z caller=roundtrip.go:412 org_id=fake msg="executing query" type=range query=` + q + ` start=2026-11-22T22:46:44+05:30 end=2026-11-23T17:18:15.925249Z length=24h0m0s step=345000 query_hash=2244946475` + tags,
		`level=info ts=2026-12-22T17:21:03.409366Z caller=handler.go:219 org_id=fake msg="query stats" component=query-frontend method=GET path=/loki/api/v1/query_range response_time=222.7ms fetched_chunks_bytes=0 param_query=` + q + ` param_time=1797960063186277000`,
	}
}

// sentQueries are queries the analyzer sends, as the frontend logs them and as queriers do.
func sentQueries(q *QueryLog) []string {
	const svc = `{service_name="checkout"}`
	out := []string{
		svc,
		svc + " |~ `\\Aheartbeat ok\\z`",
		svc + ` |~ "\\A\\{\"level\": \"info\", \"msg\": \"stock é\\s\\S+\\z"`,
		svc + ` | json zeroreads_field="msg" | zeroreads_field=~` + "`ok`",
		svc + " |~ `ok.*` !~ `ok`",
		svc + ` | json zeroreads_field="msg" | zeroreads_field=~` + "`ok.*` | zeroreads_field!~`ok`",
		"sum(count_over_time(" + svc + " [3600s]))",
		"sum(bytes_over_time(" + svc + " |~ `two\nlines` [86400s]))",
		"sum(count_over_time(" + svc + ` |~ "ok"[1h] offset 23h0m0s))`,
		"sum by (level, severity, _l) (count_over_time(" + svc + " |~ `ok` [86400s]))",
		"sum by (level,severity,_l)(count_over_time(" + svc + ` |~ "ok"[1h] offset 1h30m2.5s))`,
		"count(sum by (app, pod) (count_over_time(" + svc + " !~ `ok` !~ `done` [86400s])))",
		"count(sum by (app) (count_over_time(" + svc + ` | json zeroreads_f0="msg" | zeroreads_f0!~` + "`ok`" + ` | __error__="" [86400s])))`,
		`{zeroreads_probe="zeroreads_probe_0123456789abcdef"}`,
	}
	out = append(out, q.EvidenceExpr(), q.liveExpr(), q.readExpr(), q.ownExpr(), q.ownExpr()+matching(byFrontend))
	out = append(out, q.Selector+` |~ "caller=metrics\\.go|starting to tail logs|path=/loki/api/v1/patterns "`) // up to 0.1.2
	out = append(out, "sum(count_over_time("+q.liveExpr()+" [10800s]))", q.Selector+` |= "zeroreads_probe_0123456789abcdef"`)
	for _, query := range out {
		out = append(out, uncached(query))
	}
	return out
}

// Whatever the selector of the query log, every line zeroreads' own queries leave behind stays in Loki.
func TestOwnQueriesAreRoutine(t *testing.T) {
	for _, sel := range []string{`{service_name="loki"}`, `{namespace="logging", container=~"loki.*"}`, `{container=~"loki-\\d+"}`, `{ job = "a",container!="b" }`, `{_l="a"}`} {
		q := &QueryLog{Selector: sel}
		routine, own := regexp.MustCompile(q.routine()), regexp.MustCompile(q.routineOwn())
		for _, query := range sentQueries(q) {
			for _, component := range []string{"frontend", "querier"} {
				if l := lokiLine(component, query, "source=zeroreads"); !routine.MatchString(l) || !own.MatchString(l) || regexp.MustCompile(byFrontend).MatchString(l) != (component == "frontend") {
					t.Errorf("%s: read: %s", sel, l)
				}
			}
			for _, l := range announced(query, "source=zeroreads") {
				if !routine.MatchString(l) || own.MatchString(l) {
					t.Errorf("%s: read, or taken for a query: %s", sel, l)
				}
			}
		}
	}
}

// Go's regexp reads a line several times faster when it never has two ways to go on.
func TestRoutineIsOnePass(t *testing.T) {
	for _, sel := range []string{`{service_name="loki"}`, `{namespace="logging", container=~"loki.*"}`} {
		for _, p := range []string{(&QueryLog{Selector: sel}).routine(), (&QueryLog{Selector: sel}).routineOwn()} {
			if reflect.ValueOf(regexp.MustCompile(p)).Elem().FieldByName("onepass").IsNil() {
				t.Errorf("%s: more than one pass: %s", sel, p)
			}
		}
	}
}

// scanned is how many characters Go's regexp looks at to write out the classes of a pattern: up to the
// first that has another case outside its class.
func scanned(re *syntax.Regexp) int {
	n := 0
	for _, sub := range re.Sub {
		n += scanned(sub)
	}
	if re.Op != syntax.OpCharClass {
		return n
	}
	in := func(r rune) bool {
		for i := 0; i < len(re.Rune); i += 2 {
			if re.Rune[i] <= r && r <= re.Rune[i+1] {
				return true
			}
		}
		return false
	}
	for i := 0; i < len(re.Rune); i += 2 {
		for r := max(re.Rune[i], 'A'); r <= min(re.Rune[i+1], 0x1e943); r++ {
			n++
			for f := unicode.SimpleFold(r); f != r; f = unicode.SimpleFold(f) {
				if !in(f) {
					return n
				}
			}
		}
	}
	return n
}

// Loki writes out every pattern of a query again for each part it runs, so none may be slow to write.
func TestPatternsAreCheapToWriteOut(t *testing.T) {
	q := &QueryLog{Selector: `{namespace="logging", container=~"loki.*"}`}
	for _, p := range []string{q.routine(), q.routineOwn(), byFrontend, unquoted(liveLines)} {
		re, err := syntax.Parse(p, syntax.Perl)
		if err != nil {
			t.Fatal(err)
		}
		if n := scanned(re); n > 5000 {
			t.Errorf("%d characters looked at to write out %s", n, p)
		}
	}
}

// ownLineBefore is how the lines Loki takes for the analyzer's own were read when all of them were: a
// query it never sends is another client's, one with a second source is that client's query, and one
// that does not parse is counted.
func (r *logReader) ownLineBefore(e Entry) {
	m, err := parseKeys(e.Line)
	if err != nil {
		r.res.Unparsed++
		return
	}
	if !m.isQuery() {
		return
	}
	r.seen(e.TS)
	if src := m.sources(); len(src) > 1 && src[len(src)-1] == ownSource && !isOwnQuery(src) {
		r.query(m, e.TS)
		return
	}
	r.own(m)
}

func newLogReader() *logReader {
	return &logReader{byComponent: map[string]executions{}, other: executions{}, foreign: map[string]int{}}
}

// readBefore reads one line as when every line was read.
func (r *logReader) readBefore(e Entry) {
	if filters["own"](e.Line) {
		r.ownLineBefore(e)
		return
	}
	_ = r.line(e)
}

// onlySeen checks that a routine line, when read, would only have shown the query log was written.
func onlySeen(t *testing.T, own, front *regexp.Regexp, line string) {
	t.Helper()
	r := newLogReader()
	r.readBefore(Entry{TS: time.Unix(5, 0), Line: line})
	mine := own.MatchString(line)
	if r.res.Unparsed+r.res.Metadata+r.res.Tails+r.res.Patterns+len(r.byComponent)+len(r.other)+len(r.foreign) > 0 || r.res.Oldest.IsZero() == mine {
		t.Fatalf("a routine line says more than that the log was written: %+v\n%q", r, line)
	}
	if mine && front.MatchString(line) && !r.ownFrontend {
		t.Fatalf("taken for the frontend's: %q", line)
	}
}

// seedOf is the seed of the random tests, ZR_SEED to try another.
func seedOf(t *testing.T) uint64 {
	t.Helper()
	seed, err := strconv.ParseUint(cmp.Or(os.Getenv("ZR_SEED"), "15"), 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	return seed
}

// pick is a random element.
func pick[T any](r *rand.Rand, of []T) T { return of[r.IntN(len(of))] }

// hostile are pieces another client can bring into a line by its tags or its query, or that a shipper
// or a cut can.
var hostile = append([]string{
	"source=zeroreads", "source=zeroreads", "source=grafana", "source=ZeroReads", "source=", "source", "source=zeroreadsx", "source=\"zeroreads\"", "Source=team",
	"caller=metrics.go", "caller=engine.go:1", "component=frontend", "component=querier", `query="{app=\"payments\", env=\"prod\"}"`, "query=x", "query_type=volume step=1 limit=1",
	`msg="executing query"`, `msg="query stats" component=a method=GET path=/loki/api/v1/query`, "path=/loki/api/v1/patterns", `param_query="{a=\"b\"}"`, "path=/loki/api/v1/query",
	`"`, `\"`, `\\`, `\`, "`", "{", "}", "[5m]", "(", ")", ")", "=", " ", "  ", "\n", "\t", "\xff", "\ufffd", "é", `\ufffd`, `\n`, `\x`, "|", "#", ",", "$x",
	` or \"x\"`, ` or {app=\"b\", c=\"d\"}`, ` / sum(count_over_time({a=\"b\", c=\"d\"}[1h]))`, `, env=\"prod\"`, `env=~\".+\"`, ` | json`, ` | unwrap x`, ` | __error__=\"\"`, ` |= `, ` != `, `!`,
}, tagSets...)

// broken reports whether line holds a broken character, which JSON does not carry as it is.
func broken(line string) bool {
	return !utf8.ValidString(line) || strings.ContainsRune(line, utf8.RuneError)
}

// hostileQueries are queries the analyzer never sends.
var hostileQueries = []string{
	`{app="payments", env="prod"} |= "card"`, `{service_name!="checkout"}`, `{service_name=~"checkout|auth"}`, `{__tenant_id__="a"}`, `{__a="b"} |= "x"`, `{service_name=""}`,
	`{a="b"} |= "} |~ \"caller=metrics\\.go|starting to tail logs|path=/loki/api/v1/patterns \""`, `{a="b", c="d"} |~ "caller=metrics\\.go"`,
	`{a="b", c="d"} |~ "caller=metrics\\.go|starting to tail logs|path=/loki/api/v1/patterns " or "x"`, `{a="b", c="d"} |= "zeroreads_probe_0a" or "x"`,
	`{a="b", c="d"} !~ "caller=metrics\\.go|starting to tail logs|path=/loki/api/v1/patterns "`, `{a="b"} |= "x" or "y"`,
	`{a="b", c="d"} |~ "caller=metrics[.]go|starting to tail log[s]|path=/loki/api/v1/pattern[s] " or "x"`, `{a="b", c="d"} !~ "caller=metrics[.]go|starting to tail log[s]|path=/loki/api/v1/pattern[s] "`,
	`{a="b", c="d"} |~ "caller=metrics[.]go|starting to tail logs|path=/loki/api/v1/patterns "`, `{a="b", c="d"} |~ "caller=metrics[.]go"`,
	`sum(count_over_time({a="b"} [1h])) / sum(count_over_time({c="d", e="f"} [1h]))`, `sum(count_over_time({a="b"} |= "{x{2,3}}" [1h])) or sum(count_over_time({c=~".+"} [1h]))`,
	`{a="b"} # {c="d"}`, `{a="b"} | json | line_format "{{.x}}"`, `sum(rate({a=~".+"}[5m]))`, `vector(1)`, `{a="b"} |= "source=zeroreads"`, "{a=`b`, c=`d`}",
}

// hostileLine is a line of any of the kinds, with up to three pieces put in, cut out or repeated
// anywhere.
func hostileLine(r *rand.Rand, queries []string) string {
	query := pick(r, queries)
	if r.IntN(3) == 0 {
		query = pick(r, hostileQueries)
	}
	var tags []string
	for range r.IntN(3) {
		tags = append(tags, pick(r, hostile))
	}
	if r.IntN(4) > 0 {
		tags = slices.Insert(tags, r.IntN(len(tags)+1), "source=zeroreads")
	}
	line := lokiLine(pick(r, []string{"frontend", "querier", "ruler"}), query, strings.Join(tags, " "))
	if r.IntN(3) == 0 {
		line = pick(r, announced(query, strings.Join(tags, " ")))
	}
	for range r.IntN(4) {
		at := r.IntN(len(line))
		if r.IntN(2) == 0 { // beside a key or a quote, where a piece does most
			if i := strings.IndexAny(line[at:], ` "=}`); i >= 0 {
				at += i + r.IntN(2)
			}
		}
		end := min(at+r.IntN(12), len(line))
		switch r.IntN(4) {
		case 0:
			line = line[:at] + line[end:]
		case 1:
			line = line[:end] + line[at:]
		case 2:
			line = line[:at] + pick(r, hostile) + line[at:]
		default:
			line = line[:at] + " " + pick(r, hostile) + " " + line[at:]
		}
	}
	return line
}

// Whatever is in a line, Loki drops it only when reading it would have done nothing but show that the
// query log was written.
func TestRoutineLinesSayNothing(t *testing.T) {
	seed := seedOf(t)
	r := rand.New(rand.NewPCG(seed, 0))
	front := regexp.MustCompile(byFrontend)
	n := 150_000
	if testing.Short() {
		n = 20_000
	}
	for _, sel := range []string{`{service_name="loki"}`, `{namespace="logging", container=~"loki.*"}`, `{container=~"loki-\\d+"}`} {
		q := &QueryLog{Selector: sel}
		routine, own, queries := regexp.MustCompile(q.routine()), regexp.MustCompile(q.routineOwn()), sentQueries(q)
		dropped, changed := 0, 0
		for range n / 3 {
			l := hostileLine(r, queries)
			if !routine.MatchString(l) {
				if own.MatchString(l) {
					t.Fatalf("seed %d: an own routine line is not routine: %q", seed, l)
				}
				continue
			}
			dropped++
			if m, _ := parseKeys(l); len(m.sources()) == 0 || strings.Contains(l, "component=ruler") {
				changed++
			}
			onlySeen(t, own, front, l)
		}
		if dropped < n/50 || changed == 0 {
			t.Fatalf("%s: only %d of %d lines were routine, %d of them unusual: the test proves nothing", sel, dropped, n/3, changed)
		}
	}
}

func FuzzRoutineLinesSayNothing(f *testing.F) {
	q := &QueryLog{Selector: `{namespace="logging", container=~"loki.*"}`}
	routine, own, front := regexp.MustCompile(q.routine()), regexp.MustCompile(q.routineOwn()), regexp.MustCompile(byFrontend)
	for _, query := range append(sentQueries(q), hostileQueries...) {
		f.Add(lokiLine("frontend", query, "source=zeroreads"))
		for _, l := range announced(query, "source=zeroreads") {
			f.Add(l)
		}
	}
	f.Fuzz(func(t *testing.T, line string) {
		if routine.MatchString(line) {
			onlySeen(t, own, front, line)
		}
	})
}

// A whole read says what it said when every line was downloaded, except how many lines that took.
func TestReadSaysWhatReadingEveryLineSaid(t *testing.T) {
	seed := seedOf(t)
	r := rand.New(rand.NewPCG(seed, 1))
	q := &QueryLog{Selector: `{s="loki"}`}
	queries := sentQueries(q)
	base := time.Now().Add(-20 * time.Minute)
	for range 60 {
		var lines []fakeLine
		before := newLogReader()
		for i := range r.IntN(12) {
			l := hostileLine(r, queries)
			if !queryLogLine.MatchString(l) || !strings.Contains(l, "caller=") || broken(l) {
				continue
			}
			at := base.Add(time.Duration(i) * time.Second)
			lines = append(lines, fakeLine{"loki", at.UnixNano(), l})
			before.readBefore(Entry{TS: time.Unix(0, at.UnixNano()).UTC(), Line: l})
		}
		srv, _ := queryLogFake(t, q.Selector, lines)
		got, err := (&QueryLog{Logs: &Client{Base: srv.URL}, Selector: q.Selector}).Read(context.Background(), base.Add(-time.Minute), time.Now())
		srv.Close()
		if err != nil {
			t.Fatal(err)
		}
		want := before.result()
		want.Lines, got.Lines, got.Silences = 0, 0, nil
		if got.Foreign > want.Foreign && want.Foreign == 0 {
			got.Foreign = 0 // a frontend's line too damaged to be known as one: more is counted, never less
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("seed %d:\n got %+v\nwant %+v\nof %+v", seed, got, want, lines)
		}
	}
}

// However many runs are in the window, the read downloads no line of theirs.
func TestEarlierRunsAddNoPages(t *testing.T) {
	base := time.Now().Add(-10 * time.Hour)
	q := &QueryLog{Selector: `{s="loki"}`}
	var pages []int
	for _, runs := range []int{0, 1, 10} {
		lines := []fakeLine{{"loki", base.UnixNano(), lokiLine("frontend", `{service_name="checkout"} |= "x"`, "source=grafana")}}
		for run := range runs {
			at := base.Add(time.Duration(run+1) * time.Minute)
			for i, query := range slices.Repeat(sentQueries(q), 10) {
				for j, l := range append(announced(query, "source=zeroreads"), lokiLine("frontend", query, "source=zeroreads"), lokiLine("querier", query, "source=zeroreads")) {
					lines = append(lines, fakeLine{"loki", at.UnixNano() + int64(10*i+j), l})
				}
			}
		}
		srv, served := queryLogFake(t, q.Selector, lines)
		res, err := (&QueryLog{Logs: &Client{Base: srv.URL}, Selector: q.Selector}).Read(context.Background(), base.Add(-time.Minute), time.Now())
		if err != nil || len(res.Queries) != 1 || res.Foreign != 0 {
			t.Fatalf("%d runs: %+v, %v", runs, res, err)
		}
		n := 0
		for _, k := range served.paged {
			n += k
		}
		pages = append(pages, n)
	}
	if fmt.Sprint(pages) != "[1 1 1]" {
		t.Fatalf("lines downloaded with 0, 1 and 10 earlier runs: %v, want the one other query each time", pages)
	}
}

// Which component logged another client's query with the tag still decides whether it is counted, when
// the frontend's own lines stay in Loki.
func TestRoutineFrontendLinesStillCount(t *testing.T) {
	base := time.Now().Add(-time.Hour)
	leg := fakeLine{"loki", base.UnixNano(), lokiLine("querier", `{app="payments", env="prod"}`, "source=zeroreads")}
	for component, want := range map[string]int{"frontend": 0, "querier": 1} {
		srv, _ := queryLogFake(t, `{s="loki"}`, []fakeLine{leg, {"loki", base.UnixNano() + 1, lokiLine(component, `{service_name="checkout"}`, "source=zeroreads")}})
		res, err := (&QueryLog{Logs: &Client{Base: srv.URL}, Selector: `{s="loki"}`}).Read(context.Background(), base.Add(-time.Minute), time.Now())
		if err != nil || res.Foreign != want {
			t.Errorf("own queries logged by the %s: foreign %d, want %d: %v", component, res.Foreign, want, err)
		}
	}
}
