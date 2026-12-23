package analyze

import (
	"context"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/Bisman-Singh/zeroreads/internal/automaton"
	"github.com/Bisman-Singh/zeroreads/internal/emit"
)

func cand(svc, tpl, lang string, constant bool) Candidate {
	return Candidate{Service: svc, Scope: map[string]string{"service_name": svc}, Template: tpl, Language: lang,
		Constant: constant, Samples: 100, Lines: 1000, Bytes: 48000, Window: 24 * time.Hour}
}

var (
	heartbeat = cand("checkout", "INFO heartbeat ok", `\AINFO heartbeat ok\z`, true)
	health    = cand("checkout", "INFO GET /healthz 200 <*>", `\AINFO GET /healthz 200 [0-9]{1,3}ms\z`, false)
	declined  = cand("checkout", "ERROR payment <*> declined code <*>", `\AERROR payment pay_[0-9]{6} declined code (?:card_expired|do_not_honor)\z`, false)
	cache     = cand("checkout", "DEBUG cache <*> key <*>", `\ADEBUG cache (?:hit|miss) key [0-9a-f]{8}\z`, false)
)

func byTemplate(recs []Recommendation) map[string]Recommendation {
	m := map[string]Recommendation{}
	for _, r := range recs {
		m[r.Candidate.Template] = r
	}
	return m
}

func TestDecide(t *testing.T) {
	queries := []UsageQuery{
		{Source: "grafana", Origin: "dashboard:x/panel:1", Expr: `{service_name="checkout"} |= "healthz"`},
		{Source: "loki-querylog", Origin: "query-log", Expr: `sum(count_over_time({service_name="auth"}[5m]))`, Count: 3},
	}
	recs, err := Decide([]Candidate{heartbeat, health, declined, cache}, queries, nil, nil, DefaultPolicy())
	if err != nil {
		t.Fatal(err)
	}
	m := byTemplate(recs)
	if r := m[health.Template]; r.Action != "none" || len(r.Readers) != 1 || r.Readers[0].Witness == "" {
		t.Fatalf("health: %+v", r)
	}
	if r := m[declined.Template]; r.Action != "none" || !strings.Contains(strings.Join(r.Blockers, ";"), "error-like") {
		t.Fatalf("declined: %+v", r)
	}
	if r := m[heartbeat.Template]; r.Action != "aggregate" || r.RemovedBytesPerDay != 48000 {
		t.Fatalf("heartbeat: %+v", r)
	}
	if r := m[cache.Template]; r.Action != "aggregate" {
		t.Fatalf("cache: %+v", r)
	}
}

func TestUnparsedQueryBlocksEverything(t *testing.T) {
	recs, err := Decide([]Candidate{heartbeat, cache}, []UsageQuery{{Source: "grafana", Origin: "p", Expr: `{service_name="checkout"} | {Application="ASM-OAP"}`}}, nil, nil, DefaultPolicy())
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range recs {
		if r.Action != "none" || len(r.Readers) != 1 || !r.Readers[0].Counting {
			t.Fatalf("%+v", r)
		}
	}
}

func TestGapsBlockUntilAcknowledged(t *testing.T) {
	gaps := []Gap{{Source: "grafana", Origin: "queryhistory", Reason: "other users", Key: "grafana-query-history"}}
	recs, _ := Decide([]Candidate{heartbeat}, nil, nil, gaps, DefaultPolicy())
	if recs[0].Action != "none" || !strings.Contains(recs[0].Blockers[0], "grafana-query-history") {
		t.Fatalf("%+v", recs[0])
	}
	pol := DefaultPolicy()
	pol.Acknowledged = []string{"grafana-query-history"}
	recs, _ = Decide([]Candidate{heartbeat}, nil, nil, gaps, pol)
	if recs[0].Action != "aggregate" {
		t.Fatalf("%+v", recs[0])
	}
}

func TestActionPreferences(t *testing.T) {
	pol := DefaultPolicy()
	pol.Actions = []string{"dedupe", "sample"}
	recs, _ := Decide([]Candidate{heartbeat, cache}, nil, nil, nil, pol)
	m := byTemplate(recs)
	if r := m[heartbeat.Template]; r.Action != "dedupe" || !r.UpperBound {
		t.Fatalf("constant template: %+v", r)
	}
	if r := m[cache.Template]; r.Action != "sample" || r.Keep != 10 || r.RemovedBytesPerDay != 48000*0.9 {
		t.Fatalf("variable template: %+v", r)
	}
	// Archive first: every unread template leaves Loki whole, nothing is lost, and the saving counts.
	pol.Actions = []string{"archive", "dedupe", "sample"}
	recs, _ = Decide([]Candidate{heartbeat, cache}, nil, nil, nil, pol)
	for _, r := range recs {
		if r.Action != "archive" || r.RemovedBytesPerDay == 0 || r.UpperBound {
			t.Fatalf("archive: %+v", r)
		}
	}
	pol.Actions = []string{"dedupe"}
	recs, _ = Decide([]Candidate{cache}, nil, nil, nil, pol)
	if recs[0].Action != "none" || !strings.Contains(strings.Join(recs[0].Blockers, ";"), "no allowed action") {
		t.Fatalf("%+v", recs[0])
	}
}

func TestSeverityExemptAndSize(t *testing.T) {
	warn := cache
	warn.Severities = []string{"info", "WARN"}
	pol := DefaultPolicy()
	pol.Exempt = []string{heartbeat.ID(), `^DEBUG`}
	pol.MinDailyBytes = 1
	recs, _ := Decide([]Candidate{warn, heartbeat}, nil, nil, nil, pol)
	for _, r := range recs {
		if r.Action != "none" {
			t.Fatalf("%+v", r)
		}
	}
	small := health
	small.Bytes = 10
	pol = DefaultPolicy()
	pol.MinDailyBytes = 1000
	recs, _ = Decide([]Candidate{small}, nil, nil, nil, pol)
	if recs[0].Action != "none" {
		t.Fatalf("%+v", recs[0])
	}
}

func TestBadPolicy(t *testing.T) {
	pol := DefaultPolicy()
	pol.Actions = []string{"shred"}
	if _, err := Decide(nil, nil, nil, nil, pol); err == nil {
		t.Fatal("unknown action accepted")
	}
}

func TestIDStable(t *testing.T) {
	a, b := heartbeat, heartbeat
	b.Lines = 5
	if a.ID() != b.ID() {
		t.Fatal("ID depends on volume")
	}
	b.Language = `\Ax\z`
	if a.ID() == b.ID() {
		t.Fatal("ID ignores language")
	}
}

func TestScopedReadersBlockOnlyTheirService(t *testing.T) {
	other := heartbeat
	other.Service = "auth"
	other.Scope = map[string]string{"service_name": "auth"}
	recs, err := Decide([]Candidate{heartbeat, other}, nil, []ScopedReader{{Service: heartbeat.Service, Source: "opensearch", Origin: "audit POST /logs-*/_search", Reason: "targets logs-*"}}, nil, DefaultPolicy())
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range recs {
		blocked := r.Action == "none"
		if blocked != (r.Candidate.Service == heartbeat.Service) {
			t.Fatalf("%s: %+v", r.Candidate.Service, r)
		}
		if blocked && (len(r.Readers) != 1 || !r.Readers[0].Counting || r.Readers[0].Source != "opensearch") {
			t.Fatalf("%+v", r.Readers)
		}
	}
}

func TestRollupRewritesCountingReaders(t *testing.T) {
	pol := DefaultPolicy()
	pol.Actions = []string{"rollup"}
	streams := map[string]bool{"service_name": true}
	c1, c2 := cache, health
	c1.StreamLabels, c2.StreamLabels = streams, streams
	counting := `sum(count_over_time({service_name="checkout"} [5m])) > 100`
	stored := UsageQuery{Source: "grafana", Origin: "g org 1 alertrule:a/0", Store: "grafana", StoreURL: "http://g", Org: 1, Path: "alertrule:a/0", Expr: counting}
	executed := UsageQuery{Source: "loki-querylog", Origin: "query-log (ruler)", Expr: counting, Count: 9}
	recs, err := Decide([]Candidate{c1, c2}, []UsageQuery{stored, executed}, nil, nil, pol)
	if err != nil {
		t.Fatal(err)
	}
	var news []string
	for _, r := range recs {
		if r.Action != "rollup" || len(r.Rewrites) != 2 {
			t.Fatalf("%s: %+v", r.Candidate.Template, r)
		}
		for _, rw := range r.Rewrites {
			news = append(news, rw.New)
		}
	}
	for _, n := range news {
		if n != news[0] || !strings.Contains(n, "zeroreads rollup "+recs[0].ID) || !strings.Contains(n, "zeroreads rollup "+recs[1].ID) {
			t.Fatalf("one combined rewrite for both rules expected:\n%s", strings.Join(news, "\n"))
		}
	}

	// A reader that shows lines, an ad-hoc executed count, or a store that cannot be written keeps blocking.
	for _, q := range []UsageQuery{
		{Source: "grafana", Origin: "p", Store: "grafana", Path: "dashboard:d/panel:1/A", Expr: `{service_name="checkout"} |= "cache"`},
		{Source: "loki-querylog", Origin: "query-log (frontend)", Expr: `sum(count_over_time({service_name="checkout"} [1m]))`},
		{Source: "grafana", Origin: "p", Store: "grafana", Path: "shorturl:x/left/0", Expr: counting},
		{Source: "grafana", Origin: "p", Store: "grafana", Path: "alertrule:b/0", Expr: `sum(bytes_over_time({service_name="checkout"} [5m]))`},
	} {
		recs, _ := Decide([]Candidate{c1}, []UsageQuery{q}, nil, nil, pol)
		if recs[0].Action != "none" {
			t.Fatalf("%+v must block: %+v", q, recs[0])
		}
	}
	// Structured rules never roll up.
	s := c1
	s.Structured, s.Field = true, "msg"
	recs, _ = Decide([]Candidate{s}, []UsageQuery{stored}, nil, nil, pol)
	if recs[0].Action != "none" {
		t.Fatalf("structured: %+v", recs[0])
	}
	// With no reader, rollup is just the least lossy allowed action.
	recs, _ = Decide([]Candidate{c1}, nil, nil, nil, pol)
	if recs[0].Action != "rollup" || len(recs[0].Rewrites) != 0 {
		t.Fatalf("no reader: %+v", recs[0])
	}
}

func TestCompensatedQueryOnlyAllowsRollup(t *testing.T) {
	c := cache
	c.StreamLabels = map[string]bool{"service_name": true}
	id := c.ID()
	rewritten := "(sum(count_over_time({service_name=\"checkout\"} |= \"DEBUG cache\" !~ `" + c.Language + "` [5m])) + sum(sum_over_time({service_name=\"checkout\"} |= `zeroreads rollup " + id +
		"` | zeroreads_rule=\"" + id + "\" | unwrap zeroreads_dedup_count [5m])) + sum(count_over_time({service_name=\"checkout\"} |~ `" + c.Language + "` [5m])))"
	q := UsageQuery{Source: "loki-querylog", Origin: "query-log", Expr: rewritten}
	pol := DefaultPolicy()
	pol.Actions = []string{"sample"}
	recs, _ := Decide([]Candidate{c}, []UsageQuery{q}, nil, nil, pol)
	if recs[0].Action != "none" || len(recs[0].Readers) != 1 || !recs[0].Readers[0].Compensated {
		t.Fatalf("sample must be blocked by an already rewritten query: %+v", recs[0])
	}
	pol.Actions = []string{"rollup"}
	recs, _ = Decide([]Candidate{c}, []UsageQuery{q}, nil, nil, pol)
	if recs[0].Action != "rollup" || len(recs[0].Rewrites) != 0 {
		t.Fatalf("rollup keeps it, with nothing to rewrite: %+v", recs[0])
	}
}

// An OpenSearch reader cannot be rewritten: with one present a rule never rolls up, even when every
// Loki reader could be rewritten.
func TestScopedReaderBlocksRollup(t *testing.T) {
	c := cache
	c.StreamLabels = map[string]bool{"service_name": true}
	pol := DefaultPolicy()
	pol.Actions = []string{"rollup"}
	stored := UsageQuery{Source: "grafana", Origin: "g", Store: "grafana", StoreURL: "http://g", Org: 1, Path: "alertrule:a/0",
		Expr: `sum(count_over_time({service_name="checkout"} [5m]))`}
	os := []ScopedReader{{Service: "checkout", Source: "opensearch", Origin: "audit POST /logs/_search", Reason: "targets logs"}}
	for _, qs := range [][]UsageQuery{nil, {stored}} {
		recs, err := Decide([]Candidate{c}, qs, os, nil, pol)
		if err != nil {
			t.Fatal(err)
		}
		if recs[0].Action != "none" {
			t.Fatalf("with an OpenSearch reader and %d rewritable readers: %+v", len(qs), recs[0])
		}
	}
}

// A query that does not read a rule's lines but would select its rollup records rules the rollup
// out, and only the rollup: the next allowed action still applies.
func TestQuerySeeingRollupRecordsBlocksOnlyRollup(t *testing.T) {
	c := cache
	c.StreamLabels = map[string]bool{"service_name": true}
	pol := DefaultPolicy()
	pol.Actions = []string{"rollup", "sample"}
	q := UsageQuery{Source: "grafana", Origin: "p", Store: "grafana", Path: "dashboard:d/panel:1/A",
		Expr: `sum(count_over_time({service_name="checkout"} !~ "DEBUG" [5m]))`}
	recs, err := Decide([]Candidate{c}, []UsageQuery{q}, nil, nil, pol)
	if err != nil {
		t.Fatal(err)
	}
	if recs[0].Action != "sample" {
		t.Fatalf("%+v", recs[0])
	}
	pol.Actions = []string{"rollup"}
	recs, _ = Decide([]Candidate{c}, []UsageQuery{q}, nil, nil, pol)
	if recs[0].Action != "none" || !strings.Contains(strings.Join(recs[0].Blockers, ";"), "rollup records") {
		t.Fatalf("%+v", recs[0])
	}
}

func TestSampledSeveritiesUseTheGuardPattern(t *testing.T) {
	for sev, blocked := range map[string]bool{"WARNING": true, " Error": true, "crit": true, "fatal": true, "info": false, "debug": false, "notice": false} {
		c := heartbeat
		c.Severities = []string{sev}
		recs, _ := Decide([]Candidate{c}, nil, nil, nil, DefaultPolicy())
		if (recs[0].Action == "none") != blocked {
			t.Fatalf("severity %q: %+v", sev, recs[0])
		}
	}
}

// A query without a stream selector reads no line, so it blocks nothing; one that does not parse
// still reads everything.
func TestQueryWithoutSelectorReadsNothing(t *testing.T) {
	health := []UsageQuery{{Source: "loki-querylog", Origin: "query-log (frontend)", Expr: `vector(1)+vector(1)`, Count: 40}}
	recs, err := Decide([]Candidate{heartbeat}, health, nil, nil, DefaultPolicy())
	if err != nil {
		t.Fatal(err)
	}
	if r := recs[0]; r.Action != "aggregate" || len(r.Readers) != 0 {
		t.Fatalf("%+v", r)
	}
	recs, err = Decide([]Candidate{heartbeat}, []UsageQuery{{Source: "grafana", Origin: "p", Expr: `vector($x)`}}, nil, nil, DefaultPolicy())
	if err != nil {
		t.Fatal(err)
	}
	if r := recs[0]; r.Action != "none" || len(r.Readers) != 1 {
		t.Fatalf("%+v", r)
	}
}

// Plain-text lines carry their level in the text. A rule over exactly such a line gets no action
// when the level is warning or above, in each common format.
func TestPlainTextLevelsAreErrorLike(t *testing.T) {
	severe := []string{
		"W1221 10:02:11.123456       1 controller.go:123] Retrying sync of default/web",
		"E1221 10:02:11.123456       1 kubelet.go:2896] Container runtime network not ready",
		"F1221 10:02:11.123456       1 server.go:12] Shutting down",
		"[10:02:11 WRN] Retrying request to /api/orders",
		"[10:02:11 FTL] Host terminated unexpectedly",
		"10:02AM PNC worker stopped",
		"ERRO[0003] lease lost",
		"FATA[0003] cannot continue",
		"PANI[0003] worker stopped",
		"EROR[12-21|10:02:11] Stale peer dropped",
		"SEVERE: Connection pool exhausted",
		"2026-12-21T10:02:11.123Z\tDPANIC\tapp/main.go:12\tunexpected state",
		"app.EMERGENCY: Primary database offline",
		"2026-12-21T10:02:11Z W! [inputs.disk] Skipping mount point",
		"2026-12-21T10:02:11Z E! [outputs.http] Request rejected",
	}
	plain := []string{
		"I1221 10:02:11.123456       1 controller.go:123] Synced default/web",
		"[10:02:11 INF] Request finished in 12 ms",
		"10:02AM INF cache warm",
		"INFO: Server startup in 1203 ms",
		"2026-12-21T10:02:11Z I! [agent] Config loaded",
	}
	decide := func(line string) Recommendation {
		c := cand("checkout", line, `\A`+regexp.QuoteMeta(line)+`\z`, true)
		recs, err := Decide([]Candidate{c}, nil, nil, nil, DefaultPolicy())
		if err != nil {
			t.Fatal(err)
		}
		return recs[0]
	}
	for _, line := range severe {
		if r := decide(line); r.Action != "none" || !strings.Contains(strings.Join(r.Blockers, ";"), "error-like") {
			t.Errorf("%q: action %s, blockers %v", line, r.Action, r.Blockers)
		}
	}
	for _, line := range plain {
		if r := decide(line); r.Action != "aggregate" {
			t.Errorf("%q: action %s, blockers %v", line, r.Action, r.Blockers)
		}
	}
}

// A level field can hold a short form or klog's single letter.
func TestSampledShortLevelsAreSevere(t *testing.T) {
	for sev, blocked := range map[string]bool{"W": true, "e": true, "F": true, "WRN": true, "EROR": true, "FATA": true, "ftl": true, "PNC": true,
		"dpanic": true, "fail": true, "[warn]": true, "I": false, "INF": false, "info": false, "D": false, "fine": false, "notice": false} {
		c := heartbeat
		c.Severities = []string{sev}
		recs, _ := Decide([]Candidate{c}, nil, nil, nil, DefaultPolicy())
		if (recs[0].Action == "none") != blocked {
			t.Errorf("severity %q: %+v", sev, recs[0])
		}
	}
}

// lineLevels is every level word, short form and prefix a plain-text header carries, as the line
// guard must know them within the first 64 characters.
const lineLevels = `(?i)\A[^\n]{0,64}?(?:(?:\b|_)(?:warn|warning|wrn|err|error|eror|erro|fatal|fata|ftl|crit|critical|` +
	`panic|pani|pnc|dpanic|severe|alert|emerg|emergency|fail)(?:\b|_)|\b[wef]\d{4} \d\d:\d\d:\d\d|\b[we]! )`

// jsonLevels is a JSON level field holding a number of warning or above, anywhere in a line.
const jsonLevels = `(?i)"(?:level|lvl|severity|loglevel|log\.level)"\s*:\s*"?(?:[0-4]|[4-9][0-9]|[3-9][0-9]{2}|[1-9][0-9]{3,})\b`

// The runtime guard's line check only adds to the default analysis: no rule the default policy lets
// act carries a line the guard would keep, so enforcement removes what shadow mode measured. And both
// know every level below, so neither can lose one.
func TestDefaultPatternCoversTheLineGuard(t *testing.T) {
	const limit = 30 * automaton.DefaultLimit // the whole-pattern proof needs more states than one rule's check gets
	ok, w, err := automaton.Subset(automaton.MustCompile(emit.SevereLinePattern), automaton.MustCompile(DefaultErrorPattern), limit)
	if err != nil || !ok {
		t.Fatalf("subset %v, err %v: %q matches the line guard and not the default error pattern", ok, err, w)
	}
	for _, expr := range []string{lineLevels, jsonLevels} {
		levels := automaton.MustCompile(expr)
		if ok, w, err := automaton.Subset(levels, automaton.MustCompile(emit.SevereLinePattern), limit); err != nil || !ok {
			t.Fatalf("subset %v, err %v: %q names a level and the line guard keeps it removable", ok, err, w)
		}
		if ok, w, err := automaton.Subset(levels, automaton.MustCompile(DefaultErrorPattern), limit); err != nil || !ok {
			t.Fatalf("subset %v, err %v: %q names a level and the default error pattern misses it", ok, err, w)
		}
	}
}

// A query left undecided when the run's deadline passes reads the candidate's lines.
func TestDecideContextCountsUndecidedQueriesAsReaders(t *testing.T) {
	ctx, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancel()
	q := []UsageQuery{{Source: "grafana", Origin: "d/x", Expr: `{service_name="checkout"} |= "never in a heartbeat"`}}
	recs, err := DecideContext(ctx, []Candidate{heartbeat}, q, nil, nil, DefaultPolicy())
	if err != nil {
		t.Fatal(err)
	}
	if recs[0].Action != "none" || len(recs[0].Readers) != 1 || recs[0].Readers[0].Reason != "not decided before the evaluation deadline; treated as used" {
		t.Fatalf("%+v", recs[0])
	}
	if recs, _ := Decide([]Candidate{heartbeat}, q, nil, nil, DefaultPolicy()); len(recs[0].Readers) != 0 {
		t.Fatalf("decided in time, the query reads nothing: %+v", recs[0].Readers)
	}
}
