package analyze

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Bisman-Singh/zeroreads/internal/emit"
)

var decidedAt = time.Date(2026, 12, 22, 18, 30, 0, 0, time.UTC)

func actingCand(svc, lang string, bytes float64) Candidate {
	c := cand(svc, lang, lang, false)
	c.Bytes = bytes
	return c
}

// disjoint decides the candidates with action and keeps their rules apart.
func disjoint(t *testing.T, ctx context.Context, action string, cands ...Candidate) map[string]Recommendation {
	t.Helper()
	pol := DefaultPolicy()
	pol.Actions = []string{action}
	recs, err := Decide(cands, nil, nil, nil, pol)
	if err != nil {
		t.Fatal(err)
	}
	if err := KeepDisjoint(ctx, recs, decidedAt); err != nil {
		t.Fatal(err)
	}
	return byTemplate(recs)
}

// The narrower rule names the one that acts, holds no volume, and what is left passes emit's check.
func TestKeepDisjointBlocksTheSmallerRule(t *testing.T) {
	wide, literal := actingCand("s", `\A[0-9a-f]{2} segment flushed\z`, 108500), actingCand("s", `\Abf segment flushed\z`, 54700)
	for _, action := range []string{"aggregate", "archive", "drop", "sample", "rollup"} {
		m := disjoint(t, context.Background(), action, literal, wide)
		lost := m[literal.Template]
		if m[wide.Template].Action != action || lost.Action != "none" || lost.RemovedBytesPerDay != 0 || lost.Keep != 0 || lost.UpperBound || lost.Overlaps != wide.ID() {
			t.Fatalf("%s: %+v", action, m)
		}
		if why := strings.Join(lost.Blockers, ";"); !strings.Contains(why, wide.ID()) || !strings.Contains(why, `"bf segment flushed"`) {
			t.Fatalf("%s: reason %q", action, why)
		}
	}
}

// A rule with a fixed date is not counted, so it must not push out one that is.
func TestKeepDisjointPrefersARecurringRule(t *testing.T) {
	dated, recurring := actingCand("s", `\Ajob 2026-12-22 (?:sync|copy) done\z`, 9000), actingCand("s", `\Ajob [0-9-]{10} sync done\z`, 3000)
	m := disjoint(t, context.Background(), "aggregate", dated, recurring)
	if m[recurring.Template].Action != "aggregate" || m[dated.Template].Overlaps != recurring.ID() {
		t.Fatalf("%+v", m)
	}
}

// Dedupe may remove next to nothing of its volume, so it must not push out a rule that is certain to
// remove a little less. Recurring still comes first.
func TestKeepDisjointPrefersACertainRule(t *testing.T) {
	literal, wide := actingCand("s", `\Abf segment flushed\z`, 9500), actingCand("s", `\A[0-9a-f]{2} segment flushed\z`, 10000)
	literal.Constant = true
	pol := DefaultPolicy()
	pol.Actions = []string{"dedupe", "sample"}
	recs, err := Decide([]Candidate{literal, wide}, nil, nil, nil, pol)
	if err != nil {
		t.Fatal(err)
	}
	if err := KeepDisjoint(context.Background(), recs, decidedAt); err != nil {
		t.Fatal(err)
	}
	m := byTemplate(recs)
	if m[wide.Template].Action != "sample" || m[literal.Template].Action != "none" || m[literal.Template].Overlaps != wide.ID() {
		t.Fatalf("%+v", m)
	}

	dated, bounded := actingCand("s", `\Ajob 2026-12-22 (?:sync|copy) done\z`, 9000), actingCand("s", `\Ajob [0-9-]{10} sync done\z`, 3000)
	recs = []Recommendation{
		{ID: dated.ID(), Candidate: dated, Action: "drop", RemovedBytesPerDay: 9000},
		{ID: bounded.ID(), Candidate: bounded, Action: "dedupe", RemovedBytesPerDay: 3000, UpperBound: true},
	}
	if err := KeepDisjoint(context.Background(), recs, decidedAt); err != nil {
		t.Fatal(err)
	}
	if m := byTemplate(recs); m[bounded.Template].Action != "dedupe" || m[dated.Template].Action != "none" {
		t.Fatalf("%+v", m)
	}
}

// Rules of two services never share a line, and a pair that cannot be proven apart counts as shared.
func TestKeepDisjointScopeAndDeadline(t *testing.T) {
	x, y := actingCand("a", `\Aidle\z`, 2), actingCand("b", `\Aidle\z`, 1)
	x.Template, y.Template = "x", "y"
	if m := disjoint(t, context.Background(), "drop", x, y); m["x"].Action != "drop" || m["y"].Action != "drop" {
		t.Fatalf("two services: %+v", m)
	}
	done, cancel := context.WithCancel(context.Background())
	cancel()
	p, q := actingCand("a", `\Aidle [0-4]\z`, 2), actingCand("a", `\Aidle [5-9]\z`, 1)
	m := disjoint(t, done, "drop", p, q)
	if m[p.Template].Action != "drop" || m[q.Template].Action != "none" || !strings.Contains(strings.Join(m[q.Template].Blockers, ";"), "could not be proven") {
		t.Fatalf("no time left: %+v", m)
	}
}

// A stored query rewritten for two rollups is rewritten again without the one that is blocked.
func TestKeepDisjointRewritesQueriesAgain(t *testing.T) {
	wide, literal := actingCand("checkout", `\ADEBUG [0-9a-f]{2} flushed\z`, 9000), actingCand("checkout", `\ADEBUG bf flushed\z`, 3000)
	for _, c := range []*Candidate{&wide, &literal} {
		c.StreamLabels = map[string]bool{"service_name": true}
	}
	pol := DefaultPolicy()
	pol.Actions = []string{"rollup"}
	q := UsageQuery{Source: "grafana", Origin: "d", Store: "grafana", StoreURL: "http://g", Path: "dashboard:d/panel:1/A", Org: 1,
		Expr: `sum(count_over_time({service_name="checkout"} |= "DEBUG" [5m]))`}
	recs, err := Decide([]Candidate{wide, literal}, []UsageQuery{q}, nil, nil, pol)
	if err != nil {
		t.Fatal(err)
	}
	m := byTemplate(recs)
	if rw := m[wide.Template].Rewrites; len(rw) != 1 || !strings.Contains(rw[0].New, literal.ID()) {
		t.Fatalf("want one rewrite for both rollups first: %+v", rw)
	}
	if err := KeepDisjoint(context.Background(), recs, decidedAt); err != nil {
		t.Fatal(err)
	}
	m = byTemplate(recs)
	rw := m[wide.Template].Rewrites
	if len(rw) != 1 || strings.Contains(rw[0].New, literal.ID()) || !strings.Contains(rw[0].New, wide.ID()) || len(m[literal.Template].Rewrites) != 0 {
		t.Fatalf("%+v", m)
	}
}

// What is left always passes the check emit makes on a rules file.
func TestKeepDisjointSatisfiesEmit(t *testing.T) {
	var cands []Candidate
	for i := range 12 {
		cands = append(cands, actingCand("s", fmt.Sprintf(`\Ashard [0-9a-f]{2} step %d\z`, i%6), float64(100+i)), actingCand("s", fmt.Sprintf(`\Ashard %02x step [0-9]\z`, i), float64(200+i)))
	}
	pol := DefaultPolicy()
	recs, err := Decide(dedupCands(cands), nil, nil, nil, pol)
	if err != nil {
		t.Fatal(err)
	}
	if err := KeepDisjoint(context.Background(), recs, decidedAt); err != nil {
		t.Fatal(err)
	}
	var rules []emit.Rule
	for _, r := range recs {
		if r.Action != "none" {
			rules = append(rules, emit.Rule{ID: r.ID, ScopeAttr: "service.name", ScopeValue: r.Candidate.Service, Language: r.Candidate.Language, Action: r.Action, Keep: r.Keep})
		}
	}
	if err := emit.CheckRules(rules); err != nil || len(rules) == 0 {
		t.Fatalf("%d rules left: %v", len(rules), err)
	}
}

func dedupCands(in []Candidate) []Candidate {
	seen := map[string]bool{}
	var out []Candidate
	for _, c := range in {
		if !seen[c.ID()] {
			seen[c.ID()] = true
			out = append(out, c)
		}
	}
	return out
}

func BenchmarkKeepDisjoint(b *testing.B) {
	var cands []Candidate
	for i := range 500 {
		cands = append(cands, actingCand("s", fmt.Sprintf(`\Alevel=info ts=[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3,6}Z caller=[a-z_]{3,20}\.go:[0-9]{1,4} msg="step %d done" id=[0-9a-f]{8,32} took=[0-9]{1,5}ms\z`, i), float64(i)))
	}
	var recs []Recommendation
	for _, c := range cands {
		recs = append(recs, Recommendation{ID: c.ID(), Candidate: c, Action: "drop", RemovedBytesPerDay: c.Bytes})
	}
	for b.Loop() {
		if err := KeepDisjoint(context.Background(), recs, decidedAt); err != nil {
			b.Fatal(err)
		}
	}
}
