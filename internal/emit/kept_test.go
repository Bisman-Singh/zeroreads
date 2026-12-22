package emit_test

import (
	"context"
	"testing"
	"time"

	"github.com/Bisman-Singh/zeroreads/internal/analyze"
	"github.com/Bisman-Singh/zeroreads/internal/emit"
)

// Whatever analyze lets act, emit accepts: both prove two rules apart by their words first, where a
// full search of wide ranges reaches its limit.
func TestEmitAcceptsTheRulesAnalyzeKeeps(t *testing.T) {
	recs := []analyze.Recommendation{
		{ID: "r-0", Candidate: analyze.Candidate{Service: "s", Language: `\A[a-z]{1,400}[0-9a-z]{1,400} id=[0-9a-z]{1,400} alpha\z`}, Action: "drop", RemovedBytesPerDay: 2},
		{ID: "r-1", Candidate: analyze.Candidate{Service: "s", Language: `\A[a-z0-9]{1,500}[a-z]{1,400} id=[0-9a-z]{1,300} beta\z`}, Action: "drop", RemovedBytesPerDay: 1},
	}
	if err := analyze.KeepDisjoint(context.Background(), recs, time.Now()); err != nil {
		t.Fatal(err)
	}
	var rules []emit.Rule
	for _, r := range recs {
		if r.Action != "none" {
			rules = append(rules, emit.Rule{ID: r.ID, ScopeAttr: "service.name", ScopeValue: "s", Language: r.Candidate.Language, Action: "drop"})
		}
	}
	if len(rules) != 2 {
		t.Fatalf("analyze keeps %d rules, want both", len(rules))
	}
	if err := emit.CheckRules(rules); err != nil {
		t.Error(err)
	}
}
