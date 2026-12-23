package analyze

import (
	"strings"
	"testing"
)

// A rule whose error-likeness the automaton cannot decide is blocked, never taken as not error-like.
func TestUndecidedErrorLikenessBlocks(t *testing.T) {
	c := cand("checkout", "<*>", `\A[ab]{0,40}\z`, false)
	pol := DefaultPolicy()
	pol.ErrorPattern = `a[ab]{20}` // a line holding it needs about 2^21 states to rule out
	recs, err := Decide([]Candidate{c}, nil, nil, nil, pol)
	if err != nil {
		t.Fatal(err)
	}
	if recs[0].Action != "none" || !strings.Contains(strings.Join(recs[0].Blockers, "; "), "could not prove the lines are not error-like") {
		t.Fatalf("an undecided error check must block the rule: action %s, blocked by %q", recs[0].Action, recs[0].Blockers)
	}
}
