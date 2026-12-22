package analyze

import "testing"

// Dedupe and rollup both leave a record per interval in Loki, so what they remove is less than what
// they match.
func TestRecordKeepingActionsRemoveAtMost(t *testing.T) {
	for action, want := range map[string]bool{"dedupe": true, "rollup": true, "aggregate": false, "archive": false, "drop": false, "sample": false} {
		pol := DefaultPolicy()
		pol.Actions = []string{action}
		recs, err := Decide([]Candidate{heartbeat}, nil, nil, nil, pol)
		if err != nil {
			t.Fatal(err)
		}
		if r := recs[0]; r.Action != action || r.UpperBound != want {
			t.Errorf("%s: action %s, upper bound %v, want %v", action, r.Action, r.UpperBound, want)
		}
	}
}
