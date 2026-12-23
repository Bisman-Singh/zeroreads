package analyze

import (
	"context"
	"fmt"
	"sort"
	"time"

	"github.com/Bisman-Singh/zeroreads/internal/automaton"
	"github.com/Bisman-Singh/zeroreads/internal/rule"
)

// KeepDisjoint leaves every line to at most one acting rule. Of two acting rules of one service that
// can match the same line, the one removing more stays and the other is blocked with the reason, so
// their volumes add up and emit, which refuses such a pair, takes the rest. A pair not proven apart
// before ctx ends counts as overlapping. A rule that holds a fixed date at now gives way to one that
// does not, since its volume does not recur, and one that removes at most its volume gives way to one
// whose volume is certain.
func KeepDisjoint(ctx context.Context, recs []Recommendation, now time.Time) error {
	type scope struct{ service, field string }
	acting := map[scope][]int{}
	for i, r := range recs {
		if r.Action != "none" {
			k := scope{r.Candidate.Service, r.Candidate.Field}
			acting[k] = append(acting[k], i)
		}
	}
	rollupLost := false
	for _, idx := range acting {
		if len(idx) < 2 {
			continue
		}
		lost, err := keepDisjoint(ctx, recs, idx, now)
		if err != nil {
			return err
		}
		rollupLost = rollupLost || lost
	}
	if rollupLost {
		combineRewrites(recs) // a query rewritten for several rollups must not name the blocked one
	}
	return nil
}

// keepDisjoint is KeepDisjoint for the acting rules idx of one service and field. It reports whether
// a rollup was blocked.
func keepDisjoint(ctx context.Context, recs []Recommendation, idx []int, now time.Time) (bool, error) {
	languages := make(map[int]language, len(idx))
	dated := make(map[int]bool, len(idx))
	for _, i := range idx {
		c := recs[i].Candidate
		p, err := automaton.Compile(c.Language)
		if err != nil {
			return false, fmt.Errorf("analyze: %s: language: %w", recs[i].ID, err)
		}
		languages[i] = language{p, automaton.WordsOf(p)}
		dated[i] = rule.Dated(c.Language, now) != ""
	}
	sort.Slice(idx, func(a, b int) bool {
		x, y := idx[a], idx[b]
		if dated[x] != dated[y] {
			return dated[y]
		}
		if recs[x].UpperBound != recs[y].UpperBound {
			return recs[y].UpperBound
		}
		if recs[x].RemovedBytesPerDay != recs[y].RemovedBytesPerDay {
			return recs[x].RemovedBytesPerDay > recs[y].RemovedBytesPerDay
		}
		return recs[x].ID < recs[y].ID
	})
	var kept []int
	rollupLost := false
	for _, i := range idx {
		with, why := -1, ""
		for _, k := range kept {
			if why = overlap(ctx, languages[k], languages[i]); why != "" {
				with = k
				break
			}
		}
		if with < 0 {
			kept = append(kept, i)
			continue
		}
		r := &recs[i]
		rollupLost = rollupLost || r.Action == "rollup"
		r.Action, r.Keep, r.RemovedBytesPerDay, r.UpperBound, r.Rewrites = "none", 0, 0, false, nil
		r.Overlaps = recs[with].ID
		r.Blockers = append(r.Blockers, fmt.Sprintf("rule %s acts, and %s; a line may have only one acting rule", r.Overlaps, why))
	}
	return rollupLost, nil
}

// language is a rule's language with its words, which settle most pairs without a search.
type language struct {
	pattern *automaton.Pattern
	words   automaton.Words
}

// overlap is why a line may match both languages, or "" when it is proven that none does.
func overlap(ctx context.Context, a, b language) string {
	if automaton.Apart(a.words, b.words) {
		return ""
	}
	w, found, err := automaton.WitnessContext(ctx, []automaton.Term{{Pattern: a.pattern}, {Pattern: b.pattern}}, 0)
	switch {
	case err != nil:
		return "it could not be proven that no line matches both: " + err.Error()
	case found:
		return fmt.Sprintf("some lines match both, e.g. %q", w)
	}
	return ""
}
