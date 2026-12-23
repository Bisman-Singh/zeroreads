package analyze

import (
	"context"
	"testing"
	"time"
)

// A rule is compared with every rule kept so far, not only the first, and only within its field.
func TestKeepDisjointComparesWithEveryKeptRule(t *testing.T) {
	rec := func(id, language, field string, bytes float64) Recommendation {
		return Recommendation{ID: id, Candidate: Candidate{Service: "s", Field: field, Language: language}, Action: "drop", RemovedBytesPerDay: bytes}
	}
	recs := []Recommendation{rec("r-a", `\Aone\z`, "", 9), rec("r-b", `\Atwo [0-9]\z`, "", 8), rec("r-c", `\Atwo [0-5]\z`, "", 7), rec("r-d", `\Aone\z`, "msg", 6)}
	if err := KeepDisjoint(context.Background(), recs, time.Now()); err != nil {
		t.Fatal(err)
	}
	if recs[1].Action != "drop" || recs[2].Action != "none" || recs[2].Overlaps != "r-b" || recs[3].Action != "drop" {
		t.Errorf("%+v", recs)
	}
}
