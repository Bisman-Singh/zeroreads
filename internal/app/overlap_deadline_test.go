package app

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/Bisman-Singh/zeroreads/internal/analyze"
)

// Two rules not proven apart before the deadline never both act, and a stopped run is an error.
func TestOverlapCheckPastItsDeadline(t *testing.T) {
	recs := func() []analyze.Recommendation {
		return []analyze.Recommendation{
			{ID: "r-0", Candidate: analyze.Candidate{Service: "s", Language: `\A(?:a|b)*x[^,]{1,40}\z`}, Action: "drop", RemovedBytesPerDay: 2},
			{ID: "r-1", Candidate: analyze.Candidate{Service: "s", Language: `\A(?:a|b)*y?x[^;]{1,40}\z`}, Action: "drop", RemovedBytesPerDay: 1},
		}
	}
	c := &Config{}
	c.Evaluation.Deadline.Duration = time.Nanosecond
	late := recs()
	if err := c.keepDisjoint(context.Background(), late, time.Now()); err != nil {
		t.Fatal(err)
	}
	if late[1].Action != "none" {
		t.Error("both rules act without a proof that they are apart")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := c.keepDisjoint(ctx, recs(), time.Now()); !errors.Is(err, context.Canceled) {
		t.Errorf("stopped: %v", err)
	}
}

// Rewrite refuses rules made for another scope, as emit and verify do.
func TestRewriteRefusesRulesOfAnotherScope(t *testing.T) {
	c := &Config{Runtime: "collector"}
	c.Scope.defaults()
	rf := &RulesFile{LokiLabel: "app"}
	if _, err := Rewrites(context.Background(), c, rf, t.TempDir(), false, time.Now()); err == nil {
		t.Error("rules made for the label app were taken while scope.loki_label is service_name")
	}
}
