package app

import (
	"context"
	"net/http"
	"testing"
	"time"
)

// Loki answering that it cannot parse one measurement is an answer: timeouts on both sides of it are
// not in a row.
func TestARefusalBreaksARowOfTimeouts(t *testing.T) {
	slow := timingOut(func(q string) bool { return measures(q, "bravo", "delta", "echo") })
	lk := analysedLogs(t, repeated(40, fiveTemplates...), nil, func(w http.ResponseWriter, r *http.Request) {
		if measures(r.URL.Query().Get("query"), "charlie") {
			http.Error(w, "parse error at line 1, col 1", http.StatusBadRequest)
			return
		}
		slow(w, r)
	})
	rep, err := Analyze(context.Background(), analyzeSetup(t, lk.URL), time.Now())
	if err != nil {
		t.Fatalf("no three timeouts are in a row: %v", err)
	}
	if len(rep.Skipped) != 4 {
		t.Errorf("skipped %+v", rep.Skipped)
	}
}
