package app

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Bisman-Singh/zeroreads/internal/analyze"
	"github.com/Bisman-Singh/zeroreads/internal/source/loki"
)

// countedCandidate is the candidate for "answered N" when Loki answers the count per level with
// answer, a status and a body, and any other query with 200000.
func countedCandidate(t *testing.T, status int, answer any) analyze.Candidate {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		result := any([]any{map[string]any{"metric": map[string]string{}, "value": []any{1, "200000"}}})
		if q := r.URL.Query().Get("query"); strings.Contains(q, "detected_level") {
			if status != http.StatusOK {
				http.Error(w, answer.(string), status)
				return
			}
			result = answer
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"status": "success", "data": map[string]any{"resultType": "vector", "result": result}})
	}))
	defer srv.Close()
	c := &Config{Scope: ScopeConfig{LokiLabel: "service_name"}, Discovery: DiscoveryConfig{MinSamples: 20}}
	c.defaults()
	m := measure{lc: &loki.Client{Base: srv.URL}, svc: "checkout", window: time.Hour, end: time.Now()}
	var samples []string
	for i := range 25 {
		samples = append(samples, fmt.Sprintf("answered %d", i))
	}
	cand, skip, err := c.candidate(context.Background(), m, "answered <*>", samples, []string{"info"})
	if err != nil || skip != nil {
		t.Fatalf("skipped %+v, err %v", skip, err)
	}
	return cand
}

func actionOf(t *testing.T, c analyze.Candidate) (string, string) {
	t.Helper()
	recs, err := analyze.Decide([]analyze.Candidate{c}, nil, nil, nil, analyze.DefaultPolicy())
	if err != nil {
		t.Fatal(err)
	}
	return recs[0].Action, strings.Join(recs[0].Blockers, "; ")
}

func series(labels map[string]string, n string) any {
	return map[string]any{"metric": labels, "value": []any{1, n}}
}

// Three errors among 200,000 lines of the same text are missed by the sample. Loki's count of the
// rule's lines per level finds them, and the rule gets no action.
func TestRareStoredErrorsBlockARule(t *testing.T) {
	c := countedCandidate(t, http.StatusOK, []any{series(map[string]string{"detected_level": "info"}, "199997"), series(map[string]string{"detected_level": "error"}, "3")})
	if c.Lines != 200000 {
		t.Errorf("lines %v, want every level's added up", c.Lines)
	}
	if action, why := actionOf(t, c); action != "none" || !strings.Contains(why, "Loki holds 3 of these lines at detected_level error") {
		t.Errorf("action %s, blockers %q", action, why)
	}
	c = countedCandidate(t, http.StatusOK, []any{series(map[string]string{"detected_level": "info", "level": "INFO"}, "200000")})
	if action, why := actionOf(t, c); action != "aggregate" {
		t.Errorf("only info lines: action %s, blockers %q", action, why)
	}
}

// Lines without any level are counted, so the report can say an error among them would not show.
func TestStoredLinesWithoutALevelAreCounted(t *testing.T) {
	c := countedCandidate(t, http.StatusOK, []any{series(map[string]string{}, "150"), series(map[string]string{"detected_level": "unknown"}, "50")})
	if action, _ := actionOf(t, c); action != "aggregate" || c.Unlevelled != 150 || c.Lines != 200 {
		t.Errorf("action %s, %v of %v lines without a level", action, c.Unlevelled, c.Lines)
	}
}

// A field with too many values to count by leaves the levels unknown, which blocks the rule and not
// the analysis.
func TestUncountedLevelsBlockARule(t *testing.T) {
	c := countedCandidate(t, http.StatusBadRequest, "maximum number of series (500) reached for a single query")
	if action, why := actionOf(t, c); action != "none" || c.Lines != 200000 || !strings.Contains(why, "refused to count these lines by level, more than 500 series") {
		t.Errorf("action %s, %v lines, blockers %q", action, c.Lines, why)
	}
}

// Monolog's and Google Cloud's numeric levels start at 100: below 300 none is a warning, neither on a
// sampled line nor in Loki's count of a rule's lines.
func TestLevelsOfThreeDigitsBlockFrom300(t *testing.T) {
	for level, want := range map[string]string{"100": "aggregate", "200": "aggregate", "250": "aggregate",
		"300": "none", "400": "none", "500": "none", "550": "none", "600": "none"} {
		c := countedCandidate(t, http.StatusOK, []any{series(map[string]string{"level": level}, "200000")})
		if action, why := actionOf(t, c); action != want {
			t.Errorf("stored level %s: action %s, blockers %q, want %s", level, action, why, want)
		}
		c = countedCandidate(t, http.StatusOK, []any{series(map[string]string{"level": "info"}, "200000")})
		c.Severities = []string{level}
		if action, why := actionOf(t, c); action != want {
			t.Errorf("sampled level %s: action %s, blockers %q, want %s", level, action, why, want)
		}
	}
}
