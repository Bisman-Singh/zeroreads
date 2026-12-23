package app

import (
	"context"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"
)

// Lines of five templates, in the order analyze measures them.
var fiveTemplates = []string{"alpha", "bravo two", "charlie has three", "delta has four words", "echo has five words here"}

// timingOut answers every instant query with 40, except those matched, which time out in Loki.
func timingOut(matched func(query string) bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if matched(r.URL.Query().Get("query")) {
			w.Header().Set("Retry-After", "0")
			http.Error(w, "request timed out", http.StatusGatewayTimeout)
			return
		}
		answerValue(w, 40)
	}
}

// measures reports whether query measures the volume of a rule over one of lines.
func measures(query string, lines ...string) bool {
	return !strings.HasPrefix(query, "count(") && slices.ContainsFunc(lines, func(l string) bool { return strings.Contains(query, l) })
}

// One measurement that times out skips its template, with the reason. Several in a row, or all of them,
// mean that Loki is down or too slow, and analyze fails rather than report nothing but skips.
func TestAnalyzeSkipsATemplateWhoseMeasurementTimesOut(t *testing.T) {
	for _, c := range []struct {
		name    string
		lines   []string
		slow    []string // the lines whose measurement times out
		skipped int
		err     string
	}{
		{"one", fiveTemplates, []string{"bravo"}, 1, ""},
		{"two in a row", fiveTemplates, []string{"bravo", "charlie"}, 2, ""},
		{"three, not in a row", fiveTemplates, []string{"alpha", "charlie", "echo"}, 3, ""},
		{"three in a row", fiveTemplates, []string{"bravo", "charlie", "delta"}, 0, "3 measurements in a row timed out"},
		{"all of two", fiveTemplates[:2], []string{"alpha", "bravo"}, 0, "every measurement timed out"},
	} {
		lk := analysedLogs(t, repeated(40, c.lines...), nil, timingOut(func(q string) bool { return measures(q, c.slow...) }))
		rep, err := Analyze(context.Background(), analyzeSetup(t, lk.URL), time.Now())
		if c.err != "" {
			if err == nil || !strings.Contains(err.Error(), c.err) {
				t.Errorf("%s: got %v, want %q", c.name, err, c.err)
			}
			continue
		}
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		if len(rep.Skipped) != c.skipped || len(rep.Recommendations) != len(c.lines)-c.skipped {
			t.Errorf("%s: %d recommendations, skipped %+v", c.name, len(rep.Recommendations), rep.Skipped)
		}
		for _, s := range rep.Skipped {
			if !measures(s.Template, c.slow...) || !strings.Contains(s.Reason, "timed out") || strings.Contains(s.Reason, "count_over_time") {
				t.Errorf("%s: skipped %+v", c.name, s)
			}
		}
	}
}

// A failure that is no timeout still ends the analysis.
func TestAnalyzeStopsWhenAMeasurementFails(t *testing.T) {
	lk := analysedLogs(t, repeated(40, fiveTemplates...), nil, func(w http.ResponseWriter, r *http.Request) {
		if measures(r.URL.Query().Get("query"), "bravo") {
			http.Error(w, "broken", http.StatusInternalServerError)
			return
		}
		answerValue(w, 40)
	})
	if _, err := Analyze(context.Background(), analyzeSetup(t, lk.URL), time.Now()); err == nil || !strings.Contains(err.Error(), "HTTP 500") {
		t.Fatalf("got %v", err)
	}
}

// When counting a service's streams times out, its rules are blocked: whether they would make a stream
// disappear is unknown.
func TestAnalyzeBlocksRulesWhoseStreamsCouldNotBeCounted(t *testing.T) {
	lk := analysedLogs(t, repeated(40, "heartbeat ok"), nil, timingOut(func(q string) bool { return strings.HasPrefix(q, "count(") }))
	rep, err := Analyze(context.Background(), analyzeSetup(t, lk.URL), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Recommendations) != 1 || rep.Recommendations[0].Action != "none" || !strings.Contains(strings.Join(rep.Recommendations[0].Blockers, "; "), "counting the streams of checkout timed out") {
		t.Fatalf("recommendations %+v", rep.Recommendations)
	}
}

// A count of a rule's lines by level that times out skips that rule's lines, and only them, and it
// counts towards the timeouts in a row that end the run.
func TestALevelCountThatTimesOutSkipsItsTemplate(t *testing.T) {
	byLevel := func(names ...string) func(string) bool {
		return func(q string) bool { return strings.Contains(q, "detected_level") && measures(q, names...) }
	}
	lk := analysedLogs(t, repeated(40, fiveTemplates...), nil, timingOut(byLevel("bravo")))
	rep, err := Analyze(context.Background(), analyzeSetup(t, lk.URL), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Recommendations) != 4 || len(rep.Skipped) != 1 || !measures(rep.Skipped[0].Template, "bravo") || !strings.Contains(rep.Skipped[0].Reason, "timed out") {
		t.Errorf("%d recommendations, skipped %+v", len(rep.Recommendations), rep.Skipped)
	}
	lk = analysedLogs(t, repeated(40, fiveTemplates...), nil, timingOut(byLevel("bravo", "charlie", "delta")))
	if _, err := Analyze(context.Background(), analyzeSetup(t, lk.URL), time.Now()); err == nil || !strings.Contains(err.Error(), "3 measurements in a row timed out") {
		t.Errorf("three in a row: %v", err)
	}
}
