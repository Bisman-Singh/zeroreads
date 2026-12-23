package app

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Bisman-Singh/zeroreads/internal/analyze"
)

// evidence.max_silence is how long the query log may go without a line. A longer silence is a gap that
// names the setting and what keeps the log from looking silent.
func TestMaxSilenceDecidesWhichHoleIsAGap(t *testing.T) {
	now := time.Now()
	for _, c := range []struct {
		window, limit, hole time.Duration // a limit of 0 leaves the setting at its default
		gap                 bool
	}{
		{24 * time.Hour, 0, 7 * time.Hour, true},
		{24 * time.Hour, 8 * time.Hour, 7 * time.Hour, false},
		{24 * time.Hour, 8 * time.Hour, 9 * time.Hour, true},
		{24 * time.Hour, 2 * time.Hour, 3 * time.Hour, true},
		{5 * 24 * time.Hour, 60 * time.Hour, 55 * time.Hour, false}, // longer than the read looks for
		{5 * 24 * time.Hour, 60 * time.Hour, 65 * time.Hour, true},
	} {
		from := now.Add(-c.window)
		lines := append(queriesEvery(from, from.Add(time.Hour), 10*time.Minute), queriesEvery(from.Add(time.Hour+c.hole), now, 10*time.Minute)...)
		cfg := verifyConfig(t, fakeOwnLogs(t, lines).URL)
		cfg.Evidence.Window.Duration = c.window
		limit := 6 * time.Hour
		if c.limit > 0 {
			limit = c.limit
			cfg.Evidence.MaxSilence.Duration = c.limit
		}
		_, _, gaps := cfg.evidence(context.Background(), now, []string{"checkout"}, &Report{})
		why := ""
		for _, g := range gaps {
			if g.Key == "querylog-silent" {
				why = g.Reason
			}
		}
		if (why != "") != c.gap {
			t.Errorf("hole %s with max_silence %s: gap %q", c.hole, limit, why)
		}
		if c.gap && (!strings.Contains(why, fmt.Sprintf("longer than evidence.max_silence of %s", limit)) || !strings.Contains(why, "A scheduled query, such as verify's own")) {
			t.Errorf("the gap must name the setting and the way out: %q", why)
		}
	}
}

// When no line of a query log that holds queries can be told to be one by its start, a silence cannot be
// found. That is a gap too, not a log without a silence.
func TestASilenceNobodyCanTellIsAGap(t *testing.T) {
	now := time.Now()
	lines := queriesEvery(now.Add(-time.Hour), now, 10*time.Minute)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		counted := lines
		if strings.Contains(r.URL.Query().Get("query"), "`^[ \\t]*") {
			counted = nil // the lines that show the log was written
		}
		answerRange(w, r, lines, counted)
	}))
	t.Cleanup(srv.Close)
	cfg := verifyConfig(t, srv.URL)
	cfg.Evidence.Window.Duration = time.Hour
	_, _, gaps := cfg.evidence(context.Background(), now, []string{"checkout"}, &Report{})
	for _, g := range gaps {
		if g.Key == "querylog-silent" && !g.Outage && strings.Contains(g.Reason, "what the shipper puts before each line") {
			return
		}
	}
	t.Errorf("gaps %+v", gaps)
}

// Nor does acknowledging a query log that cannot be read cover one that was read in part: Loki counts lines
// next to a silence that it does not answer with.
func TestAnAcknowledgedReadWithLinesLeftOutFailsTheCheck(t *testing.T) {
	now := time.Now()
	from := now.Add(-23 * time.Hour)
	first, middle, rest := queriesEvery(from, from.Add(time.Hour), 10*time.Minute), queriesEvery(from.Add(time.Hour), from.Add(4*time.Hour), 10*time.Minute), queriesEvery(from.Add(12*time.Hour), now, 10*time.Minute)
	read, counted := slices.Concat(first, rest), slices.Concat(first, middle, rest)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/loki/api/v1/query_range" {
			http.Error(w, "no rule groups found", http.StatusNotFound)
			return
		}
		answerRange(w, r, read, counted)
	}))
	t.Cleanup(srv.Close)
	for _, acknowledged := range []bool{false, true} {
		c := verifyConfig(t, srv.URL)
		c.Evidence.Window.Duration = 23 * time.Hour
		if acknowledged {
			c.Policy.Acknowledge = append(c.Policy.Acknowledge, "querylog-unreadable")
		}
		res, err := Verify(context.Background(), c, rulesFor(t, c, enforced("r-beat", "checkout", `\AINFO heartbeat ok\z`)), now, VerifyOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if len(res.Unchecked) != 1 || !strings.Contains(res.Unchecked[0], "Loki counts lines from") || strings.Contains(res.Unchecked[0], "policy.acknowledge does not cover") != acknowledged {
			t.Errorf("acknowledged %v: unchecked %q", acknowledged, res.Unchecked)
		}
	}
}

// analyze writes no rule from such a log either: whether the log reaches back far enough is unknown then,
// and so is how long it was silent.
func TestAnalyzeWritesNoRuleWhenLinesAreLeftOut(t *testing.T) {
	now := time.Now()
	from := now.Add(-23 * time.Hour)
	first, middle, rest := queriesEvery(from, from.Add(time.Hour), 10*time.Minute), queriesEvery(from.Add(time.Hour), from.Add(4*time.Hour), 10*time.Minute), queriesEvery(from.Add(12*time.Hour), now, 10*time.Minute)
	counted := slices.Concat(first, middle, rest)
	for _, leftOut := range []bool{false, true} {
		read := counted
		if leftOut {
			read = slices.Concat(first, rest)
		}
		lk := analysedLogs(t, repeated(40, "heartbeat ok"), nil, func(w http.ResponseWriter, _ *http.Request) { answerValue(w, 40) })
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/loki/api/v1/query_range" && strings.Contains(r.URL.Query().Get("query"), `{service_name="loki"}`) {
				answerRange(w, r, read, counted)
				return
			}
			lk.Config.Handler.ServeHTTP(w, r)
		}))
		t.Cleanup(srv.Close)
		c := analyzeSetup(t, srv.URL)
		c.Evidence.Window.Duration = 23 * time.Hour
		c.Policy.Acknowledge = append(c.Policy.Acknowledge, "querylog-unreadable", "querylog-silent")
		rep, err := Analyze(context.Background(), c, now)
		if err != nil {
			t.Fatal(err)
		}
		acts := slices.ContainsFunc(rep.Recommendations, func(r analyze.Recommendation) bool { return r.Action != "none" })
		open := slices.ContainsFunc(rep.Gaps, func(g analyze.Gap) bool { return g.Key == "querylog-unreadable" && !g.Acknowledged })
		if acts == leftOut || open != leftOut {
			t.Errorf("lines left out %v: recommendations %+v, gaps %+v, skipped %+v", leftOut, rep.Recommendations, rep.Gaps, rep.Skipped)
		}
	}
}
