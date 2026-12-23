package opensearch

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

// readSilence reads a fake audit log with an entry every minute except in [from, to), whose first
// entry of any kind is at first.
func readSilence(t *testing.T, first, from, to, start, end time.Time) (Result, *fake) {
	t.Helper()
	ts := float64(first.UnixMilli())
	f := &fake{auditCfg: fullAudit, firstTS: &ts, silent: [2]time.Time{from, to}}
	srv := httptest.NewServer(f)
	defer srv.Close()
	return (&Reader{Client: &Client{Base: srv.URL}, AuditIndex: "security-auditlog-*", DashboardsIndex: ".kibana*"}).Read(context.Background(), start, end), f
}

// An audit log that is old enough can still miss hours inside the window: audit logging turned off
// and on again, or a day's index deleted. A stretch of six hours or more between two entries, or
// from the last entry to the end of the window, is a gap. It is measured between the entries
// themselves, so a silence of seven hours whose hours of the clock are partly busy is found too.
func TestAuditSilenceIsAGap(t *testing.T) {
	end := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	start := end.Add(-30 * 24 * time.Hour)
	day := time.Date(2026, 12, 19, 0, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		name     string
		from, to time.Time
		gap      string
	}{
		{"none", time.Time{}, time.Time{}, ""},
		{"five hours", end.Add(-48 * time.Hour), end.Add(-43 * time.Hour), ""},
		{"seven hours inside", end.Add(-48 * time.Hour), end.Add(-41 * time.Hour), "from 2026-12-19T11:59:00Z to 2026-12-19T19:00:00Z (7h1m0s)"},
		{"the last ten hours", end.Add(-10 * time.Hour), end.Add(time.Hour), "from 2026-12-21T01:59:00Z to 2026-12-21T12:00:00Z (10h1m0s)"},
		{"6h58m between 00:01 and 06:59", day.Add(time.Minute + time.Millisecond), day.Add(6*time.Hour + 59*time.Minute), "from 2026-12-19T00:01:00Z to 2026-12-19T06:59:00Z (6h58m0s)"},
		{"exactly six hours", day.Add(time.Minute + time.Millisecond), day.Add(6*time.Hour + time.Minute), "from 2026-12-19T00:01:00Z to 2026-12-19T06:01:00Z (6h0m0s)"},
		{"just over six hours", day.Add(time.Minute + time.Millisecond), day.Add(6*time.Hour + 2*time.Minute), "from 2026-12-19T00:01:00Z to 2026-12-19T06:02:00Z (6h1m0s)"},
		{"five hours fifty-nine", day.Add(time.Minute + time.Millisecond), day.Add(6 * time.Hour), ""},
	} {
		res, _ := readSilence(t, start.Add(-time.Hour), c.from, c.to, start, end)
		got := gapKeys(res)["opensearch-audit-silent"]
		if c.gap == "" && got != "" || c.gap != "" && !strings.Contains(got, c.gap) {
			t.Errorf("%s: gap %q, want %q", c.name, got, c.gap)
		}
		if w := gapKeys(res)["opensearch-audit-window"]; w != "" {
			t.Errorf("%s: a silence is not the window gap: %q", c.name, w)
		}
	}
}

// Each condition has its own key, so acknowledging a silence that is over never hides an audit log
// that is empty or starts late, and the reverse. A late start is the window gap's alone: the stretch
// before the log's first entry is not also a silence.
func TestAuditSilenceAndWindowHaveTheirOwnKeys(t *testing.T) {
	end := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	start := end.Add(-30 * 24 * time.Hour)
	for _, c := range []struct {
		name            string
		first, from, to time.Time
		window, silent  bool
	}{
		{"late start", start.Add(3 * time.Hour), start.Add(-time.Hour), start.Add(8 * time.Hour), true, false},
		{"late start, then a silence", start.Add(3 * time.Hour), end.Add(-48 * time.Hour), end.Add(-40 * time.Hour), true, true},
		{"late start, long before the first request", start.Add(3 * time.Hour), start.Add(-time.Hour), start.Add(10 * time.Hour), true, true},
		{"a silence only", start.Add(-time.Hour), end.Add(-48 * time.Hour), end.Add(-40 * time.Hour), false, true},
	} {
		res, _ := readSilence(t, c.first, c.from, c.to, start, end)
		keys := gapKeys(res)
		if (keys["opensearch-audit-window"] != "") != c.window || (keys["opensearch-audit-silent"] != "") != c.silent {
			t.Errorf("%s: window %q, silent %q", c.name, keys["opensearch-audit-window"], keys["opensearch-audit-silent"])
		}
	}
	f := &fake{auditCfg: fullAudit}
	srv := httptest.NewServer(f)
	defer srv.Close()
	keys := gapKeys((&Reader{Client: &Client{Base: srv.URL}, AuditIndex: "security-auditlog-*", DashboardsIndex: ".kibana*"}).Read(context.Background(), start, end))
	if keys["opensearch-audit-window"] != "the audit log is empty" || keys["opensearch-audit-silent"] != "" {
		t.Errorf("an empty log: window %q, silent %q", keys["opensearch-audit-window"], keys["opensearch-audit-silent"])
	}
}

// A window of more buckets than one request may ask for is counted in several requests, and a silence
// near its end is still found exactly.
func TestAuditSilenceOverALongWindow(t *testing.T) {
	end := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	start := end.Add(-4 * 366 * 24 * time.Hour)
	res, f := readSilence(t, start.Add(-time.Hour), end.Add(-48*time.Hour), end.Add(-40*time.Hour), start, end)
	if got := gapKeys(res)["opensearch-audit-silent"]; !strings.Contains(got, "from 2026-12-19T11:59:00Z to 2026-12-19T20:00:00Z") {
		t.Errorf("gap %q", got)
	}
	histograms := 0
	for _, q := range f.bodies {
		if strings.Contains(q, `"date_histogram"`) {
			histograms++
		}
	}
	if histograms != 2 {
		t.Errorf("%d histogram requests, want 2", histograms)
	}
}

// A histogram answer that leaves out a bucket, holds one nobody asked for, or does not say when a
// bucket's entries are cannot show the audit log was written: an answer that could not be read, never
// a pass. An answer with no buckets at all is checked beside the six-hour threshold.
func TestAuditSilenceNeedsEveryBucket(t *testing.T) {
	end := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	start := end.Add(-defaultSilence)
	second := start.Add(defaultSilence / 2)
	busy := `{"key":` + ms(second) + `,"doc_count":1,"first":{"value":` + ms(second) + `},"last":{"value":` + ms(second) + `}}`
	for name, buckets := range map[string]string{
		"one missing":   `[` + busy + `]`,
		"misaligned":    `[{"key":` + ms(start.Add(time.Minute)) + `,"doc_count":1},` + busy + `]`,
		"twice":         `[` + busy + `,` + busy + `]`,
		"no times":      `[{"key":` + ms(start) + `,"doc_count":1},` + busy + `]`,
		"times outside": `[{"key":` + ms(start) + `,"doc_count":1,"first":{"value":` + ms(second) + `},"last":{"value":` + ms(second) + `}},` + busy + `]`,
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			io.WriteString(w, `{"timed_out":false,"_shards":{"total":1,"successful":1,"failed":0},"aggregations":{"entries":{"buckets":`+buckets+`}}}`)
		}))
		var res Result
		err := (&Reader{Client: &Client{Base: srv.URL}, AuditIndex: "security-auditlog-*"}).checkAuditSilence(context.Background(), start, end, &res)
		srv.Close()
		if err == nil || !strings.Contains(err.Error(), "the answer could not be read") {
			t.Errorf("%s: %v, gaps %+v", name, err, res.Gaps)
		}
	}
}

func ms(t time.Time) string { return strconv.FormatInt(t.UnixMilli(), 10) }

// MaxSilence decides which stretch is a gap, and what the entries are grouped by: never so coarsely
// that a silence hides inside a bucket, nor in more buckets than one request may ask for.
func TestMaxSilenceSetsTheThreshold(t *testing.T) {
	end := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		name                string
		limit, window, hole time.Duration
		requests            int
		gap                 string // "" when the hole is allowed
	}{
		{"the default", 0, 30 * 24 * time.Hour, 7 * time.Hour, 1, "(7h0m0s), with evidence.max_silence at 6h0m0s"},
		{"the default, allowed", 0, 30 * 24 * time.Hour, 5 * time.Hour, 1, ""},
		{"longer", 10 * time.Hour, 30 * 24 * time.Hour, 9 * time.Hour, 1, ""},
		{"longer, reached", 10 * time.Hour, 30 * 24 * time.Hour, 10 * time.Hour, 1, "(10h0m0s), with evidence.max_silence at 10h0m0s"},
		{"shorter", 2 * time.Hour, 30 * 24 * time.Hour, 3 * time.Hour, 1, "(3h0m0s), with evidence.max_silence at 2h0m0s"},
		{"no whole number of minutes", 95 * time.Second, 24 * time.Hour, 2 * time.Minute, 1, "(2m0s), with evidence.max_silence at 1m35s"},
		{"the shortest, several requests", 61 * time.Second, 7 * 24 * time.Hour, 3 * time.Minute, 2, "(3m0s), with evidence.max_silence at 1m1s"},
		{"days", 5 * 24 * time.Hour, 30 * 24 * time.Hour, 6 * 24 * time.Hour, 1, "(144h0m0s), with evidence.max_silence at 120h0m0s"},
		{"days, allowed", 5 * 24 * time.Hour, 30 * 24 * time.Hour, 4 * 24 * time.Hour, 1, ""},
		{"longer than the window", 400 * 24 * time.Hour, 30 * 24 * time.Hour, 20 * 24 * time.Hour, 1, ""},
	} {
		start := end.Add(-c.window)
		from := start.Add(c.window / 4).Truncate(time.Minute)
		old := float64(start.Add(-time.Hour).UnixMilli())
		f := &fake{auditCfg: fullAudit, firstTS: &old, silent: [2]time.Time{from.Add(time.Millisecond), from.Add(c.hole)}}
		srv := httptest.NewServer(f)
		res := (&Reader{Client: &Client{Base: srv.URL}, AuditIndex: "security-auditlog-*", DashboardsIndex: ".kibana*", MaxSilence: c.limit}).Read(context.Background(), start, end)
		srv.Close()
		keys := gapKeys(res)
		if got := keys["opensearch-audit-silent"]; (got != "") != (c.gap != "") || !strings.Contains(got, c.gap) {
			t.Errorf("%s: gap %q, want %q", c.name, got, c.gap)
		}
		if got := keys["opensearch-audit-unreadable"]; got != "" {
			t.Errorf("%s: %s", c.name, got)
		}
		histograms := 0
		for _, q := range f.bodies {
			if strings.Contains(q, `"date_histogram"`) {
				histograms++
			}
		}
		if histograms != c.requests {
			t.Errorf("%s: %d histogram requests, want %d", c.name, histograms, c.requests)
		}
	}
}

// The gap says what keeps the log from looking silent. The analyzer's own requests do, so the
// histogram must not leave them out.
func TestAuditSilenceCountsTheAnalyzersOwnRequests(t *testing.T) {
	end := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	start := end.Add(-24 * time.Hour)
	res, f := readSilence(t, start.Add(-time.Hour), end.Add(-10*time.Hour), end.Add(time.Hour), start, end)
	if got := gapKeys(res)["opensearch-audit-silent"]; !strings.Contains(got, "a scheduled verify's own") || !strings.Contains(got, "if it records them") {
		t.Errorf("gap %q", got)
	}
	for _, q := range f.bodies {
		if strings.Contains(q, `"date_histogram"`) && strings.Contains(strings.ToLower(q), strings.ToLower(Header)) {
			t.Errorf("the histogram filters on the analyzer's header: %s", q)
		}
	}
}
