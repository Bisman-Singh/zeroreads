package loki

import (
	"context"
	"testing"
	"time"
)

const queryLine = `level=info caller=metrics.go:285 component=frontend org_id=fake query_type=filter query="{a=\"b\"} |= \"x\""`

// readSilences reads the query log of lines from start to end and returns its silences.
func readSilences(t *testing.T, lines []fakeLine, start, end time.Time) []Silence {
	t.Helper()
	srv, _ := queryLogFake(t, `{s="loki"}`, lines)
	res, err := (&QueryLog{Logs: &Client{Base: srv.URL}, Selector: `{s="loki"}`}).Read(context.Background(), start, end)
	if err != nil {
		t.Fatal(err)
	}
	return res.Silences
}

func onlySilence(t *testing.T, got []Silence, want Silence) {
	t.Helper()
	if len(got) != 1 || !got[0].Start.Equal(want.Start) || !got[0].End.Equal(want.End) {
		t.Fatalf("silences %v, want only %v", got, want)
	}
}

// A silence a little longer than the threshold is reported even when no whole hour of the clock is
// empty: counts come in steps of half the threshold, so 10:10 to 11:25 still holds an empty step.
func TestQueryLogFindsASilenceJustOverTheThreshold(t *testing.T) {
	start := time.Now().Add(-10 * time.Hour).Truncate(time.Hour)
	end := start.Add(10 * time.Hour)
	lines := []fakeLine{{"loki", start.Add(10 * time.Minute).UnixNano(), queryLine}}
	for at := start.Add(85 * time.Minute); at.Before(end); at = at.Add(20 * time.Minute) {
		lines = append(lines, fakeLine{"loki", at.UnixNano(), queryLine})
	}
	onlySilence(t, readSilences(t, lines, start, end), Silence{start.Add(10 * time.Minute).UTC(), start.Add(85 * time.Minute).UTC()})
}

// Silences are found from query-log lines only: Loki keeps logging other lines, such as flushes,
// while nothing writes the query log, and those must not hide the silence.
func TestQueryLogSilenceIgnoresLokisOtherLines(t *testing.T) {
	start := time.Now().Add(-10 * time.Hour).Truncate(time.Hour)
	end := start.Add(10 * time.Hour)
	flush := `level=info caller=flush.go:285 component=ingester msg="flushing stream" total_comp=1 avg_comp=1`
	var lines []fakeLine
	for at := start.Add(5 * time.Minute); at.Before(end); at = at.Add(10 * time.Minute) {
		lines = append(lines, fakeLine{"loki", at.UnixNano(), flush})
		if at.Before(start.Add(2*time.Hour)) || at.After(start.Add(5*time.Hour)) {
			lines = append(lines, fakeLine{"loki", at.UnixNano() + 1, queryLine})
		}
	}
	onlySilence(t, readSilences(t, lines, start, end), Silence{start.Add(115*time.Minute + 1).UTC(), start.Add(305*time.Minute + 1).UTC()})
}

// Loki's other lines quote a query's text. One that quotes caller=metrics.go, a tail or a pattern
// path is not a query-log line, so a query carrying that text cannot keep a lost query log alive.
func TestQueryLogSilenceIgnoresQuotedQueryLogText(t *testing.T) {
	start := time.Now().Add(-10 * time.Hour).Truncate(time.Hour)
	end := start.Add(10 * time.Hour)
	var lines []fakeLine
	for at := start.Add(5 * time.Minute); at.Before(end); at = at.Add(10 * time.Minute) {
		if at.Before(start.Add(2*time.Hour)) || at.After(start.Add(5*time.Hour)) {
			lines = append(lines, fakeLine{"loki", at.UnixNano(), queryLine})
			continue
		}
		for i, quoted := range []string{
			`level=info caller=roundtrip.go:364 org_id=fake msg="executing query" type=range query="{a=\"b\"} |= \"caller=metrics.go:285\"" length=1h0m0s`,
			`level=info caller=engine.go:263 component=querier org_id=fake msg="executing query" query="{a=\"b\"} |= \"starting to tail logs\""`,
			`level=info caller=handler.go:1 org_id=fake msg="query" query="{a=\"b\"} |= \" path=/loki/api/v1/patterns \""`,
		} {
			lines = append(lines, fakeLine{"loki", at.UnixNano() + int64(i), quoted})
		}
	}
	onlySilence(t, readSilences(t, lines, start, end), Silence{start.Add(115 * time.Minute).UTC(), start.Add(305 * time.Minute).UTC()})
}
