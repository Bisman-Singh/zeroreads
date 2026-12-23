package loki

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

const queryLine = `level=info caller=metrics.go:285 component=frontend org_id=fake query_type=filter query="{a=\"b\"} |= \"x\""`

// readSilences reads the query log of lines from start to end and returns its silences.
func readSilences(t *testing.T, lines []fakeLine, start, end time.Time) []Silence {
	t.Helper()
	return readLogOf(t, lines, start, end).Silences
}

func readLogOf(t *testing.T, lines []fakeLine, start, end time.Time) Result {
	t.Helper()
	srv, _ := queryLogFake(t, `{s="loki"}`, lines)
	res, err := (&QueryLog{Logs: &Client{Base: srv.URL}, Selector: `{s="loki"}`}).Read(context.Background(), start, end)
	if err != nil {
		t.Fatal(err)
	}
	return res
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

// What a shipper puts before Loki's own keys does not hide that the log was written: a hole in lines of
// any of these shapes is a silence.
func TestQueryLogSilenceInLinesAShipperChanged(t *testing.T) {
	start := time.Now().Add(-10 * time.Hour).Truncate(time.Hour)
	end := start.Add(10 * time.Hour)
	const tail = `level=info ts=2026-12-22T17:18:20Z caller=tail.go:41 org_id=büro msg="starting to tail logs" tenant=büro selectors="{app=\"pay\"}"`
	const patterns = `level=info caller=stats.go:9 org_id="a b" msg="query stats" component=frontend method=GET path=/loki/api/v1/patterns param_query="{app=\"pay\"}"`
	for name, line := range map[string]string{
		"nothing":            queryLine,
		"a leading space":    " " + queryLine,
		"compose":            "loki-1  | " + queryLine,
		"a tab":              "loki-0\t" + queryLine,
		"cri":                "2026-12-22T17:18:20.97926Z stderr F " + queryLine,
		"a quoted time":      `time="2026-12-22 17:18" ` + queryLine,
		"an escaped quote":   `note="say \"caller=x\" twice" ` + queryLine,
		"letters":            "host=büro d=1µs " + queryLine,
		"msg and path first": "msg=x path=/var/log " + queryLine,
		"an empty value":     "pod= " + queryLine,
		"a carriage return":  queryLine + "\r",
		"a tail":             tail,
		"a shipped tail":     "loki-1  | " + tail,
		"patterns":           patterns,
		"shipped patterns":   "\t" + patterns,
	} {
		var lines []fakeLine
		for at := start.Add(5 * time.Minute); at.Before(end); at = at.Add(10 * time.Minute) {
			if at.Before(start.Add(2*time.Hour)) || at.After(start.Add(5*time.Hour)) {
				lines = append(lines, fakeLine{"loki", at.UnixNano(), line})
			}
		}
		t.Run(name, func(t *testing.T) {
			res := readLogOf(t, lines, start, end)
			onlySilence(t, res.Silences, Silence{start.Add(115 * time.Minute).UTC(), start.Add(305 * time.Minute).UTC()})
			if res.SilenceUnknown {
				t.Error("the silence is called unknown")
			}
		})
	}
}

// A line that quotes a query-log line, or whose client's tags look like one, shows nothing, whatever
// stands before it.
func TestLinesThatOnlyQuoteAQueryAreNotAlive(t *testing.T) {
	for _, line := range []string{
		`level=info caller=roundtrip.go:364 org_id=fake msg="executing query" query="{a=\"b\"} |= \"caller=metrics.go\"" caller=metrics.go msg="starting to tail logs" path=/loki/api/v1/patterns `,
		`caller=roundtrip.go:364 msg="executing query" query="x" caller=metrics.go:285 source=grafana`,
		`loki-1  | level=info	caller=engine.go:2 msg="executing query" caller=metrics.go:285`,
		`time="2026" note="caller=metrics.go:285 query=x"`,
		`note="caller=metrics.go:285 cut`,
		`log="level=info "caller=metrics.go:285`,
		`{"log":"level=info caller=metrics.go:285 component=frontend"}`,
		`level=info caller=http.go:1 org_id="a caller=metrics.go" msg="x" query=" path=/loki/api/v1/patterns "`,
		`level=info caller=http.go:1 msg="GET" path=/x path=/loki/api/v1/patterns `,
	} {
		if queryLogLine.MatchString(line) && liveRe.MatchString(line) {
			t.Errorf("alive: %s", line)
		}
	}
}

// When queries are read and no line has a shape the log's life is told by, whether it was silent is
// unknown, and that is said.
func TestSilenceIsUnknownWhenNoLineShowsLife(t *testing.T) {
	start := time.Now().Add(-10 * time.Hour).Truncate(time.Hour)
	end := start.Add(10 * time.Hour)
	odd := []fakeLine{{"loki", start.Add(time.Minute).UnixNano(), "cat=1 " + queryLine}}
	if res := readLogOf(t, odd, start, end); !res.SilenceUnknown || len(res.Queries) != 1 {
		t.Errorf("unknown %v, %d queries", res.SilenceUnknown, len(res.Queries))
	}
	if res := readLogOf(t, nil, start, end); res.SilenceUnknown {
		t.Error("an empty log is the window check's")
	}
}

// A silence is measured from the lines in the steps next to it. When those lines were counted and
// cannot be read, the silence is unknown, and the read fails.
func TestASilenceNextToLinesThatCannotBeReadFails(t *testing.T) {
	h := time.Now().Truncate(time.Hour).Add(-6 * time.Hour)
	at := func(d time.Duration) fakeLine { return fakeLine{"loki", h.Add(d).UnixNano(), queryLine} }
	early, later := at(70*time.Minute), at(5*time.Hour)
	for name, read := range map[string][]fakeLine{"all": {early, later}, "not the one before": {later}, "none": nil} {
		calls := 0
		counts, lines := fakeLokiHandler(t, []fakeLine{early, later}, &calls), fakeLokiHandler(t, read, &calls)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Query().Get("step") != "" {
				counts(w, r)
				return
			}
			lines(w, r)
		}))
		q := &QueryLog{Logs: &Client{Base: srv.URL}, Selector: `{s="loki"}`, Silence: time.Hour}
		got, _, err := q.silences(context.Background(), h.Add(time.Minute), h.Add(5*time.Hour+10*time.Minute))
		srv.Close()
		var left *LeftOutError
		if whole := len(read) == 2; whole == errors.As(err, &left) || whole && len(got) != 1 {
			t.Errorf("%s read: silences %v, error %v", name, got, err)
		}
	}
}
