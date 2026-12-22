package app

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// storedLine is one line of the one stream storedLoki holds.
type storedLine struct {
	at   time.Time
	text string
}

var (
	rangeSeconds = regexp.MustCompile(`\[(\d+)s\]`)
	lineFilter   = regexp.MustCompile("(\\|~|!~) `([^`]*)`")
)

// storedLoki answers the queries analyze sends about one service of plain lines, oldest first.
func storedLoki(t *testing.T, lines []storedLine) *httptest.Server {
	t.Helper()
	selected := func(query string, from, to time.Time) []storedLine {
		var out []storedLine
		filters := lineFilter.FindAllStringSubmatch(query, -1)
	next:
		for _, l := range lines {
			if l.at.Before(from) || !l.at.Before(to) {
				continue
			}
			for _, f := range filters {
				if regexp.MustCompile(f[2]).MatchString(l.text) != (f[1] == "|~") {
					continue next
				}
			}
			out = append(out, l)
		}
		return out
	}
	nanos := func(s string) time.Time {
		n, _ := strconv.ParseInt(s, 10, 64)
		return time.Unix(0, n)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		query := q.Get("query")
		switch r.URL.Path {
		case "/loki/api/v1/labels":
			_, _ = io.WriteString(w, `{"status":"success","data":["service_name"]}`)
		case "/loki/api/v1/query":
			secs, _ := strconv.Atoi(rangeSeconds.FindStringSubmatch(query)[1])
			at := nanos(q.Get("time"))
			got := selected(query, at.Add(-time.Duration(secs)*time.Second), at)
			v := len(got)
			switch {
			case strings.HasPrefix(query, "count(") && v > 0:
				v = 1 // one stream
			case strings.Contains(query, "bytes_over_time"):
				v = 0
				for _, l := range got {
					v += len(l.text)
				}
			}
			_, _ = fmt.Fprintf(w, `{"status":"success","data":{"resultType":"vector","result":[{"metric":{},"value":[1,"%d"]}]}}`, v)
		case "/loki/api/v1/query_range":
			got := selected(query, nanos(q.Get("start")), nanos(q.Get("end")))
			if limit, _ := strconv.Atoi(q.Get("limit")); len(got) > limit {
				if q.Get("direction") == "backward" {
					got = got[len(got)-limit:]
				} else {
					got = got[:limit]
				}
			}
			values := [][2]string{}
			for _, l := range got {
				values = append(values, [2]string{strconv.FormatInt(l.at.UnixNano(), 10), l.text})
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"status": "success", "data": map[string]any{"resultType": "streams",
				"result": []any{map[string]any{"stream": map[string]string{"service_name": "s"}, "values": values}}}})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

// spread gives n times of day evenly over [from, to).
func spread(n int, from, to time.Time) []time.Time {
	out := make([]time.Time, n)
	for i := range out {
		out[i] = from.Add(to.Sub(from) * time.Duration(i) / time.Duration(n))
	}
	return out
}

// analysed runs analyze over the lines with every evidence gap acknowledged, and writes its report.
func analysed(t *testing.T, action string, lines []storedLine) (rep *Report, dir string) {
	t.Helper()
	slices.SortStableFunc(lines, func(a, b storedLine) int { return a.at.Compare(b.at) })
	pipeline := filepath.Join(t.TempDir(), "collector.yaml")
	if err := os.WriteFile(pipeline, []byte("receivers: {otlp: {}}\nexporters: {otlp_http/loki: {}, debug: {}}\nservice: {pipelines: {logs: {receivers: [otlp], exporters: [otlp_http/loki]}}}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := LoadConfig(write(t, "loki: {url: '"+storedLoki(t, lines).URL+"'}\nscope: {services: [s]}\nevidence: {query_log: {enabled: false}, ruler: false}\n"+
		"collector: {config_files: ['"+pipeline+"'], pipeline: logs, measure_exporters: [debug], aggregate_exporters: [debug], sinks: {otlp_http/loki: {loki: true}}}\n"+
		"pricing: {per_gb: 1000000}\npolicy: {actions: ["+action+"], acknowledge: [querylog-disabled, ruler-not-checked, grafana-not-configured]}\n"))
	if err != nil {
		t.Fatal(err)
	}
	if rep, err = Analyze(context.Background(), c, madeAt); err != nil {
		t.Fatal(err)
	}
	dir = t.TempDir()
	if err := WriteReport(dir, c, rep); err != nil {
		t.Fatal(err)
	}
	return rep, dir
}

// A line repeated among others of its shape gets a rule of its own beside the rule for the shape. The
// lines both match are counted once, and emit accepts the rules.
func TestAnalyzeCountsALineOfTwoRulesOnce(t *testing.T) {
	day := madeAt.Add(-24 * time.Hour)
	var lines []storedLine
	for i, at := range spread(30, day.Add(5*time.Minute), day.Add(6*time.Minute)) {
		lines = append(lines, storedLine{at, "bf segment flushed"}, storedLine{madeAt.Add(-time.Duration(i+1) * time.Minute), "ERROR kept"})
	}
	for i, at := range spread(1000, day.Add(10*time.Minute), madeAt.Add(-time.Minute)) {
		lines = append(lines, storedLine{at, "bf segment flushed"}, storedLine{at.Add(time.Second), fmt.Sprintf("%02x segment flushed", i*7%256)})
	}
	rep, dir := analysed(t, "aggregate", lines)
	shape := regexp.MustCompile(`segment flushed`)
	over := 0
	for _, r := range rep.Recommendations {
		if shape.MatchString(r.Candidate.Template) {
			over++
		}
	}
	if over != 2 {
		t.Fatalf("want two rules over the flushed lines, got %d of %+v", over, rep.Recommendations)
	}
	if want := float64(2030 * len("bf segment flushed")); rep.RemovedPerDay != want {
		t.Errorf("removes %g bytes a day, and the service holds %g such bytes", rep.RemovedPerDay, want)
	}
	if want := 30 * 2030 * 18 / 1e9 * 1e6; rep.MonthlyCost < want-0.01 || rep.MonthlyCost > want+0.01 {
		t.Errorf("costs %g a month, want %g", rep.MonthlyCost, want)
	}
	rf, err := LoadRules(filepath.Join(dir, "rules.json"))
	if err != nil {
		t.Fatalf("the rules analyze wrote: %v", err)
	}
	if len(rf.Rules) != 1 {
		t.Fatalf("%d rules act", len(rf.Rules))
	}
}

// analyze reads from Loki that a service logged for an hour of the day, and the report says so.
func TestAnalyzeNamesAServiceThatLoggedForAnHour(t *testing.T) {
	var lines []storedLine
	for i, at := range spread(1000, madeAt.Add(-time.Hour), madeAt.Add(-time.Minute)) {
		lines = append(lines, storedLine{at, fmt.Sprintf("poll queue size %d", i)})
		if i%100 == 0 {
			lines = append(lines, storedLine{at.Add(time.Second), "ERROR kept"})
		}
	}
	rep, _ := analysed(t, "aggregate", lines)
	contains(t, Markdown(rep), "Some services logged in less than half of the last 24h0m0s: `s`.")
}
