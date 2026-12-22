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
)

// analysedLogs is a Loki that stores lines for service checkout, beside a query log holding queries.
// instant answers every instant query: the counts and sums analyze measures volumes with.
func analysedLogs(t *testing.T, lines, queries []string, instant http.HandlerFunc) *httptest.Server {
	t.Helper()
	at := time.Now().Add(-30 * time.Minute)
	var stored []logLine
	for i, l := range lines {
		stored = append(stored, logLine{at.Add(time.Duration(i) * time.Second), l})
	}
	log := queryLogLoki(t, queries...)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/loki/api/v1/query":
			instant(w, r)
		case r.URL.Path == "/loki/api/v1/labels":
			_, _ = w.Write([]byte(`{"status":"success","data":["service_name"]}`))
		case r.URL.Path == "/loki/api/v1/query_range" && strings.HasPrefix(r.URL.Query().Get("query"), `{service_name="checkout"}`):
			answerRange(w, r, stored, stored)
		default:
			log.Config.Handler.ServeHTTP(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

// answerValue answers an instant query with one series of value v.
func answerValue(w http.ResponseWriter, v int) {
	_ = json.NewEncoder(w).Encode(map[string]any{"status": "success", "data": map[string]any{"resultType": "vector",
		"result": []any{map[string]any{"metric": map[string]string{}, "value": []any{1, fmt.Sprint(v)}}}}})
}

// analyzeSetup is a config that analyses checkout in lokiURL, with every gap no test can close
// acknowledged.
func analyzeSetup(t *testing.T, lokiURL string) *Config {
	t.Helper()
	c, _ := verifySetup(t, lokiURL, grafanaAnswering(t, lokiURL, nil).URL, false)
	c.Discovery.Slices = 1
	c.Policy.Acknowledge = append(c.Policy.Acknowledge, "grafana-queryhistory:"+grafanaHost(c.Evidence.Grafana[0].URL))
	return c
}

// repeated is n copies of each line.
func repeated(n int, lines ...string) []string {
	var out []string
	for _, l := range lines {
		for range n {
			out = append(out, l)
		}
	}
	return out
}

// Sampling and measuring take as long as the logs are large. They must not use up the time to decide
// in: a query about another service would then count as a reader, and no rule would act.
func TestAnalyzeDecidesHoweverLongDiscoveryTook(t *testing.T) {
	lk := analysedLogs(t, repeated(40, "heartbeat ok"), []string{`{service_name="auth"} |= "login"`}, func(w http.ResponseWriter, _ *http.Request) {
		time.Sleep(time.Second)
		answerValue(w, 40)
	})
	c := analyzeSetup(t, lk.URL)
	c.Evaluation.Deadline.Duration = 2 * time.Second // discovery alone sends three instant queries
	rep, err := Analyze(context.Background(), c, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Recommendations) != 1 || rep.Recommendations[0].Action == "none" {
		t.Fatalf("recommendations %+v, skipped %+v, gaps %+v, notes %q", rep.Recommendations, rep.Skipped, rep.Gaps, rep.Notes)
	}
}
