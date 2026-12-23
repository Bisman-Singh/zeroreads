package app

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"strings"
	"testing"
	"time"
)

// When every reader was checked and only drift could not be measured, verify says that, not that the
// rules could not be checked. It still fails the check, and reverts nothing.
func TestDriftUnmeasuredAloneSaysWhatWasNotChecked(t *testing.T) {
	lk := queryLogLoki(t) // answers query_range; the instant queries drift sends get 404
	c, rf := verifySetup(t, lk.URL, grafanaAnswering(t, lk.URL, nil).URL, false)
	c.Policy.Acknowledge = append(c.Policy.Acknowledge, "grafana-queryhistory:"+grafanaHost(c.Evidence.Grafana[0].URL))
	res, err := Verify(context.Background(), c, rf, time.Now(), VerifyOptions{Drift: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Violations) != 0 || len(res.Unchecked) != 0 || !strings.Contains(res.DriftUnmeasured, "404") || len(res.Keep.Rules) != len(rf.Rules) {
		t.Fatalf("violations %+v, unchecked %q, drift %q, kept %d", res.Violations, res.Unchecked, res.DriftUnmeasured, len(res.Keep.Rules))
	}
	s := StepSummary(res, len(rf.Rules))
	if !strings.Contains(s, "The readers of all 2 enforced rules were checked and none is unsafe, but drift could not be measured.") ||
		!strings.Contains(s, "404") || strings.Contains(s, "Could not check") {
		t.Fatalf("summary:\n%s", s)
	}
}

// Beside an outage or a violation, the reason drift could not be measured is listed under its own
// heading, apart from the evidence that could not be read.
func TestDriftUnmeasuredBesideOtherFindings(t *testing.T) {
	res := &VerifyResult{Unchecked: []string{"evidence gap \"ruler-unreadable\": loki: HTTP 500"}, DriftUnmeasured: "rule hb: loki: HTTP 404"}
	s := StepSummary(res, 2)
	if !strings.Contains(s, "Could not check the 2 enforced rules") || !strings.Contains(s, "Drift could not be measured:") ||
		strings.Index(s, "ruler-unreadable") > strings.Index(s, "Drift could not be measured:") {
		t.Fatalf("summary:\n%s", s)
	}
}

// Drift reads the analysed Loki. When that Loki is down but the query log, kept elsewhere, shows a
// reader, the reader still fails its rule: drift failing must not end verify with an error.
func TestVerifyDriftOutageKeepsProvenReaders(t *testing.T) {
	c, rf := verifySetup(t, down(t).URL, down(t).URL, false)
	c.Evidence.QueryLog.URL = queryLogLoki(t, `{service_name="checkout"} |= "heartbeat"`).URL
	res, err := Verify(context.Background(), c, rf, time.Now(), VerifyOptions{Drift: true})
	if err != nil {
		t.Fatalf("drift failing hid the readers found elsewhere: %v", err)
	}
	if v := violations(res); !strings.Contains(v["hb"], "reads these lines") {
		t.Fatalf("violations %v", v)
	}
	if res.DriftUnmeasured == "" || strings.Contains(strings.Join(res.Unchecked, "; "), "drift") {
		t.Fatalf("drift unmeasured %q, unchecked %q", res.DriftUnmeasured, res.Unchecked)
	}
}

// slowInstant is inner with each instant query, which drift sends and the evidence does not, answered
// empty after a delay.
func slowInstant(t *testing.T, inner *httptest.Server, by time.Duration) *httptest.Server {
	t.Helper()
	base, err := url.Parse(inner.URL)
	if err != nil {
		t.Fatal(err)
	}
	proxy := httputil.NewSingleHostReverseProxy(base)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/loki/api/v1/query" {
			proxy.ServeHTTP(w, r)
			return
		}
		select {
		case <-time.After(by):
		case <-r.Context().Done():
			return
		}
		_, _ = io.WriteString(w, `{"status":"success","data":{"resultType":"vector","result":[]}}`)
	}))
	t.Cleanup(srv.Close)
	return srv
}

// Drift gets only the time the decisions leave. A Loki too slow for it cannot hide a reader, and
// cannot keep verify past its deadline: drift is then not measured.
func TestSlowDriftHidesNoReaderAndEndsAtTheDeadline(t *testing.T) {
	lk := slowInstant(t, queryLogLoki(t, `{service_name="checkout"} |= "heartbeat"`), 20*time.Second)
	c, rf := verifySetup(t, lk.URL, grafanaAnswering(t, lk.URL, nil).URL, false)
	c.Policy.Acknowledge = append(c.Policy.Acknowledge, "grafana-queryhistory:"+grafanaHost(c.Evidence.Grafana[0].URL))
	c.Evaluation.Deadline.Duration = 5 * time.Second
	start := time.Now()
	res, err := Verify(context.Background(), c, rf, time.Now(), VerifyOptions{Drift: true})
	took := time.Since(start)
	if err != nil {
		t.Fatal(err)
	}
	if v := violations(res); len(v) != 1 || !strings.Contains(v["hb"], "reads these lines") || len(res.Unchecked) != 0 {
		t.Errorf("violations %v, unchecked %q", v, res.Unchecked)
	}
	if !strings.Contains(res.DriftUnmeasured, "evaluation.deadline of 5s ran out") {
		t.Errorf("drift unmeasured %q", res.DriftUnmeasured)
	}
	if took > 18*time.Second {
		t.Errorf("verify took %v with a 5s deadline", took)
	}
}
