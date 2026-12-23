package app

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

// stuckRead is a Loki that answers the first pages of the query log like next does, and then no more.
func stuckRead(t *testing.T, next *httptest.Server, pages int) *httptest.Server {
	t.Helper()
	read := make(chan struct{}, pages)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if q := r.URL.Query().Get("query"); strings.Contains(q, "!~") && !strings.Contains(q, "count_over_time") {
			select {
			case read <- struct{}{}:
			default:
				<-r.Context().Done()
				return
			}
		}
		next.Config.Handler.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	return srv
}

// grafanaAlert is a Grafana whose only content is an alert rule that runs expr.
func grafanaAlert(t *testing.T, lokiURL, expr string) *httptest.Server {
	t.Helper()
	return grafanaAnswering(t, lokiURL, map[string]string{"/api/v1/provisioning/alert-rules": `[{"uid":"a1","title":"beats","folderUID":"f","ruleGroup":"g",` +
		`"data":[{"refId":"A","datasourceUid":"loki","model":{"refId":"A","expr":` + strconv.Quote(expr) + `}}]}]`})
}

// deadlineSetup is verifySetup with a deadline and the gap of these fake Grafanas acknowledged.
func deadlineSetup(t *testing.T, lokiURL, grafanaURL string, deadline time.Duration) (*Config, *RulesFile) {
	t.Helper()
	c, rf := verifySetup(t, lokiURL, grafanaURL, false)
	c.Policy.Acknowledge = append(c.Policy.Acknowledge, "grafana-queryhistory:"+grafanaHost(grafanaURL))
	c.Evaluation.Deadline.Duration = deadline
	return c, rf
}

func timedVerify(t *testing.T, c *Config, rf *RulesFile) *VerifyResult {
	t.Helper()
	start := time.Now()
	res, err := Verify(context.Background(), c, rf, time.Now(), VerifyOptions{})
	if err != nil {
		t.Fatal(err)
	}
	took := time.Since(start)
	t.Logf("took %v, unchecked %q", took, res.Unchecked)
	if took > c.deadline()+10*time.Second {
		t.Errorf("verify took %v with a deadline of %v", took, c.deadline())
	}
	return res
}

const heartbeats = `{service_name="checkout"} |= "heartbeat"`

// A query log too long to read before the deadline ends the read, not the run: verify could not look,
// says that reading took the time and what to change, and reverts nothing.
func TestSlowQueryLogEndsAtTheDeadline(t *testing.T) {
	lk := stuckRead(t, queryLogLoki(t), 0)
	c, rf := deadlineSetup(t, lk.URL, grafanaAnswering(t, lk.URL, nil).URL, 2*time.Second)
	res := timedVerify(t, c, rf)
	if len(res.Violations) != 0 || len(res.Keep.Rules) != len(rf.Rules) {
		t.Fatalf("a log not read to its end is not a reader: violations %v, kept %d", res.Violations, len(res.Keep.Rules))
	}
	if len(res.Unchecked) != 1 {
		t.Fatalf("unchecked %q", res.Unchecked)
	}
	for _, want := range []string{"querylog-unreadable", "reading the query log was stopped after 1.", "evaluation.deadline of 2s", "set a longer deadline", "evidence.window"} {
		if !strings.Contains(res.Unchecked[0], want) {
			t.Errorf("%q does not say %q", res.Unchecked[0], want)
		}
	}
}

// What Grafana stores is read and decided whatever the query log takes, and the reader it holds fails
// its rule.
func TestSlowQueryLogHidesNoStoredReader(t *testing.T) {
	lk := stuckRead(t, queryLogLoki(t), 0)
	c, rf := deadlineSetup(t, lk.URL, grafanaAlert(t, lk.URL, heartbeats).URL, 2*time.Second)
	res := timedVerify(t, c, rf)
	if v := violations(res); len(v) != 1 || !strings.Contains(v["hb"], "reads these lines") {
		t.Fatalf("violations %v", v)
	}
	if len(res.Unchecked) != 1 || !strings.Contains(res.Unchecked[0], "reading the query log was stopped") {
		t.Fatalf("unchecked %q", res.Unchecked)
	}
}

// The queries read before the deadline are readers too.
func TestSlowQueryLogKeepsTheReadersItRead(t *testing.T) {
	line := `level=info caller=metrics.go:285 component=frontend org_id=fake query_type=filter query=` + strconv.Quote(heartbeats)
	lines := []logLine{{time.Now().Add(-150 * time.Minute), line}}
	for i := range 600 { // more than the first page holds
		lines = append(lines, logLine{time.Now().Add(-time.Minute + time.Duration(i)*time.Millisecond), strings.Replace(line, "checkout", "auth", 1)})
	}
	lk := stuckRead(t, httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/loki/api/v1/query_range" {
			http.Error(w, "no rule groups found", http.StatusNotFound)
			return
		}
		answerRange(w, r, lines, lines)
	})), 1)
	c, rf := deadlineSetup(t, lk.URL, grafanaAnswering(t, lk.URL, nil).URL, 2*time.Second)
	c.Evidence.Window.Duration = 3 * time.Hour
	res := timedVerify(t, c, rf)
	if v := violations(res); len(v) != 1 || !strings.Contains(v["hb"], "reads these lines") {
		t.Fatalf("violations %v", v)
	}
	if len(res.Unchecked) != 1 || !strings.Contains(res.Unchecked[0], "reading the query log was stopped") {
		t.Fatalf("unchecked %q", res.Unchecked)
	}
}

// Stored queries are decided for every rule before the logged ones, so logged queries that take all the
// time to decide cannot hide the reader an alert rule is.
func TestSlowDecisionsHideNoStoredReader(t *testing.T) {
	lk := queryLogLoki(t, slowQueries(3)...)
	c, rf := deadlineSetup(t, lk.URL, grafanaAlert(t, lk.URL, `{service_name="checkout"} |= "cache refresh"`).URL, 2*time.Second)
	res := timedVerify(t, c, rf)
	if v := violations(res); !strings.Contains(v["cache"], "alertrule:a1/0 reads these lines") {
		t.Fatalf("violations %v", v)
	}
	if len(res.Unchecked) != 1 || !strings.Contains(res.Unchecked[0], "ran out before") {
		t.Fatalf("unchecked %q", res.Unchecked)
	}
}

// A Grafana that does not answer ends at the deadline too, and the gap names the setting.
func TestSlowGrafanaEndsAtTheDeadline(t *testing.T) {
	stuck := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { <-r.Context().Done() }))
	t.Cleanup(stuck.Close)
	c, rf := deadlineSetup(t, queryLogLoki(t, heartbeats).URL, stuck.URL, 2*time.Second)
	res := timedVerify(t, c, rf)
	if v := violations(res); len(v) != 1 || !strings.Contains(v["hb"], "reads these lines") {
		t.Fatalf("violations %v", v)
	}
	if len(res.Unchecked) != 1 || !strings.Contains(res.Unchecked[0], "grafana-unreadable") || !strings.Contains(res.Unchecked[0], "evaluation.deadline of 2s leaves 1.6s to read the evidence") {
		t.Fatalf("unchecked %q", res.Unchecked)
	}
}

// A read the deadline ended may have missed a reader. The config can accept a query log that cannot be
// read, not one that was read in part: verify could not look, and says so.
func TestAnUnfinishedReadIsNotGapsOnly(t *testing.T) {
	for _, stuck := range []bool{false, true} {
		lk := queryLogLoki(t)
		if stuck {
			lk = stuckRead(t, lk, 0)
		}
		c, rf := verifySetup(t, lk.URL, grafanaAnswering(t, lk.URL, nil).URL, false)
		c.Policy.Acknowledge = append(c.Policy.Acknowledge, "querylog-unreadable")
		c.Evaluation.Deadline.Duration = 5 * time.Second
		res := timedVerify(t, c, rf)
		want := 0
		if stuck {
			want = 1
		}
		if len(res.Violations) != len(rf.Rules) || len(res.Unchecked) != want {
			t.Fatalf("stuck %v: violations %v, unchecked %q", stuck, res.Violations, res.Unchecked)
		}
		if res.GapsOnly == stuck {
			t.Errorf("stuck %v: GapsOnly is %v", stuck, res.GapsOnly)
		}
	}
}

// Acknowledging every gap does not make a read the deadline cut short a passed check, and a reader found
// elsewhere still fails its rule.
func TestAnAcknowledgedReadCutShortFailsTheCheck(t *testing.T) {
	for _, stored := range []string{"", heartbeats} {
		lk := stuckRead(t, queryLogLoki(t), 0)
		grafana := grafanaAnswering(t, lk.URL, nil)
		if stored != "" {
			grafana = grafanaAlert(t, lk.URL, stored)
		}
		c, rf := deadlineSetup(t, lk.URL, grafana.URL, 2*time.Second)
		c.Policy.Acknowledge = append(c.Policy.Acknowledge, "querylog-unreadable")
		res := timedVerify(t, c, rf)
		if len(res.Unchecked) != 1 || !strings.Contains(res.Unchecked[0], "evaluation.deadline of 2s ended the reading") || !strings.Contains(res.Unchecked[0], "policy.acknowledge does not cover a read that was cut short") {
			t.Errorf("unchecked %q", res.Unchecked)
		}
		if v := violations(res); (stored != "") != (len(v) == 1) {
			t.Errorf("stored %q: violations %v", stored, v)
		}
	}
}
