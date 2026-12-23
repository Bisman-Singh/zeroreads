package opensearch

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Bisman-Singh/zeroreads/internal/fetch"
)

// OpenSearch answers a search or a count with 200 from the shards that worked and counts the others in
// _shards.failed, or stops at its timeout with timed_out. Either answer is partial: what the other
// shards hold is unseen, so it must be a gap, also when two of five shards fail on every search.
func TestPartialAnswersAreGaps(t *testing.T) {
	srv := partialServer(t)
	c := &Client{Base: srv.URL}
	res := (&Reader{Client: c, AuditIndex: "security-auditlog-*", DashboardsIndex: ".kibana*"}).Read(context.Background(), time.Unix(1, 0), time.Now())
	keys := gapKeys(res)
	for _, k := range []string{"opensearch-audit-unreadable", "opensearch-dashboards-unreadable"} {
		if !strings.Contains(keys[k], "2 of 5 shards failed (node_disconnected) and the search timed out") {
			t.Errorf("%s: %q", k, keys[k])
		}
	}
	if len(res.Uses) != 0 {
		t.Errorf("uses read from a partial answer: %+v", res.Uses)
	}
	// A partial count cannot prove that no document lacks the service field, or that none is outside.
	scope, gaps, _ := c.VerifyScope(context.Background(), Scope{Indices: []string{"logs-a"}, ServiceField: "service.name", Service: "a"})
	if scope.ServiceField != "" || len(gaps) != 1 || gaps[0].Key != "opensearch-scope-unverified" || !strings.Contains(gaps[0].Reason, "shards failed") {
		t.Errorf("scope %+v, gaps %+v", scope, gaps)
	}
}

// What a partial answer or a failed request was for was not looked at: an outage, as when the whole
// cluster cannot be reached. An answer that arrived but does not decode is not one.
func TestUnansweredRequestsAreOutages(t *testing.T) {
	srv := partialServer(t)
	c := &Client{Base: srv.URL}
	res := (&Reader{Client: c, AuditIndex: "security-auditlog-*", DashboardsIndex: ".kibana*"}).Read(context.Background(), time.Unix(1, 0), time.Now())
	for _, g := range res.Gaps {
		if want := strings.HasSuffix(g.Key, "-unreadable"); g.Outage != want {
			t.Errorf("%s outage %v: %s", g.Key, g.Outage, g.Reason)
		}
	}
	_, gaps, _ := c.VerifyScope(context.Background(), Scope{Indices: []string{"logs-a"}, ServiceField: "service.name", Service: "a"})
	if len(gaps) != 1 || !gaps[0].Outage {
		t.Errorf("a partial count: %+v", gaps)
	}
	garbled := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, `{"hits":`) }))
	defer garbled.Close()
	res = (&Reader{Client: &Client{Base: garbled.URL}, AuditIndex: "security-auditlog-*", DashboardsIndex: ".kibana*"}).Read(context.Background(), time.Unix(1, 0), time.Now())
	for _, g := range res.Gaps {
		if g.Outage {
			t.Errorf("%s from an answer that does not decode is an outage: %s", g.Key, g.Reason)
		}
	}
}

// partialServer answers every search from three of five shards, timed out, and every count from three
// of five shards.
func partialServer(t *testing.T) *httptest.Server {
	t.Helper()
	first := float64(0)
	f := &fake{auditCfg: fullAudit, firstTS: &first, audit: []map[string]any{{"audit_request_layer": "REST", "audit_category": "AUTHENTICATED",
		"audit_rest_request_path": "/logs-other/_search", "audit_rest_request_method": "GET"}}}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "/_mapping/") {
			_, _ = io.WriteString(w, `{"logs-a":{"mappings":{"service.name":{"mapping":{"name":{"type":"keyword"}}}}}}`)
			return
		}
		if strings.HasSuffix(r.URL.Path, "/_count") {
			_, _ = io.WriteString(w, `{"count":0,"_shards":{"total":5,"successful":3,"failed":2}}`)
			return
		}
		rec := httptest.NewRecorder()
		f.ServeHTTP(rec, r)
		body, _ := io.ReadAll(rec.Body)
		var m map[string]any
		if strings.Contains(r.URL.Path, "_search") && json.Unmarshal(body, &m) == nil && rec.Code == http.StatusOK {
			m["timed_out"] = true
			m["_shards"] = map[string]any{"total": 5, "successful": 3, "failed": 2, "failures": []any{map[string]any{"reason": map[string]any{"type": "node_disconnected"}}}}
			body, _ = json.Marshal(m)
		}
		w.WriteHeader(rec.Code)
		_, _ = w.Write(body)
	}))
	t.Cleanup(srv.Close)
	return srv
}

// One failed shard is already a partial answer, without a timeout beside it.
func TestOneFailedShardIsPartial(t *testing.T) {
	if err := partial([]byte(`{"timed_out":false,"_shards":{"total":5,"successful":4,"skipped":0,"failed":1},"hits":{"hits":[]}}`)); err == nil ||
		!strings.Contains(err.Error(), "1 of 5 shards failed") {
		t.Fatalf("got %v", err)
	}
	if err := partial([]byte(`{"timed_out":false,"_shards":{"total":5,"successful":5,"skipped":0,"failed":0},"hits":{"hits":[]}}`)); err != nil {
		t.Fatalf("a whole answer: %v", err)
	}
}

// Shards that neither answered nor failed, as when a shard is still relocating, also make an answer
// partial; skipped shards held nothing to find. A shard count or timeout flag of another kind is an
// answer that could not be read, never a whole one.
func TestOtherPartialShapes(t *testing.T) {
	for _, c := range []struct {
		body, want string
		unreadable bool
	}{
		{`{"timed_out":false,"_shards":{"total":5,"successful":3,"skipped":0},"hits":{"hits":[]}}`, "only 3 of 5 shards answered", false},
		{`{"timed_out":false,"_shards":{"total":5,"successful":2,"skipped":3,"failed":0},"hits":{"hits":[]}}`, "", false},
		{`{"timed_out":false,"_shards":{"total":5,"successful":4,"skipped":0,"failed":0},"hits":{"hits":[]}}`, "only 4 of 5 shards answered", false},
		{`{"timed_out":"true","_shards":{"total":5,"successful":5,"failed":0},"hits":{"hits":[]}}`, "a string at timed_out where true or false belongs", true},
		{`{"timed_out":false,"_shards":{"total":5,"successful":5,"failed":"1"},"hits":{"hits":[]}}`, "a string at _shards.failed where a number belongs", true},
		{`{"timed_out":false,"_shards":"5 of 5","hits":{"hits":[]}}`, "a string at _shards where an object belongs", true},
		{`{"timed_out":false,"hits":{"hits":[]}}`, "", false},
	} {
		err := partial([]byte(c.body))
		switch {
		case c.want == "" && err != nil, c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)):
			t.Errorf("%s: %v, want %q", c.body, err, c.want)
		case err != nil && errors.Is(err, fetch.ErrUndecodable) != c.unreadable:
			t.Errorf("%s: %v could not be read %v, want %v", c.body, err, errors.Is(err, fetch.ErrUndecodable), c.unreadable)
		}
	}
}

// Only searches, scrolls and counts say how many shards answered. Another answer may be keyed by an
// index named like a shard field, and still reads whole.
func TestOnlySearchAnswersHaveShards(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"timed_out":{"mappings":{}},"_shards":{"mappings":{}}}`)
	}))
	defer srv.Close()
	var out map[string]any
	if err := (&Client{Base: srv.URL}).do(context.Background(), http.MethodGet, "/timed_out,_shards/_mapping/field/service.name", nil, &out); err != nil || len(out) != 2 {
		t.Fatalf("%v, %v", err, out)
	}
	for path, want := range map[string]bool{"/logs-*/_search?size=0": true, "/a/_count": true, "/_search/scroll": true, "/_plugins/_alerting/monitors/_search": true,
		"/_search/pipeline": false, "/a/_mapping/field/x": false, "/_resolve/index/*": false} {
		if searched(path) != want {
			t.Errorf("%s: searched %v", path, !want)
		}
	}
}
