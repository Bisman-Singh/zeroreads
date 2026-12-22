package opensearch

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// OpenSearch answers a search or a count with 200 from the shards that worked and counts the others in
// _shards.failed, or stops at its timeout with timed_out. Either answer is partial: what the other
// shards hold is unseen, so it must be a gap. Found by the bug hunt: two of five shards failed on every
// search and no gap said so.
func TestPartialAnswersAreGaps(t *testing.T) {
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
	defer srv.Close()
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
