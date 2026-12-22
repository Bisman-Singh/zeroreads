package app

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// An OpenSearch that cannot be reached, or whose audit log, monitors or saved objects answer 500, is
// an outage: verify must not revert on it. Each gap that reaches analysis says so.
func TestOpenSearchOutagesReachAnalysisAsOutages(t *testing.T) {
	down := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "upstream connect error", http.StatusInternalServerError)
	}))
	defer down.Close()
	partly := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/_resolve/index/") {
			w.Write([]byte(`{"indices":[{"name":"logs-checkout"}],"aliases":[],"data_streams":[]}`))
			return
		}
		http.Error(w, "upstream connect error", http.StatusInternalServerError)
	}))
	defer partly.Close()
	now := time.Now()
	for name, url := range map[string]string{"down": down.URL, "objects unreadable": partly.URL} {
		o := OpenSearchConfig{Name: "os", URL: url, AuditIndex: "security-auditlog-*", DashboardsIndex: ".kibana*", Indices: []string{"logs-{service}"}}
		_, gaps := o.evidence(context.Background(), now.Add(-time.Hour), now, 6*time.Hour, []string{"checkout"}, &Report{})
		unread := 0
		for _, g := range gaps {
			if !strings.HasSuffix(g.Key, "-unreadable") {
				continue // standing gaps about what OpenSearch never logs, outage or not
			}
			unread++
			if !g.Outage {
				t.Errorf("%s: gap %s is not an outage: %s", name, g.Key, g.Reason)
			}
		}
		if unread == 0 {
			t.Fatalf("%s: no unreadable gap in %+v", name, gaps)
		}
	}
}
