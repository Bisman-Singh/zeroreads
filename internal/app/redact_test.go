package app

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// A refused write that echoes the request's Authorization header must not put the token in the
// rewrite's result, which is printed and written to files.
func TestRewriteErrorsHideAnEchoedToken(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "denied for "+r.Header.Get("Authorization"), http.StatusForbidden)
	}))
	defer srv.Close()
	t.Setenv("ZEROREADS_TEST_TOKEN", "zr-test-token-0123456789")
	c := &Config{Evidence: EvidenceConfig{Grafana: []GrafanaConfig{{URL: srv.URL, TokenEnv: "ZEROREADS_TEST_TOKEN", Datasources: []string{"loki"}}}}}
	err := c.grafanaDo(context.Background(), srv.URL, 1, http.MethodPost, "/api/dashboards/db", map[string]any{}, nil)
	if err == nil || strings.Contains(err.Error(), "zr-test-token-0123456789") || !strings.Contains(err.Error(), "denied for") {
		t.Fatalf("%v", err)
	}
}
