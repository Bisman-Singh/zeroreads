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

// A Grafana answer that does not decode is named in words, not in Go's type names, and no value of it
// is quoted.
func TestRewriteDecodeErrorsAreWords(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`["secret panel title"]`))
	}))
	defer srv.Close()
	c := &Config{Evidence: EvidenceConfig{Grafana: []GrafanaConfig{{URL: srv.URL, Datasources: []string{"loki"}}}}}
	var obj map[string]any
	err := c.grafanaDo(context.Background(), srv.URL, 1, http.MethodGet, "/api/dashboards/uid/d", nil, &obj)
	if err == nil || err.Error() != "grafana GET /api/dashboards/uid/d: the answer could not be read: it holds a list at the top level where an object belongs" {
		t.Fatalf("%v", err)
	}
}
