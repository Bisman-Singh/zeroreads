package loki

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// A refusal that echoes the request's Authorization header must not put the token in the error,
// which becomes a gap reason in reports and step summaries.
func TestErrorsHideAnEchoedToken(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "no org id; got "+r.Header.Get("Authorization"), http.StatusUnauthorized)
	}))
	defer srv.Close()
	_, err := (&Client{Base: srv.URL, BearerToken: "zr-test-token-0123456789"}).RuleNamespace(context.Background(), "ns")
	if err == nil || strings.Contains(err.Error(), "zr-test-token-0123456789") || !strings.Contains(err.Error(), "no org id") {
		t.Fatalf("%v", err)
	}
}
