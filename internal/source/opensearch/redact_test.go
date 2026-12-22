package opensearch

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// A refusal that echoes the request's credentials must not put them in the error, which becomes a
// gap reason in reports and step summaries.
func TestErrorsHideEchoedCredentials(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, pw, _ := r.BasicAuth()
		http.Error(w, "unauthorized: "+r.Header.Get("Authorization")+" "+pw, http.StatusUnauthorized)
	}))
	defer srv.Close()
	err := (&Client{Base: srv.URL, Username: "reader", Password: "zr-test-password-42"}).do(context.Background(), http.MethodGet, "/_cluster/health", nil, nil)
	if err == nil || strings.Contains(err.Error(), "zr-test-password-42") || strings.Contains(err.Error(), "Basic cmVhZGVy") || !strings.Contains(err.Error(), "unauthorized") {
		t.Fatalf("%v", err)
	}
}
