package app

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/Bisman-Singh/zeroreads/internal/source/loki"
)

// Only a query Loki cannot parse skips its template. Any other 400, such as a window longer than
// limits_config.max_query_length, would refuse every template the same way: the run stops and says
// why, instead of skipping everything.
func TestOtherBadRequestsStopTheAnalysis(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "the query time range exceeds the limit (query length: 721h0m0s, limit: 720h0m0s)", http.StatusBadRequest)
	}))
	defer srv.Close()
	c := &Config{Scope: ScopeConfig{LokiLabel: "service_name"}, Discovery: DiscoveryConfig{MinSamples: 20}}
	m := measure{lc: &loki.Client{Base: srv.URL}, svc: "checkout", window: time.Hour, end: time.Now()}
	var s []string
	for i := 0; i < 25; i++ {
		s = append(s, fmt.Sprintf("kept %d", i))
	}
	if _, skip, err := c.candidate(context.Background(), m, "kept <*>", s, nil); err == nil {
		t.Fatalf("a 400 that is not a parse error skipped the template: %+v", skip)
	}
}
