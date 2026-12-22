package loki

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"testing"
	"time"
)

// A query that ran too long, for the client or for Loki, timed out. A failed query and a server that
// cannot be reached did not.
func TestTimedOut(t *testing.T) {
	status := http.StatusOK
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if status == http.StatusOK {
			<-r.Context().Done()
			return
		}
		w.Header().Set("Retry-After", "0")
		http.Error(w, "x", status)
	}))
	defer srv.Close()
	for name, c := range map[string]struct {
		status int
		want   bool
	}{
		"slower than the client waits": {http.StatusOK, true},
		"slower than Loki allows":      {http.StatusGatewayTimeout, true},
		"an error":                     {http.StatusInternalServerError, false},
		"refused":                      {http.StatusBadRequest, false},
	} {
		status = c.status
		cl := &Client{Base: srv.URL, HTTP: &http.Client{Timeout: 300 * time.Millisecond}}
		if _, err := cl.Instant(context.Background(), "x", time.Now()); err == nil || TimedOut(err) != c.want {
			t.Errorf("%s: timed out %v, want %v: %v", name, TimedOut(err), c.want, err)
		}
	}
	unreachable := &url.Error{Op: "Get", URL: srv.URL, Err: &net.OpError{Op: "dial", Net: "tcp", Err: os.ErrDeadlineExceeded}}
	if !unreachable.Timeout() || TimedOut(unreachable) {
		t.Error("a connection that was never made is no slow query")
	}
	if TimedOut(nil) {
		t.Error("no error timed out")
	}
}
