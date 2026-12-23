package loki

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Bisman-Singh/zeroreads/internal/fetch"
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

// A tail answered with something that is not HTTP fails without the token a server echoes, and its
// quiet form without the answer.
func TestOpenTailHidesTheTokenAndTheAnswer(t *testing.T) {
	const token = "glsa_ZrTailToken"
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	go func() {
		c, err := l.Accept()
		if err != nil {
			return // closed at the end of the test
		}
		defer func() { _ = c.Close() }()
		_, _ = http.ReadRequest(bufio.NewReader(c))
		_, _ = fmt.Fprintf(c, "HTTP/1.1 200 OK\r\nX %s card 4111\r\n\r\n", token)
	}()
	err = (&Client{Base: "http://" + l.Addr().String(), BearerToken: token}).OpenTail(context.Background(), `{a="b"}`)
	if err == nil || strings.Contains(err.Error(), token) || strings.Contains(fetch.Quiet(err), "4111") {
		t.Fatalf("%v; quiet: %s", err, fetch.Quiet(err))
	}
}
