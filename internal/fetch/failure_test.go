package fetch

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

const failureToken = "glsa_ZrFailureToken0123456789"

// rawServer answers every request with these bytes.
func rawServer(t *testing.T, answer string) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return // closed at the end of the test
			}
			if _, err := http.ReadRequest(bufio.NewReader(c)); err == nil {
				_, _ = fmt.Fprint(c, answer)
			}
			_ = c.Close()
		}
	}()
	return "http://" + l.Addr().String()
}

// An answer that is not valid HTTP is quoted by Go's client. The error names the request, without the
// token wherever the server put it, and its quiet form has no text of the server's either.
func TestFailuresHideTheTokenAndTheAnswer(t *testing.T) {
	const query = "card 4111"
	echo := failureToken + " " + query
	for name, c := range map[string]struct{ method, answer string }{
		"location":         {"GET", "HTTP/1.1 302 Found\r\nLocation: https://sso.example/%zz?t=" + failureToken + "&q=" + query + "\r\n\r\n"},
		"escaped location": {"GET", "HTTP/1.1 302 Found\r\nLocation: https://sso.example/%zz?t=" + strings.ReplaceAll(failureToken, "_", "%5F") + "&q=" + query + "\r\n\r\n"},
		"status line":      {"POST", "Authorization Bearer " + echo + "\r\n\r\n"},
		"status code":      {"POST", "HTTP/1.1 abc " + echo + "\r\n\r\n"},
		"header":           {"POST", "HTTP/1.1 200 OK\r\nX " + echo + "\r\n\r\n"},
		"length":           {"POST", "HTTP/1.1 200 OK\r\nContent-Length: " + echo + "\r\n\r\n"},
		"encoding":         {"POST", "HTTP/1.1 200 OK\r\nTransfer-Encoding: " + echo + "\r\n\r\n"},
		"trailer":          {"POST", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\na\r\n0\r\nX " + echo + "\r\n\r\n"},
	} {
		t.Run(name, func(t *testing.T) {
			req, err := http.NewRequest(c.method, rawServer(t, c.answer)+"/loki/api/v1/query", nil)
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Authorization", "Bearer "+failureToken)
			ctx, cancel := context.WithTimeout(context.Background(), 700*time.Millisecond) // before a read is retried
			defer cancel()
			var hc http.Client
			_, _, sent := once(&hc, req.Clone(ctx))
			err = Failure(req, sent)
			if err == nil {
				t.Fatal("no error")
			}
			if s := err.Error(); strings.Contains(s, "ZrFailureToken") {
				t.Errorf("the token is shown: %s", s)
			}
			if q := Quiet(fmt.Errorf("loki: %w", err)); strings.Contains(q, "4111") || strings.Contains(q, "ZrFailureToken") || !strings.HasPrefix(q, "loki: ") {
				t.Errorf("quiet: %s", q)
			}
		})
	}
}

// A redirect names a path the server chose. The quiet form names the servers, and the request.
func TestQuietRedirectsLeaveOutTheServersPath(t *testing.T) {
	for name, c := range map[string]struct{ location, want string }{
		"another server": {"https://sso.example/card4111/" + failureToken, "Get URL/start: fetch: redirect refused: it leads to another server, https://sso.example"},
		"same server":    {"/card4111", "Get URL/start: EOF"},
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/start" {
				panic(http.ErrAbortHandler) // no answer
			}
			http.Redirect(w, r, c.location, http.StatusFound)
		}))
		req, _ := http.NewRequest("GET", srv.URL+"/start?query=card4111", nil)
		req.Header.Set("Authorization", "Bearer "+failureToken)
		hc := http.Client{CheckRedirect: redirect}
		_, _, err := once(&hc, req)
		srv.Close()
		if q := Quiet(Failure(req, err)); q != strings.Replace(c.want, "URL", srv.URL, 1) {
			t.Errorf("%s: %q", name, q)
		}
	}
}

// Do gives every failure that way.
func TestDoReturnsFailures(t *testing.T) {
	req, _ := http.NewRequest("POST", rawServer(t, "HTTP/1.1 200 OK\r\nX "+failureToken+" card 4111\r\n\r\n"), nil)
	req.Header.Set("Authorization", "Bearer "+failureToken)
	_, err := Do(context.Background(), http.DefaultClient, req)
	if err == nil || strings.Contains(err.Error(), failureToken) || !strings.Contains(err.Error(), "malformed MIME header") {
		t.Errorf("%v", err)
	}
	if q := Quiet(err); strings.Contains(q, "4111") || !strings.Contains(q, "Post http://127.0.0.1:") {
		t.Errorf("quiet: %s", q)
	}
}

// The quiet form still tells the usual failures apart, and what callers ask about an error stays true.
func TestQuietFailuresNameTheirKind(t *testing.T) {
	closed := httptest.NewServer(nil)
	closed.Close()
	secure := httptest.NewTLSServer(nil)
	defer secure.Close()
	plain := httptest.NewServer(nil)
	defer plain.Close()
	slow := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { <-r.Context().Done() }))
	defer slow.Close()
	for name, c := range map[string]struct {
		url, want string
		is        error
	}{
		"refused":     {closed.URL, "connection refused", nil},
		"certificate": {secure.URL, "failed to verify certificate", nil},
		"scheme":      {strings.Replace(plain.URL, "http:", "https:", 1), "server gave HTTP response to HTTPS client", http.ErrSchemeMismatch},
		"cut short":   {rawServer(t, "HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\na"), "unexpected EOF", io.ErrUnexpectedEOF},
		"no answer":   {rawServer(t, ""), "EOF", io.EOF},
		"timeout":     {slow.URL, "deadline exceeded", context.DeadlineExceeded},
	} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			if name == "timeout" {
				ctx, cancel = context.WithTimeout(context.Background(), 50*time.Millisecond)
			}
			defer cancel()
			req, _ := http.NewRequest("POST", c.url, nil)
			_, err := Do(ctx, http.DefaultClient, req)
			if q := Quiet(err); !strings.Contains(q, c.want) {
				t.Errorf("quiet %q, want %q in it: %v", q, c.want, err)
			}
			if c.is != nil && !errors.Is(err, c.is) {
				t.Errorf("%v is not %v", err, c.is)
			}
			if !Unanswered(err) {
				t.Errorf("not an outage: %v", err)
			}
		})
	}
}
