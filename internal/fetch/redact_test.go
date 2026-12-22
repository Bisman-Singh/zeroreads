package fetch

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

// A server, or a proxy in front of it, can answer a refused request with the request's own headers.
// None of the credentials it carried may reach the excerpt, in any form the body may spell them.
// Found by the security review: a 401 echoing the Authorization header reached a step summary.
func TestExcerptHidesTheRequestsCredentials(t *testing.T) {
	const password = `pw"<&>/ +x` // escaped differently by JSON and by URLs
	pair := "viewer:" + password
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		auth := r.Header.Get("Authorization")
		_, encoded, _ := strings.Cut(auth, " ")
		decoded, _ := base64.StdEncoding.DecodeString(encoded)
		_ = json.NewEncoder(w).Encode(map[string]string{"header": auth, "pair": string(decoded)})
		_, _ = w.Write([]byte("raw " + auth + " " + string(decoded) + " " + url.QueryEscape(password) + " " + url.PathEscape(password) + "\n"))
	}))
	defer srv.Close()
	basic, _ := http.NewRequest(http.MethodGet, srv.URL, nil)
	basic.SetBasicAuth("viewer", password)
	bearer, _ := http.NewRequest(http.MethodGet, srv.URL, nil)
	bearer.Header.Set("Authorization", "Bearer zr-test-token-0123456789")
	for name, c := range map[string]struct {
		req    *http.Request
		hidden []string
	}{
		"basic":  {basic, []string{password, pair, base64.StdEncoding.EncodeToString([]byte(pair)), url.QueryEscape(password), url.PathEscape(password), `pw\"`, `\u003c`}},
		"bearer": {bearer, []string{"zr-test-token-0123456789"}},
	} {
		res, err := Do(context.Background(), srv.Client(), c.req)
		if err != nil {
			t.Fatal(err)
		}
		e := res.Excerpt()
		for _, h := range c.hidden {
			if strings.Contains(e, h) {
				t.Errorf("%s: the excerpt shows %q: %s", name, h, e)
			}
		}
		if !strings.Contains(e, redacted) || !strings.Contains(e, "raw ") {
			t.Errorf("%s: %s", name, e)
		}
	}
	// Redacted before the cut: a secret across the cut leaves no part of itself.
	secret := strings.Repeat("s", 40)
	if e := Excerpt([]byte(strings.Repeat("a", 500)+secret), secret); strings.Contains(e, "sss") {
		t.Fatalf("part of a secret at the cut: %q", e[480:])
	}
}
