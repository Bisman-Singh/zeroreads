package fetch

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"html/template"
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

// A server can spell an echoed credential in other ways than the request did: HTML entities,
// lower-case percent escapes, JSON escapes, base64 of the header, or the header across a line
// break. None of them may reach the excerpt.
func TestExcerptHidesOtherSpellings(t *testing.T) {
	const token = "glsa_Zr0Test+Tok/en=="
	const password = "s3cr+t/pw"
	forms := map[string]func(string) string{
		"json slash":     func(s string) string { return strings.ReplaceAll(s, "/", `\/`) },
		"json u escapes": func(s string) string { return strings.ReplaceAll(strings.ReplaceAll(s, "+", `\u002B`), "/", `\u002F`) },
		"html template":  func(s string) string { var b bytes.Buffer; template.HTMLEscape(&b, []byte(s)); return b.String() },
		"html hex": func(s string) string {
			return strings.NewReplacer("+", "&#x2B;", "/", "&#x2F;", "=", "&#x3D;").Replace(s)
		},
		"lower percent":   func(s string) string { return strings.NewReplacer("+", "%2b", "/", "%2f", "=", "%3d").Replace(s) },
		"base64 header":   func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) },
		"line break":      func(s string) string { return s[:10] + "\n" + s[10:] },
		"bearer elsewise": func(string) string { return "Authorization: bearer some-other-token" },
	}
	for name, spell := range forms {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte("echo: " + spell(r.Header.Get("Authorization")) + " end"))
		}))
		for kind, set := range map[string]func(*http.Request){
			"bearer": func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+token) },
			"basic":  func(r *http.Request) { r.SetBasicAuth("viewer", password) },
		} {
			req, _ := http.NewRequest(http.MethodGet, srv.URL, nil)
			set(req)
			res, err := Do(context.Background(), srv.Client(), req)
			if err != nil {
				t.Fatal(err)
			}
			e := res.Excerpt()
			for _, part := range []string{"Zr0Test", "Tok", "s3cr", "dmlld2Vy", "some-other-token", "QmVhcmVy", "QmFzaWM"} {
				if strings.Contains(e, part) {
					t.Errorf("%s, %s: the excerpt shows %q: %q", name, kind, part, e)
				}
			}
			if !strings.HasPrefix(e, "echo: ") || !strings.Contains(e, redacted) {
				t.Errorf("%s, %s: %q", name, kind, e)
			}
		}
		srv.Close()
	}
	if e := Excerpt([]byte(`{"error":"bad \"x\" &amp; 100% sure"}`), "zr-secret"); e != `{"error":"bad \"x\" &amp; 100% sure"}` {
		t.Fatalf("an answer with no credential in it changed: %q", e)
	}
}

// A proxy that echoes the decoded basic-auth pair shows the user name with the password: the whole
// pair is a secret, not only the part after the colon.
func TestDecodedPairIsRedactedWhole(t *testing.T) {
	req, _ := http.NewRequest(http.MethodGet, "http://loki.invalid/", nil)
	req.SetBasicAuth("svc-reader", "s3cret")
	if got := Excerpt([]byte("bad credentials svc-reader:s3cret"), credentials(req)...); got != "bad credentials [redacted]" {
		t.Fatalf("got %q", got)
	}
}

// A refused redirect names where it led without the target's query or fragment, and without the
// credential a server put into it.
func TestRefusedRedirectHidesTheTargetsToken(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, tok, _ := strings.Cut(r.Header.Get("Authorization"), " ")
		http.Redirect(w, r, "https://sso.example/login/"+tok+"?token="+tok+"&state=abc#frag", http.StatusFound)
	}))
	defer srv.Close()
	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/api/search", nil)
	req.Header.Set("Authorization", "Bearer glsa_ZrRedirectToken")
	_, err := Do(context.Background(), srv.Client(), req)
	if !errors.Is(err, ErrRedirect) {
		t.Fatalf("not refused: %v", err)
	}
	if s := err.Error(); strings.Contains(s, "glsa_ZrRedirectToken") || strings.Contains(s, "state=abc") || strings.Contains(s, "frag") ||
		!strings.Contains(s, "https://sso.example/login/") {
		t.Fatalf("error: %s", s)
	}
}
