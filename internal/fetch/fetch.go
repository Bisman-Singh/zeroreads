// Package fetch sends the evidence sources' HTTP requests. An answer is read up to a size bound, so a
// misbehaving server cannot exhaust memory; a failed answer keeps only the start of its body, so
// reports stay readable; and a read (GET) that fails transiently is retried with backoff, so one
// blip does not turn days of evidence into a gap.
package fetch

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// MaxBody bounds one answer. A Loki page holding a single timestamp's lines can legitimately be
// large, so the bound only stops a server that answers without end.
const MaxBody = 512 << 20

// attempts is how often a transient failure of a read is tried in all, and maxWait the longest wait
// a Retry-After header is honoured for.
const (
	attempts = 4
	maxWait  = time.Minute
)

// ErrTooLarge means an answer exceeded MaxBody.
var ErrTooLarge = fmt.Errorf("fetch: answer larger than %d bytes", MaxBody)

// ErrRedirect means a redirect was refused.
var ErrRedirect = errors.New("fetch: redirect refused")

// Response is a completed exchange.
type Response struct {
	Status int
	Body   []byte
	// secrets are the credentials the request carried, which an excerpt never shows.
	secrets []string
}

// ErrUndecodable marks an answer that arrived and could not be read. Something was there and what it
// holds is unknown, so it may name a reader: it is evidence missing, never an outage.
var ErrUndecodable = errors.New("fetch: the answer could not be read")

// Unanswered reports whether err means a request brought back nothing usable: it failed, or the server
// answered with an error status or only part of an answer. An answer that arrived and could not be
// read, ErrUndecodable, is not one.
func Unanswered(err error) bool { return err != nil && !errors.Is(err, ErrUndecodable) }

// OK reports a 2xx status.
func (r Response) OK() bool { return r.Status/100 == 2 }

// Excerpt is the start of a failed answer's body for an error message, without the credentials the
// request carried: a server, or a proxy in front of it, can echo the request's headers back.
func (r Response) Excerpt() string { return Excerpt(r.Body, r.secrets...) }

// Do sends req with c and reads the answer. A GET is retried when the connection fails (not when it
// times out: a query that took too long will again) or the answer is 429, 502, 503 or 504. Other
// methods are sent once: they change state.
func Do(ctx context.Context, c *http.Client, req *http.Request) (Response, error) {
	guarded := *c
	guarded.CheckRedirect = redirect
	for attempt := 1; ; attempt++ {
		res, retryAfter, err := once(&guarded, req.Clone(ctx))
		res.secrets = credentials(req)
		err = Failure(req, withoutRedirectTarget(err, res.secrets))
		if attempt == attempts || !transient(req.Method, res.Status, err) {
			return res, err
		}
		wait := time.Duration(1<<(2*(attempt-1))) * time.Second // 1s, 4s, 16s
		if retryAfter >= 0 {
			wait = retryAfter
		}
		select {
		case <-ctx.Done():
			return res, ctx.Err()
		case <-time.After(wait):
		}
	}
}

// once sends one request. retryAfter is the server's Retry-After, or -1 when it gave none.
func once(c *http.Client, req *http.Request) (res Response, retryAfter time.Duration, err error) {
	resp, err := c.Do(req)
	if err != nil {
		return Response{}, -1, err
	}
	defer func() { _ = resp.Body.Close() }() // read to the end or to the bound; nothing is left to report
	body, err := io.ReadAll(io.LimitReader(resp.Body, MaxBody+1))
	if err != nil {
		return Response{Status: resp.StatusCode}, -1, err
	}
	if len(body) > MaxBody {
		return Response{Status: resp.StatusCode}, -1, ErrTooLarge
	}
	return Response{Status: resp.StatusCode, Body: body}, parseRetryAfter(resp.Header.Get("Retry-After")), nil
}

// redirect follows a redirect only for a read, and only to the same scheme, host and port. Anywhere else
// the request's credentials would go to a server nobody configured, or evidence would be read from it;
// and a redirected write is resent as a GET, whose answer would look like the write succeeded.
func redirect(req *http.Request, via []*http.Request) error {
	first := via[0]
	secrets := secretForms(credentials(first))
	switch {
	case first.Method != http.MethodGet:
		return &refused{why: fmt.Sprintf("%s %s was redirected; a write is never redirected", first.Method, where(first.URL, secrets)),
			quiet: "a write is never redirected"}
	case req.URL.Scheme != first.URL.Scheme || req.URL.Host != first.URL.Host:
		return &refused{why: fmt.Sprintf("%s was redirected to another server, %s", where(first.URL, secrets), where(req.URL, secrets)),
			quiet: "it leads to another server, " + req.URL.Scheme + "://" + req.URL.Host}
	case len(via) >= 10:
		return &refused{why: where(first.URL, secrets) + " was redirected 10 times", quiet: "redirected 10 times"}
	}
	return nil
}

// where names u in an error without its query, fragment and password, which can carry a token,
// and without the request's credentials, which a server can put into its path.
func where(u *url.URL, secrets []string) string {
	return redact(bareURL(u), secrets)
}

// withoutRedirectTarget names a refused redirect's target in the client's error as where does: the
// client quotes the Location as the server sent it.
func withoutRedirectTarget(err error, secrets []string) error {
	var ue *url.Error
	if !errors.Is(err, ErrRedirect) || !errors.As(err, &ue) {
		return err
	}
	if u, perr := url.Parse(ue.URL); perr == nil {
		ue.URL = where(u, secretForms(secrets))
	} else {
		ue.URL = "a location that does not parse"
	}
	return err
}

func transient(method string, status int, err error) bool {
	if method != http.MethodGet {
		return false
	}
	if err != nil {
		var ne net.Error
		timedOut := errors.As(err, &ne) && ne.Timeout()
		return !timedOut && !errors.Is(err, ErrTooLarge) && !errors.Is(err, ErrRedirect) && !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded)
	}
	switch status {
	case http.StatusTooManyRequests, http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return true
	}
	return false
}

// parseRetryAfter reads a Retry-After header in seconds or as an HTTP date, capped at maxWait; -1
// when absent or unreadable.
func parseRetryAfter(v string) time.Duration {
	if v == "" {
		return -1
	}
	if s, err := strconv.Atoi(v); err == nil && s >= 0 {
		return min(time.Duration(s)*time.Second, maxWait)
	}
	if t, err := http.ParseTime(v); err == nil {
		return min(max(time.Until(t), 0), maxWait)
	}
	return -1
}

// credentials are the secrets a request carries in its Authorization header: the header's value, and
// for basic auth the encoded pair, the decoded pair and the password.
func credentials(req *http.Request) []string {
	var out []string
	for _, h := range req.Header.Values("Authorization") {
		out = append(out, h)
		scheme, value, ok := strings.Cut(h, " ")
		if !ok {
			continue
		}
		value = strings.TrimSpace(value)
		out = append(out, value)
		if !strings.EqualFold(scheme, "Basic") {
			continue
		}
		pair, err := base64.StdEncoding.DecodeString(value)
		if err != nil {
			continue // not a pair: the encoded value is redacted as it is
		}
		out = append(out, string(pair))
		if _, password, ok := strings.Cut(string(pair), ":"); ok {
			out = append(out, password)
		}
	}
	return out
}

// redacted is what replaces a credential in an excerpt.
const redacted = "[redacted]"

// Excerpt is the start of a failed answer's body, for an error message: bodies can be whole HTML
// pages or stack traces. Every secret is replaced, as it is and as JSON, URLs and base64 spell it,
// and so is any Basic or Bearer credential, before the body is cut, so no part of one is left at
// the cut. When the body decoded shows a secret it spells some other way, the excerpt is of the
// decoded body.
func Excerpt(body []byte, secrets ...string) string {
	const n = 512
	forms := secretForms(secrets)
	// Only the start is shown, so only the start is redacted: an escaped secret is at most 6 times
	// its length, and a huge body costs no more than a short one.
	raw := strings.TrimSpace(string(body[:min(len(body), n+8*longest(forms)+64)]))
	s := redactAll(raw, forms)
	if len(s) <= n {
		return s
	}
	cut := n
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "..."
}

// authValue is a credential after its scheme, as an Authorization header or a message about one
// spells it.
var authValue = regexp.MustCompile(`(?i)\b(basic|bearer)\s+\S+`)

// redact replaces every form of a secret, longest first, then any Basic or Bearer credential.
func redact(s string, forms []string) string {
	for _, f := range forms {
		s = strings.ReplaceAll(s, f, redacted)
	}
	return authValue.ReplaceAllString(s, "${1} "+redacted)
}

// redactAll is redact that also finds a secret s spells with escapes: when s decoded shows one, the
// answer is s decoded.
func redactAll(s string, forms []string) string {
	if plain := unescaped(s); plain != s {
		if r := redact(plain, forms); r != plain {
			return r
		}
	}
	return redact(s, forms)
}

// escapes are the JSON escapes and percent escapes a server may spell a secret with.
var escapes = regexp.MustCompile(`\\u[0-9a-fA-F]{4}|\\["\\/]|%[0-9a-fA-F]{2}`)

// unescaped is s with HTML entities, JSON escapes and percent escapes decoded and line breaks
// removed, so a secret spelt with them, or wrapped across lines, reads as itself.
func unescaped(s string) string {
	s = escapes.ReplaceAllStringFunc(html.UnescapeString(s), func(e string) string {
		switch {
		case e[0] == '%':
			b, _ := strconv.ParseUint(e[1:], 16, 8) // the pattern holds two hex digits
			return string([]byte{byte(b)})
		case e[1] == 'u':
			r, _ := strconv.ParseUint(e[2:], 16, 16) // the pattern holds four hex digits
			return string(rune(r))
		}
		return e[1:]
	})
	return strings.NewReplacer("\r", "", "\n", "").Replace(s)
}

func longest(forms []string) int {
	if len(forms) == 0 {
		return 0
	}
	return len(forms[0]) // secretForms sorts longest first
}

// secretForms are the secrets as they are and as JSON (with and without HTML escaping), URLs and
// base64 spell them, longest first, so a secret inside another is replaced as part of the longer one.
func secretForms(secrets []string) []string {
	seen := map[string]bool{}
	var out []string
	add := func(f string) {
		if f != "" && !seen[f] {
			seen[f] = true
			out = append(out, f)
		}
	}
	for _, s := range secrets {
		add(s)
		add(jsonString(s, true))
		add(jsonString(s, false))
		add(url.QueryEscape(s))
		add(url.PathEscape(s))
		add(base64.RawStdEncoding.EncodeToString([]byte(s)))
		add(base64.RawURLEncoding.EncodeToString([]byte(s)))
	}
	sort.SliceStable(out, func(i, j int) bool { return len(out[i]) > len(out[j]) })
	return out
}

// jsonString is s as the contents of a JSON string, without the quotes.
func jsonString(s string, escapeHTML bool) string {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(escapeHTML)
	_ = enc.Encode(s) // a string always encodes
	return strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(b.String()), `"`), `"`)
}
