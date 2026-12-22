package app

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/Bisman-Singh/zeroreads/internal/analyze"
	"github.com/Bisman-Singh/zeroreads/internal/fetch"
	"github.com/Bisman-Singh/zeroreads/internal/source/loki"
)

// secretText is query and log text a source can quote back in an error.
const secretText = "card 4111"

// grafanaWithShortLink is a Grafana whose one short link has a path that does not parse.
func grafanaWithShortLink(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch p := r.URL.Path; {
		case p == "/api/orgs":
			_, _ = w.Write([]byte(`[{"id":1}]`))
		case p == "/api/datasources":
			_, _ = w.Write([]byte(`[{"uid":"loki","name":"Loki","type":"loki","url":"http://loki:3100"}]`))
		case strings.Contains(p, "shorturls"):
			_ = json.NewEncoder(w).Encode(map[string]any{"items": []any{map[string]any{"metadata": map[string]any{"name": "s1"},
				"spec": map[string]any{"path": `explore%zz?left={"queries":[{"expr":"{app=\"pay\"} |= \"` + secretText + `\""}]}`}}}})
		case strings.HasPrefix(p, "/apis/"):
			_, _ = w.Write([]byte(`{"items":[]}`))
		case strings.Contains(p, "library") || strings.Contains(p, "history"):
			_, _ = w.Write([]byte(`{"result":{}}`))
		case strings.Contains(p, "correlations"):
			_, _ = w.Write([]byte(`{}`))
		default:
			_, _ = w.Write([]byte(`[]`))
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

// lokiHandling is the query-log Loki of queryLogLoki, with the ruler and instant queries answered by
// the given handlers.
func lokiHandling(t *testing.T, rules, query http.HandlerFunc) *httptest.Server {
	t.Helper()
	base, err := url.Parse(queryLogLoki(t).URL)
	if err != nil {
		t.Fatal(err)
	}
	proxy := httputil.NewSingleHostReverseProxy(base)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/loki/api/v1/rules" && rules != nil:
			rules(w, r)
		case r.URL.Path == "/loki/api/v1/query" && query != nil:
			query(w, r)
		default:
			proxy.ServeHTTP(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

// verifyOutput is everything verify shows of a result: the reasons, what could not be checked, the
// step summary and the -json file.
func verifyOutput(t *testing.T, res *VerifyResult, show bool) string {
	t.Helper()
	b, err := json.Marshal(res.Shown(show))
	if err != nil {
		t.Fatal(err)
	}
	return string(b) + "\n" + StepSummary(res, 2)
}

// Errors from sources reach verify's output as reasons and as what could not be checked: a server's
// answer, a URL that does not parse and a value YAML could not decode can each quote stored queries
// and lines, and a query zeroreads sent can hold a rule's template. With text hidden none of it is
// shown, while the gap and the status stay named.
func TestVerifyLeavesOutQueryTextInErrors(t *testing.T) {
	echo := func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "parse error in "+r.URL.Query().Get("query"), http.StatusBadRequest)
	}
	for name, c := range map[string]struct {
		loki, grafana string
		drift         bool
		want          []string
	}{
		"grafana answer": {queryLogLoki(t).URL, httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, "upstream error for {app=\"pay\"} |= \""+secretText+"\"", http.StatusInternalServerError)
		})).URL, false, []string{"grafana-unreadable", "HTTP 500"}},
		"short link path": {queryLogLoki(t).URL, grafanaWithShortLink(t).URL, false, []string{"shorturl:s1", "bad path: a URL does not parse"}},
		"ruler yaml": {lokiHandling(t, func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(secretText)) }, nil).URL,
			grafanaWithShortLink(t).URL, false, []string{"ruler-unreadable", "does not have the expected shape"}},
		"drift query": {lokiHandling(t, nil, echo).URL, grafanaWithShortLink(t).URL, true, []string{"drift_unmeasured", "loki: HTTP 400"}},
		"drift value": {lokiAnswering(t, map[string]string{"/loki/api/v1/query": `{"data":{"resultType":"vector","result":[{"metric":{},"value":[0,"` + secretText + `"]}]}}`}).URL,
			grafanaWithShortLink(t).URL, true, []string{"drift_unmeasured", `the answer could not be read: a value \"[left out]\" is not a number`}},
		"query log timestamp": {lokiAnswering(t, map[string]string{"/loki/api/v1/query_range": `{"data":{"resultType":"streams","result":[{"stream":{},"values":[["` + secretText + `","x"]]}]}}`}).URL,
			grafanaWithShortLink(t).URL, false, []string{"querylog-unreadable", `the answer could not be read: a timestamp \"[left out]\" is not a whole number`}},
		"query log kind": {lokiAnswering(t, map[string]string{"/loki/api/v1/query_range": `{"data":{"resultType":"` + secretText + `"}}`}).URL,
			grafanaWithShortLink(t).URL, false, []string{"querylog-unreadable", "expected streams"}},
	} {
		cfg, rf := verifySetup(t, c.loki, c.grafana, false)
		rf.Rules[0].Template = "heartbeat ok for " + secretText
		for _, show := range []bool{false, true} {
			cfg.Output.ShowText = show
			res, err := Verify(context.Background(), cfg, rf, time.Now(), VerifyOptions{Drift: c.drift})
			if err != nil {
				t.Fatal(err)
			}
			out := verifyOutput(t, res, show)
			if strings.Contains(out, secretText) != show {
				t.Errorf("%s, show_text %v: the text is shown %v:\n%s", name, show, !show, out)
			}
			for _, w := range c.want {
				if !show && !strings.Contains(out, w) {
					t.Errorf("%s: %q is not named:\n%s", name, w, out)
				}
			}
		}
	}
}

// Every gap for evidence that was asked for and not read is built with a quiet reason, whether the
// source refused, was cut off or sent an answer that could not be read, and whichever source it was.
func TestUnreadGapsHaveAQuietReason(t *testing.T) {
	refused := &loki.HTTPError{Status: 400, Body: "parse error in " + secretText}
	odd := fetch.Unexpected("expected streams, got %q", secretText)
	for name, g := range map[string]analyze.Gap{
		"refused": unreadGap("loki", "ruler", "ruler-unreadable", refused), "undecodable": unreadGap("loki", "ruler", "ruler-unreadable", odd),
		"query log": queryLogUnread("querylog-unreadable", refused), "proof refused": proofGap("querylog-not-live", refused),
		"proof undecodable": proofGap("querylog-not-live", odd),
	} {
		quiet := (&disclosure{}).gap(g)
		if !strings.Contains(g.Reason, secretText) || strings.Contains(quiet, secretText) || !strings.Contains(quiet, "HTTP 400") && !strings.Contains(quiet, "expected streams") {
			t.Errorf("%s: reason %q, quiet %q", name, g.Reason, quiet)
		}
	}
}

// A catalog OpenSearch refuses to list quotes nothing it answered while text is hidden.
func TestOpenSearchUnreadableLeavesOutTheAnswer(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "stored query "+secretText, http.StatusForbidden)
	}))
	defer srv.Close()
	_, gaps := OpenSearchConfig{Name: "audit", URL: srv.URL}.evidence(context.Background(), time.Now().Add(-time.Hour), time.Now(), 6*time.Hour, []string{"checkout"}, &Report{})
	if len(gaps) != 1 || gaps[0].Key != "opensearch-unreadable" {
		t.Fatalf("gaps %+v", gaps)
	}
	if quiet := (&disclosure{}).gap(gaps[0]); !strings.Contains(gaps[0].Reason, secretText) || strings.Contains(quiet, secretText) || !strings.Contains(quiet, "HTTP 403") {
		t.Fatalf("reason %q, quiet %q", gaps[0].Reason, quiet)
	}
}
