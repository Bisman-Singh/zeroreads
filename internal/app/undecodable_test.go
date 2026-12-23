package app

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// lokiAnswering is queryLogLoki with the answers in odd replaced, by path.
func lokiAnswering(t *testing.T, odd map[string]string) *httptest.Server {
	t.Helper()
	inner := queryLogLoki(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if body, ok := odd[r.URL.Path]; ok {
			_, _ = io.WriteString(w, body)
			return
		}
		resp, err := http.Get(inner.URL + r.URL.RequestURI())
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		defer resp.Body.Close()
		w.WriteHeader(resp.StatusCode)
		_, _ = io.Copy(w, resp.Body)
	}))
	t.Cleanup(srv.Close)
	return srv
}

// grafanaAnswering answers like an empty Grafana with one org, except for the answers in odd, by path.
func grafanaAnswering(t *testing.T, lokiURL string, odd map[string]string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if body, ok := odd[r.URL.Path]; ok {
			_, _ = io.WriteString(w, body)
			return
		}
		switch p := r.URL.Path; {
		case p == "/api/orgs":
			_, _ = io.WriteString(w, `[{"id":1}]`)
		case p == "/api/datasources":
			_, _ = io.WriteString(w, `[{"uid":"loki","type":"loki","url":"`+lokiURL+`"}]`)
		case p == "/api/search", p == "/api/v1/provisioning/alert-rules":
			_, _ = io.WriteString(w, `[]`)
		case strings.HasPrefix(p, "/apis/"):
			_, _ = io.WriteString(w, `{"items":[]}`)
		case p == "/api/library-elements":
			_, _ = io.WriteString(w, `{"result":{"totalCount":0,"elements":[]}}`)
		case p == "/api/query-history":
			_, _ = io.WriteString(w, `{"result":{"totalCount":0,"queryHistory":[]}}`)
		case p == "/api/datasources/correlations":
			_, _ = io.WriteString(w, `{"correlations":[],"totalCount":0}`)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

// An answer that comes with a success status and cannot be read may hold a reader, from whichever
// source and request it comes: it fails every rule, so verify reverts them, and is never an outage
// that keeps them enforced. Only a request that brings nothing back is an outage.
func TestUndecodableAnswerIsAGapFromEverySource(t *testing.T) {
	answering := func(odd map[string]string) func(*testing.T, string) *httptest.Server {
		return func(t *testing.T, lokiURL string) *httptest.Server { return grafanaAnswering(t, lokiURL, odd) }
	}
	for name, c := range map[string]struct {
		loki    map[string]string
		grafana func(*testing.T, string) *httptest.Server
		prove   bool
	}{
		"loki ruler":           {loki: map[string]string{"/loki/api/v1/rules": "- just\n- a list\n"}},
		"loki ruler rule kind": {loki: map[string]string{"/loki/api/v1/rules": "ns:\n  - name: g\n    rules:\n      - expr: x\n"}},
		"loki query log":       {loki: map[string]string{"/loki/api/v1/query_range": `{"status":"success","data":{"resultType":"matrix","result":[]}}`}},
		"loki query log proof": {loki: map[string]string{"/loki/api/v1/query_range": `{"status":"success","data":{"resultType":"streams","result":"x"}}`}, prove: true},
		"grafana orgs":         {grafana: answering(map[string]string{"/api/orgs": `{"not":"a list"}`})},
		"grafana own org": {grafana: func(t *testing.T, lokiURL string) *httptest.Server {
			return grafanaRefusingOrgs(t, lokiURL, `[]`)
		}},
		"grafana alert rules": {grafana: answering(map[string]string{"/api/v1/provisioning/alert-rules": `{"not":"a list"}`})},
		"grafana datasources": {grafana: answering(map[string]string{"/api/datasources": `{"not":"a list"}`})},
	} {
		loki := lokiAnswering(t, c.loki)
		if c.grafana == nil {
			c.grafana = answering(nil)
		}
		grafana := c.grafana(t, loki.URL)
		cfg, rf := verifySetup(t, loki.URL, grafana.URL, c.prove)
		cfg.Policy.Acknowledge = append(cfg.Policy.Acknowledge, "grafana-queryhistory:"+grafanaHost(cfg.Evidence.Grafana[0].URL))
		res, err := Verify(context.Background(), cfg, rf, time.Now(), VerifyOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if len(res.Violations) != len(rf.Rules) || len(res.Unchecked) != 0 {
			t.Errorf("%s: violations %+v, unchecked %q", name, res.Violations, res.Unchecked)
			continue
		}
		why := strings.Join(res.Violations[0].Reasons, "\n")
		if !strings.Contains(why, "the answer could not be read") || strings.Contains(why, "struct {") {
			t.Errorf("%s: the reason must say the answer could not be read, in words: %s", name, why)
		}
	}
}

// grafanaRefusingOrgs is a Grafana whose credentials cannot list orgs and whose own org answers org.
func grafanaRefusingOrgs(t *testing.T, lokiURL, org string) *httptest.Server {
	t.Helper()
	inner := grafanaAnswering(t, lokiURL, nil)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/orgs":
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		case "/api/org":
			_, _ = io.WriteString(w, org)
			return
		}
		resp, err := http.Get(inner.URL + r.URL.RequestURI())
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		defer resp.Body.Close()
		w.WriteHeader(resp.StatusCode)
		_, _ = io.Copy(w, resp.Body)
	}))
	t.Cleanup(srv.Close)
	return srv
}

// Other users' query history is never readable, so everybody acknowledges that gap. A query history
// that could not be read at all is another gap, and still fails the check.
func TestQueryHistoryOutageIsNotTheAcknowledgedLimit(t *testing.T) {
	loki := queryLogLoki(t)
	inner := grafanaAnswering(t, loki.URL, nil)
	graf := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/query-history" {
			http.Error(w, "unavailable", http.StatusInternalServerError)
			return
		}
		inner.Config.Handler.ServeHTTP(w, r)
	}))
	defer graf.Close()
	c, rf := verifySetup(t, loki.URL, graf.URL, false)
	host := grafanaHost(graf.URL)
	c.Policy.Acknowledge = append(c.Policy.Acknowledge, "grafana-queryhistory:"+host)
	res, err := Verify(context.Background(), c, rf, time.Now(), VerifyOptions{})
	if err != nil {
		t.Fatal(err)
	}
	key := "grafana-queryhistory-unreadable:" + host + "/org1"
	if len(res.Violations) != 0 || len(res.Unchecked) != 1 || !strings.Contains(res.Unchecked[0], `"`+key+`"`) {
		t.Fatalf("violations %v, unchecked %q, want %s", res.Violations, res.Unchecked, key)
	}
	c.Policy.Acknowledge = append(c.Policy.Acknowledge, key)
	if res, err = Verify(context.Background(), c, rf, time.Now(), VerifyOptions{}); err != nil || len(res.Unchecked) != 0 {
		t.Fatalf("acknowledged by its own key: %q, %v", res.Unchecked, err)
	}
}
