package app

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Bisman-Singh/zeroreads/internal/source/loki"
)

// A pattern Loki cannot parse makes it answer 400 to the query measuring one template. Only that
// template is skipped, with the reason, and the analysis goes on; any other failure still stops it.
func TestRefusedPatternSkipsOnlyItsTemplate(t *testing.T) {
	status := http.StatusBadRequest
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if q := r.URL.Query().Get("query"); strings.Contains(q, "refused") {
			http.Error(w, "parse error : stage '|~ \"...\"' : error parsing regexp: expression nests too deeply", status)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"status": "success", "data": map[string]any{"resultType": "vector",
			"result": []any{map[string]any{"metric": map[string]string{}, "value": []any{1, "40"}}}}})
	}))
	defer srv.Close()
	c := &Config{Scope: ScopeConfig{LokiLabel: "service_name"}, Discovery: DiscoveryConfig{MinSamples: 20}}
	m := measure{lc: &loki.Client{Base: srv.URL}, svc: "checkout", window: time.Hour, end: time.Now()}
	samples := func(word string) []string {
		var s []string
		for i := 0; i < 25; i++ {
			s = append(s, fmt.Sprintf("%s %d", word, i))
		}
		return s
	}
	_, skip, err := c.candidate(context.Background(), m, "refused <*>", samples("refused"), nil)
	if err != nil || skip == nil || !strings.Contains(skip.Reason, "Loki refused") || !strings.Contains(skip.Reason, "nests too deeply") {
		t.Fatalf("skipped %+v, err %v", skip, err)
	}
	cand, skip, err := c.candidate(context.Background(), m, "kept <*>", samples("kept"), nil)
	if err != nil || skip != nil || cand.Lines != 40 {
		t.Fatalf("the other template: %+v, skipped %+v, err %v", cand, skip, err)
	}
	status = http.StatusInternalServerError
	if _, _, err := c.candidate(context.Background(), m, "refused <*>", samples("refused"), nil); err == nil {
		t.Fatal("a failure other than a refused query must stop the analysis")
	}
}

// A template of many tokens, each up to a thousand characters long, has a language too large to
// decide readers on. It gets no rule, with the reason, before anything is measured.
func TestTooLargeLanguageSkipsItsTemplate(t *testing.T) {
	asked := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked++
		http.Error(w, "not expected", http.StatusInternalServerError)
	}))
	defer srv.Close()
	c := &Config{Scope: ScopeConfig{LokiLabel: "service_name"}, Discovery: DiscoveryConfig{MinSamples: 20}}
	m := measure{lc: &loki.Client{Base: srv.URL}, svc: "checkout", window: time.Hour, end: time.Now()}
	tpl := "blob" + strings.Repeat(" <*>", 60)
	var samples []string
	for i := range 25 {
		samples = append(samples, "blob"+strings.Repeat(" "+strings.Repeat("x", 1+i*999/24), 60))
	}
	_, skip, err := c.candidate(context.Background(), m, tpl, samples, nil)
	if err != nil || skip == nil || !strings.Contains(skip.Reason, "too large") || asked != 0 {
		t.Fatalf("skipped %+v, err %v, %d queries", skip, err, asked)
	}
}
