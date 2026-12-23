//go:build lokilive

package app

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Bisman-Singh/zeroreads/internal/analyze"
)

// Whether Loki's levels reach a count over a rule's lines only a real Loki shows. Run with
// -tags lokilive and ZR_LIVE_LOKI set to the base URL of a Loki 3.x that accepts pushes.

// pushLines sends n lines of a new service, spread over the last nine minutes, to the Loki at base.
func pushLines(t *testing.T, base, svc string, n int, entry func(i int) []any) {
	t.Helper()
	from := time.Now().Add(-9 * time.Minute)
	for at := 0; at < n; at += 5000 {
		var values [][]any
		for i := at; i < min(at+5000, n); i++ {
			ts := from.Add(9 * time.Minute * time.Duration(i) / time.Duration(n))
			values = append(values, append([]any{strconv.FormatInt(ts.UnixNano(), 10)}, entry(i)...))
		}
		body, err := json.Marshal(map[string]any{"streams": []any{map[string]any{"stream": map[string]string{"service_name": svc}, "values": values}}})
		if err != nil {
			t.Fatal(err)
		}
		resp, err := http.Post(base+"/loki/api/v1/push", "application/json", bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode/100 != 2 {
			t.Fatalf("push: %s", resp.Status)
		}
	}
}

// Three errors in 200,000 lines of one text, with the level in the record's levelname or only in
// structured metadata, block the rule over that text. A service without them keeps its rule.
func TestRareErrorsBlockTheirRuleOnRealLoki(t *testing.T) {
	base := os.Getenv("ZR_LIVE_LOKI")
	if base == "" {
		t.Fatal("ZR_LIVE_LOKI is not set")
	}
	const n = 200000
	severe := map[int]bool{40123: true, 99871: true, 160009: true}
	record := func(errs map[int]bool) func(int) []any {
		return func(i int) []any {
			level := "INFO"
			if errs[i] {
				level = "ERROR"
			}
			return []any{fmt.Sprintf(`{"levelname":"%s","message":"provider answered %d"}`, level, 100000+i)}
		}
	}
	run := strconv.FormatInt(time.Now().UnixNano(), 36)
	record0, meta, clean := "rare-record-"+run, "rare-meta-"+run, "clean-"+run
	pushLines(t, base, record0, n, record(severe))
	pushLines(t, base, meta, n, func(i int) []any {
		level := "info"
		if severe[i] {
			level = "error"
		}
		return []any{fmt.Sprintf("provider answered %d", 100000+i), map[string]string{"level": level}}
	})
	pushLines(t, base, clean, n, record(nil))

	c := &Config{Loki: LokiConfig{URL: base}}
	c.Scope.Structured = map[string]string{record0: "message", clean: "message"}
	c.Discovery.Window.Duration, c.Discovery.Slices = 10*time.Minute, 10
	c.defaults()
	lc, err := c.lokiClient()
	if err != nil {
		t.Fatal(err)
	}
	end := time.Now()
	for svc, blocked := range map[string]bool{record0: true, meta: true, clean: false} {
		cands, _, _, err := c.discover(context.Background(), lc, svc, end.Add(-10*time.Minute), end, &patience{})
		if err != nil {
			t.Fatal(err)
		}
		if len(cands) != 1 || cands[0].Lines != n {
			t.Fatalf("%s: want one rule over %d lines, got %+v", svc, n, cands)
		}
		recs, err := analyze.Decide(cands, nil, nil, nil, analyze.DefaultPolicy())
		if err != nil {
			t.Fatal(err)
		}
		why := strings.Join(recs[0].Blockers, "; ")
		t.Logf("%s: %s, sampled severities %v, blockers %q", svc, recs[0].Action, cands[0].Severities, why)
		if (recs[0].Action == "none") != blocked || blocked && !strings.Contains(why, "Loki holds 3 of these lines at") {
			t.Errorf("%s: action %s, blockers %q, want blocked=%v by the stored errors", svc, recs[0].Action, why, blocked)
		}
	}
}
