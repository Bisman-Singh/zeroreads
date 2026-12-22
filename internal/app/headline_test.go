package app

import (
	"strings"
	"testing"

	"github.com/Bisman-Singh/zeroreads/internal/analyze"
	"github.com/Bisman-Singh/zeroreads/internal/pricing"
)

// actingAs is an acting rule of a service that logged perDay bytes and 1000 lines in one day.
func actingAs(action, service string, perDay float64) analyze.Recommendation {
	r := acting(service, `\A`+action+` [0-9]+\z`, perDay)
	r.Action = action
	r.Candidate.Bytes = perDay
	return r
}

func blocked(service string) analyze.Recommendation {
	r := actingAs("none", service, 0)
	r.Blockers = []string{"1 query read these lines"}
	return r
}

// opening is the report down to its evidence.
func opening(t *testing.T, p pricing.Price, recs ...analyze.Recommendation) string {
	t.Helper()
	rep := &Report{GeneratedAt: madeAt, Window: "24h0m0s", Pricing: p, Recommendations: recs}
	rep.total(madeAt)
	md := Markdown(rep)
	_, rest, _ := strings.Cut(md, "\n\n")
	_, rest, _ = strings.Cut(rest, "\n\n")
	head, _, ok := strings.Cut(rest, "## Evidence")
	if !ok {
		t.Fatalf("no evidence section:\n%s", md)
	}
	return head
}

func contains(t *testing.T, text string, want ...string) {
	t.Helper()
	for _, w := range want {
		if !strings.Contains(text, w) {
			t.Errorf("lacks %q:\n%s", w, text)
		}
	}
}

func lacks(t *testing.T, text string, unwanted ...string) {
	t.Helper()
	for _, w := range unwanted {
		if strings.Contains(text, w) {
			t.Errorf("holds %q:\n%s", w, text)
		}
	}
}

var usd = pricing.Price{PerGB: 0.5, Currency: "USD"}

func TestLargePricesHaveNoExponent(t *testing.T) {
	head := opening(t, pricing.Price{PerGB: 1e6, PerMillionLines: 1.5e6, Currency: "IDR"}, actingAs("aggregate", "a", 2e9))
	contains(t, head, "(1000000 IDR per GB, 1500000 IDR per million lines)")
	lacks(t, head, "e+06")
	contains(t, opening(t, pricing.Price{PerGB: 0.00001, Currency: "USD"}, actingAs("aggregate", "a", 2e12)), "(0.00001 USD per GB")
}
