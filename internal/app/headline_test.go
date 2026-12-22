package app

import (
	"encoding/json"
	"math"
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

// Dedupe keeps a line per interval, so its volume is the most it could remove, and the headline says
// so and how much of it that is.
func TestHeadlineSaysWhatIsAnUpperBound(t *testing.T) {
	dedupe, sample := actingAs("dedupe", "a", 1e9), actingAs("sample", "a", 3e9)
	dedupe.UpperBound = true
	sample.Keep = 10
	head := opening(t, usd, dedupe, sample, blocked("a"))
	contains(t, head, "3 rules decided, 2 act. Removes up to 4.0 GB/day, up to 60.00 USD a month at your prices",
		"Of that, 1.0 GB/day and 15.00 USD a month is the most 1 dedupe or rollup rule could remove.")
	lacks(t, head, "about 60")

	head = opening(t, pricing.Price{}, dedupe, sample)
	contains(t, head, "Removes up to 4.0 GB/day.", "Of that, 1.0 GB/day is the most 1 dedupe or rollup rule could remove.")
	contains(t, opening(t, usd, dedupe), "All of that is the most 1 dedupe or rollup rule could remove.")
	lacks(t, opening(t, usd, sample), "up to", "the most")
}

// A script tells the bounded part of the figures from the rest.
func TestReportJSONHoldsTheUpperBound(t *testing.T) {
	dedupe, sample, dated := actingAs("dedupe", "a", 1e9), actingAs("sample", "a", 3e9), acting("a", datedLanguage, 5e9)
	dedupe.UpperBound, dated.UpperBound = true, true
	sample.Keep = 10
	rep := &Report{GeneratedAt: madeAt, Pricing: usd, Recommendations: []analyze.Recommendation{dedupe, sample, dated}}
	rep.total(madeAt)
	b, err := json.Marshal(rep)
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatal(err)
	}
	for k, want := range map[string]float64{"removed_bytes_per_day": 4e9, "monthly_cost": 60, "upper_bound_bytes_per_day": 1e9, "upper_bound_monthly_cost": 15, "dated_bytes_per_day": 5e9} {
		if v, ok := got[k].(float64); !ok || math.Abs(v-want) > 1e-6 {
			t.Errorf("%s = %v, want %v", k, got[k], want)
		}
	}
}

// With nothing to count there is no figure: 0.00 would read as "unread logs cost nothing".
func TestHeadlineWithoutAFigure(t *testing.T) {
	head := opening(t, usd, blocked("a"), blocked("b"))
	contains(t, head, "2 rules decided, 0 act. All 2 are blocked, so there is no figure to report. Each rule's section below says why.")
	lacks(t, head, "0.00", "0.0 B", "USD", "Removes")
	contains(t, opening(t, usd, blocked("a")), "1 rule decided, 0 act. It is blocked, so there is no figure to report.")
	lacks(t, opening(t, usd), "0.00", "Removes", "blocked")
	lacks(t, opening(t, pricing.Price{}, blocked("a"), blocked("b")), "0.0 B", "Removes")

	head = opening(t, usd, acting("a", datedLanguage, 4e9), blocked("a"))
	contains(t, head, "2 rules decided, 1 act. No acting rule removes lines that can be expected every day, so there is no figure to report.",
		"Left out: 4.0 GB/day removed by 1 acting rule with a fixed date.")
	lacks(t, head, "0.00", "USD")
	contains(t, opening(t, usd, actingAs("aggregate", "a", 1000)), "less than 0.01 USD a month")
}
