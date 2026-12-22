package emit

import (
	"strings"
	"testing"
	"time"
)

// splitLanguage is the form rule.Infer writes for a token of 1 to 1000 letters, so that Loki accepts
// it; joinedRange is the same range as one repetition.
const (
	splitLanguage = `\Ablob [a-z]{1,201}[a-z]{0,200}[a-z]{0,200}[a-z]{0,200}[a-z]{0,199}\z`
	joinedRange   = `[a-z]{1,1000}`
)

// Go's regexp follows every way a text can be shared between consecutive repetitions: through the
// real filter processor and signal_to_metrics connector, the split parts cost about 30 ms per record
// against well under 1 ms for one range. Emitted conditions join them.
func TestCollectorLongRangesStayLinear(t *testing.T) {
	out, err := Collector([][]byte{[]byte(userConfig)}, Target{Pipeline: "logs", After: "transform/prep",
		MeasureExporters: []string{"file/metrics"}}, guardRule(splitLanguage), Enforce)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(out), joinedRange) || strings.Contains(string(out), "{0,200}") {
		t.Fatalf("the Collector configuration does not hold the range as one repetition:\n%s", out)
	}
	cases := []guardCase{{text: "blob x", removed: true}, {text: "blob " + strings.Repeat("x", 1000), removed: true}}
	for i := range 300 {
		cases = append(cases, guardCase{text: "blob " + strings.Repeat("x", 700+i) + "A"})
	}
	start := time.Now()
	collectorGuard(t, splitLanguage, cases)
	if took := time.Since(start); took > 5*time.Second {
		t.Fatalf("%d records took %v: near misses cost the Collector as much as the split parts do", len(cases), took)
	}
}

func TestPoliciesJoinSplitRanges(t *testing.T) {
	rules := []Rule{{ID: "r-blob", ScopeAttr: "service.name", ScopeValue: "checkout", Language: splitLanguage, Action: "drop"}}
	out, skips, err := Policies(rules, t.TempDir())
	if err != nil || len(skips) > 0 {
		t.Fatalf("%v %v", err, skips)
	}
	if !strings.Contains(string(out), joinedRange) || strings.Contains(string(out), "{0,200}") {
		t.Fatalf("the policy does not hold the range as one repetition:\n%s", out)
	}
}
