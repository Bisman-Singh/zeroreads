//go:build docker

package emit

import (
	"strings"
	"testing"
	"time"
)

// longRangeLanguages hold one token of 1 to 1000 letters: split into the parts rule.Infer writes so
// that Loki accepts the pattern, and as one range, as rules saved by 0.1.2 carry it.
var longRangeLanguages = map[string]string{
	"split":  `\Ablob [a-z]{1,201}[a-z]{0,200}[a-z]{0,200}[a-z]{0,200}[a-z]{0,199}\z`,
	"single": `\Ablob [a-z]{1,1000}\z`,
}

// longRangeCases are members of those languages and near misses: a token one letter too long, or
// with one character outside the class. A backtracking engine given the split parts tries every way
// to share a near miss between them, which takes minutes per record.
func longRangeCases() []guardCase {
	var out []guardCase
	for _, n := range []int{1, 2, 200, 201, 202, 401, 601, 801, 999, 1000} {
		out = append(out, guardCase{text: "blob " + strings.Repeat("x", n), removed: true})
	}
	for _, s := range []string{
		strings.Repeat("x", 1000) + "y",
		strings.Repeat("x", 1000) + "!",
		strings.Repeat("x", 999) + "A",
		strings.Repeat("x", 559) + "A",
		strings.Repeat("x", 300) + "-" + strings.Repeat("x", 300),
		"",
	} {
		out = append(out, guardCase{text: "blob " + s})
	}
	return out
}

// longRangeBound is far above a normal run on a loaded machine and far below what the split parts
// cost Fluent Bit for even one near miss.
const longRangeBound = 60 * time.Second

func checkLongRange(t *testing.T, guard func(*testing.T, string, []guardCase), bound time.Duration) {
	for name, language := range longRangeLanguages {
		t.Run(name, func(t *testing.T) {
			start := time.Now()
			guard(t, language, longRangeCases())
			took := time.Since(start)
			t.Logf("%s: %v", language, took)
			if took > bound {
				t.Fatalf("%s took %v over %d records, more than %v: near misses backtrack", language, took, len(longRangeCases()), bound)
			}
		})
	}
}

func TestFluentBitLongRangesStayLinear(t *testing.T) {
	checkLongRange(t, fluentBitGuard, longRangeBound)
}

func TestVectorLongRangesStayLinear(t *testing.T) {
	checkLongRange(t, vectorGuard, longRangeBound)
}

// The Collector harness itself waits up to 60 seconds for delivery and 20 more for shutdown.
func TestCollectorDockerLongRangesStayLinear(t *testing.T) {
	checkLongRange(t, collectorDockerGuard, longRangeBound+30*time.Second)
}
