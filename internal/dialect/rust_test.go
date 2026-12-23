package dialect

import (
	"fmt"
	"regexp"
	"regexp/syntax"
	"strings"
	"testing"

	"github.com/Bisman-Singh/zeroreads/internal/automaton"
	"github.com/Bisman-Singh/zeroreads/internal/rule"
)

// The printed pattern must mean the same as the original under Go itself: a guard against printer
// bugs, independent of any other engine.
func TestRustPrintKeepsGoMeaning(t *testing.T) {
	for _, expr := range []string{
		`\AINFO GET /healthz 200 [0-9]{1,3}ms\z`,
		`\AWARN retrying connection to (?:\b(?:\d{1,3}\.){3}\d{1,3}\b) attempt (?:1|2|3|4|5)\z`,
		`\Asays "hi" \\ bye 'q'\z`,
		`(?i)kelvin\s+\w+\b`,
		`\A[^ ]{2,5}\z`,
		`^a.b$`,
		`(?s)a.b`,
		`\Bx`,
		`a*?b+?c??d{2,}?`,
		`\AGET /api/[a-z]{4,94}/ 200\z`,
	} {
		out, err := Rust(expr)
		if err != nil {
			t.Fatal(err)
		}
		// Go can parse the printed form (Rust's (?-u:...) is not Go syntax, so compare only where
		// it is absent).
		if regexp.MustCompile(`\(\?-u`).MatchString(out) {
			continue
		}
		a, b := automaton.MustCompile(expr), automaton.MustCompile(out)
		ab, w1, err1 := automaton.Subset(a, b, 0)
		ba, w2, err2 := automaton.Subset(b, a, 0)
		if err1 != nil || err2 != nil || !ab || !ba {
			t.Fatalf("%s printed as %s changes meaning (%q / %q)", expr, out, w1, w2)
		}
	}
}

// A bounded repeat stays one repeat in every engine: expanded into nested optional groups, a bound past
// about 85 went beyond Rust's limit of 250 nested groups and Vector refused the whole configuration.
func TestBoundedRepeatsStayFlat(t *testing.T) {
	for name, translate := range map[string]func(string) (string, error){"rust": Rust, "onigmo": Onigmo} {
		out, err := translate(`\AGET /api/[a-z]{4,264}/ 200\z`)
		if err != nil {
			t.Fatal(err)
		}
		depth, deepest := 0, 0
		for i, r := range out {
			if r == '(' && (i == 0 || out[i-1] != '\\') {
				depth++
				deepest = max(deepest, depth)
			} else if r == ')' && out[i-1] != '\\' {
				depth--
			}
		}
		if deepest > 2 || !strings.Contains(out, "{4,264}") {
			t.Fatalf("%s: nesting %d in %s", name, deepest, out)
		}
	}
}

// repeats are the repetition counts of a printed pattern, in order, read back with Go's parser.
func repeats(t *testing.T, printed string) []string {
	t.Helper()
	re, err := syntax.Parse(printed, syntax.Perl)
	if err != nil {
		t.Fatalf("%s: %v", printed, err)
	}
	var out []string
	var walk func(*syntax.Regexp)
	walk = func(re *syntax.Regexp) {
		switch {
		case re.Op != syntax.OpRepeat:
		case re.Max < 0:
			out = append(out, fmt.Sprintf("%d,", re.Min))
		case re.Min == re.Max:
			out = append(out, fmt.Sprint(re.Min))
		default:
			out = append(out, fmt.Sprintf("%d,%d", re.Min, re.Max))
		}
		for _, s := range re.Sub {
			walk(s)
		}
	}
	walk(re)
	return out
}

// A length range wider than Loki accepts is inferred as consecutive repetitions of one class.
// Onigmo backtracks over every way to share a near-miss token between such parts, so every engine
// gets them as one repetition, which matches exactly the same text.
func TestSplitRangesPrintAsOneRepeat(t *testing.T) {
	var samples []string
	for n := 1; n < 1000; n += 37 {
		samples = append(samples, "blob "+strings.Repeat("x", n))
	}
	inferred, err := rule.Infer("blob <*>", nil, append(samples, "blob "+strings.Repeat("x", 1000)), rule.DefaultOptions())
	if err != nil {
		t.Fatal(err)
	}
	for expr, want := range map[string]string{
		`\Ablob [a-z]{7,207}[a-z]{0,200}[a-z]{0,152}\z`: "7,559",
		inferred.Regex:                      "1,1000",
		`\A[0-9]{3}[0-9]{0,200}x\z`:         "3,203",
		`\A(?i)k{2,5}k{1,5}\z`:              "3,10",
		`\Aa{1,2}a{3}[^ ]{0,4}[^ ]{1,2} \z`: "4,5 1,6",
		`\A(?s:.){1,2}(?s:.){2}\z`:          "3,4",
		// Not one repetition: other classes, other greediness, a multi-character group, or a
		// bound past what every engine accepts.
		`\A[a-z]{1,3}[0-9]{1,3}\z`:    "1,3 1,3",
		`\A[a-z]{1,3}?[a-z]{1,3}\z`:   "1,3 1,3",
		`\A(?:ab){1,2}(?:ab){1,2}\z`:  "1,2 1,2",
		`\A[a-z]{0,1000}[a-z]{0,1}\z`: "0,1000 0,1",
		`\A[a-z]{2,}[a-z]{1,3}\z`:     "2, 1,3",
	} {
		for name, translate := range map[string]func(string) (string, error){"rust": Rust, "onigmo": Onigmo, "go": Go} {
			t.Run(name+" "+expr, func(t *testing.T) {
				t.Parallel()
				out, err := translate(expr)
				if err != nil {
					t.Fatal(err)
				}
				if got := repeats(t, out); strings.Join(got, " ") != want {
					t.Errorf("printed as %s, repetitions %v, want %s", out, got, want)
				}
				a, b := automaton.MustCompile(expr), automaton.MustCompile(out)
				ab, w1, err1 := automaton.Subset(a, b, 0)
				ba, w2, err2 := automaton.Subset(b, a, 0)
				if err1 != nil || err2 != nil || !ab || !ba {
					t.Errorf("printed as %s changes meaning (%q / %q)", out, w1, w2)
				}
			})
		}
	}
}
