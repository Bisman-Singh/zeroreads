package rule

import (
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
	"unicode"
)

// appendedRuns is runsOf in its simplest form: each run is built rune by rune, in time quadratic in
// its length.
func appendedRuns(v string) []run {
	var out []run
	for _, r := range v {
		k := byte('o')
		switch {
		case r >= '0' && r <= '9':
			k = 'd'
		case r < unicode.MaxASCII && unicode.IsLetter(r):
			k = 'a'
		}
		if k != 'o' && len(out) > 0 && out[len(out)-1].kind == k {
			out[len(out)-1].text += string(r)
			continue
		}
		out = append(out, run{kind: k, text: string(r)})
	}
	return out
}

// Whatever bytes a token holds, its runs are the ones built rune by rune: a byte that is no UTF-8 is
// one other rune, U+FFFD.
func TestRunsOfMatchesTheSimpleForm(t *testing.T) {
	pieces := []string{"a", "Z", "abc", "0", "42", "_", "-", "é", "ß", "٣", "漢", "😀", "\u0301", "\ufffd", "\x00", "\x7f",
		"\x80", "\xff", "\xc3", "\xe6\xbc", "\xf0\x9f\x98", "\xed\xa0\x80"}
	rng := rand.New(rand.NewPCG(1, 2))
	values := append([]string{""}, pieces...)
	for range 20000 {
		var b strings.Builder
		for range rng.IntN(12) {
			b.WriteString(pieces[rng.IntN(len(pieces))])
		}
		values = append(values, b.String())
		raw := make([]byte, rng.IntN(12))
		for i := range raw {
			raw[i] = byte(rng.UintN(256))
		}
		values = append(values, string(raw))
	}
	for _, v := range values {
		if got, want := runsOf(v), appendedRuns(v); !slices.Equal(got, want) {
			t.Fatalf("%q: %q, want %q", v, got, want)
		}
	}
}

// A run costs no more memory the longer it is, so a long token costs time linear in its length.
func TestRunsOfLongTokenIsLinear(t *testing.T) {
	v := strings.Repeat("ab", 50_000) + strings.Repeat("7", 100_000)
	if n := testing.AllocsPerRun(1, func() { runsOf(v) }); n > 10 {
		t.Fatalf("%.0f allocations for 2 runs", n)
	}
}
