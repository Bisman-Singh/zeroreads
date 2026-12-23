package automaton

import (
	"fmt"
	"math/rand"
	"strings"
	"testing"
)

func TestApart(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want bool
	}{
		{`\Astep 1 done\z`, `\Astep 2 done\z`, true},
		{`\Astep [0-9]+ done\z`, `\Astep [0-9]+ failed\z`, true},
		{`\Astep [0-9]+ done\z`, `\Astep [0-9]+ done now\z`, true},
		{`\Astep [0-9]+ done\z`, `\Astep 2 done\z`, false},
		{`\A[a-f]{2} flushed\z`, `\Abf flushed\z`, false},
		// Not proven here, though the search can: the words that differ are not fixed.
		{`\Astep [0-4]\z`, `\Astep [5-9]\z`, false},
		// A part that can match a space moves the words after it.
		{`\Aa .* c\z`, `\Aa b\z`, false},
		{`\Aa (?:b|b c) d\z`, `\Aa b c d\z`, false},
		{`\Aa[^x]b\z`, `\Aa b\z`, false},
		{`\Aa\sb\z`, `\Aa b\z`, false},
		{`\Aa ?b\z`, `\Aab\z`, false},
		{`\Aa(?: b)*\z`, `\Aa b b\z`, false},
		// Not anchored at both ends, or case-insensitive.
		{`done`, `\Astep done\z`, false},
		{`\Astep`, `\Astep done\z`, false},
		{`\Astep 1\z`, `\A(?i)STEP 1\z`, false},
	} {
		if got := Apart(WordsOf(MustCompile(c.a)), WordsOf(MustCompile(c.b))); got != c.want {
			t.Errorf("Apart(%s, %s) = %v", c.a, c.b, got)
		}
		if got := Apart(WordsOf(MustCompile(c.b)), WordsOf(MustCompile(c.a))); got != c.want {
			t.Errorf("Apart(%s, %s) = %v", c.b, c.a, got)
		}
	}
}

// Whatever Apart proves, the search agrees with.
func TestApartAgreesWithTheSearch(t *testing.T) {
	r := rand.New(rand.NewSource(1))
	parts := []string{"a", "b", "ab", " ", " ", " ", "[ab]", "[a-b]{1,2}", "a?", ".", "(?:a|b)", "(?:a|a b)", "[^a]", `\s`, "(?: a)?", "a+", `\b`, "(?i:A)", ""}
	pattern := func() *Pattern {
		var b strings.Builder
		for range 1 + r.Intn(6) {
			b.WriteString(parts[r.Intn(len(parts))])
		}
		return MustCompile(fmt.Sprintf(`\A%s\z`, b.String()))
	}
	proven := 0
	for range 4000 {
		a, b := pattern(), pattern()
		if !Apart(WordsOf(a), WordsOf(b)) {
			continue
		}
		proven++
		if w, found, err := Intersects(a, b, 0); err != nil || found {
			t.Fatalf("Apart calls %s and %s disjoint, but both match %q (%v)", a, b, w, err)
		}
	}
	if proven < 300 {
		t.Fatalf("only %d pairs proven apart", proven)
	}
}
