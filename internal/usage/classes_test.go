package usage

import (
	"context"
	"strings"
	"testing"

	"github.com/Bisman-Singh/zeroreads/internal/automaton"
	"github.com/Bisman-Singh/zeroreads/internal/logql"
)

// A wide character class is one instruction and costs milliseconds each time a regex is written out,
// with nothing to stop it halfway. A query with too many of them counts as reading the rule's lines,
// decided from its parse tree, wherever they are; a query with as many as people write is decided.
func TestWideClassesAreBounded(t *testing.T) {
	const why = "regexes hold too many wide character classes, too complex to decide"
	for name, q := range map[string]string{
		"few ranges, all letters": `{service_name="checkout"} |~ "` + strings.Repeat(`[^,]x?`, 3000) + `z"`,
		"negated":                 `{service_name="checkout"} !~ "` + strings.Repeat(`[^\\pN]`, 9000) + `z"`,
		"many ranges":             `{service_name="checkout"} |~ "` + strings.Repeat(`(\\pL|[^\\pN])?`, 2400) + `z"`,
		"only ranges":             `{service_name="checkout"} |~ "` + strings.Repeat(`\\p{Lu}`, 60) + `z"`,
		"repeated":                `{service_name="checkout"} |~ "(?:[^,]{20}){20}z"`,
		"over stages":             `{service_name="checkout"}` + strings.Repeat(` |~ "[^,]{15}z"`, 10),
		"over alternatives":       `{service_name="checkout"} |~ "a"` + strings.Repeat(` or "[^,]{15}z"`, 10),
		"matcher":                 `{service_name=~"[^,]{200}"}`,
	} {
		sel := selection(t, q)
		if v := Evaluate(sel, health); !v.Used || len(v.Widened) == 0 || v.Widened[len(v.Widened)-1] != why {
			t.Errorf("%s: %+v", name, v)
		}
		if Kind(why) != "too complex to decide" || Covers(sel, health) {
			t.Errorf("%s: kind %q", name, Kind(why))
		}
	}
	for _, q := range []string{
		`{service_name="checkout"} |~ "` + strings.Repeat(`\\S+ `, 12) + `z"`,
		`{service_name="checkout"} |~ "\"path\":\"[^\"]{1,40}\",\"user\":\"[^\"]{1,20}\""`,
		`{service_name="checkout"} |~ "user=\\p{L}+ (\\w+|\\d+)"`,
	} {
		if v := Evaluate(selection(t, q), health); v.Used || strings.Contains(v.Reason, "complex") {
			t.Errorf("%s: %+v", q, v)
		}
	}
}

// Classes counts a repeated class each time it is repeated, and does not overflow.
func TestClassesCountRepetitions(t *testing.T) {
	_, one, _ := automaton.Classes(`[^,]`)
	for expr, want := range map[string]int{`[^,]{7}`: 7 * one, `([^,]{2}x){3,5}`: 10 * one, `[^,]{4,}`: 4 * one, `[^,]*`: one, `[^,]{0}`: one, `[0-9]`: 0, `abc.`: 0} {
		if _, got, err := automaton.Classes(expr); err != nil || got != want {
			t.Errorf("%s: %d letters, want %d: %v", expr, got, want, err)
		}
	}
	if r, l, err := automaton.Classes(`(((([^,]{10}){10}){10}))` + strings.Repeat(`(\pL{1000})`, 3)); err != nil || r != automaton.MaxClassRanges+1 || l != automaton.MaxClassLetters+1 {
		t.Errorf("%d ranges, %d letters: %v", r, l, err)
	}
}

// countdown is a context that ends when it is asked for the nth time.
type countdown struct {
	context.Context
	left int
}

func (c *countdown) Err() error {
	if c.left--; c.left < 0 {
		return context.Canceled
	}
	return nil
}

// The deadline and Ctrl-C are looked at before each regex of a stage, not only between queries.
func TestStagesStopWithTheirContext(t *testing.T) {
	var filters []logql.Filter
	for range 40 {
		filters = append(filters, logql.Filter{Kind: "regex", Value: `[a-z]+ 2[0-9]`})
	}
	for _, negative := range []bool{false, true} {
		ctx := &countdown{context.Background(), 3}
		if terms, why := stageTerms(ctx, logql.Stage{Negative: negative, Alternatives: filters}); len(terms)+len(why) != 0 {
			t.Errorf("negative %v: %d terms, %v", negative, len(terms), why)
		}
	}
}
