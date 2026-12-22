package usage

import (
	"context"
	"fmt"
	"reflect"
	"runtime"
	"strings"
	"testing"

	"github.com/Bisman-Singh/zeroreads/internal/automaton"
	"github.com/Bisman-Singh/zeroreads/internal/logql"
)

func selection(t *testing.T, query string) logql.Selection {
	t.Helper()
	q, err := logql.Parse(query)
	if err != nil {
		t.Fatal(err)
	}
	return q.Selections[0]
}

func numberedRules(n int) []Rule {
	var out []Rule
	for i := range n {
		out = append(out, Rule{ID: fmt.Sprint(i), Scope: map[string]string{"service_name": "checkout"}, Language: automaton.MustCompile(fmt.Sprintf(`\Ajob %d done\z`, i))})
	}
	return out
}

// kept is how many bytes of heap the memo f fills holds.
func kept(f func(m *Memo)) uint64 {
	var before, after runtime.MemStats
	var m Memo
	runtime.GC()
	runtime.ReadMemStats(&before)
	f(&m)
	runtime.GC()
	runtime.ReadMemStats(&after)
	runtime.KeepAlive(&m)
	return max(after.HeapAlloc, before.HeapAlloc) - before.HeapAlloc
}

// A memo holds no query text per rule: neither long queries nor many of them fill the memory, whether
// they read the rules' lines or not and whether their verdicts quote them or not.
func TestMemoDoesNotHoldQueries(t *testing.T) {
	long := strings.Repeat("a", 20000)
	for name, c := range map[string]struct {
		query          string // formatted with a number
		queries, rules int
		limit          uint64
	}{
		"many":         {`{service_name="other"} |= "%d"`, 600, 100, 8 << 20},
		"long, unread": {`{service_name="other"} |= "%d ` + long + `"`, 30, 30, 4 << 20},
		"long matcher": {`{service_name=~"%d` + long[:5000] + `"}`, 30, 30, 3 << 20},
		"quoted, read": {`{service_name="checkout"} |= "$v %d ` + long + `"`, 30, 30, memoText + 4<<20},
		"read":         {`{service_name="checkout"} |= "%d ` + long[:300] + `"`, 10, 10, 1 << 20},
	} {
		t.Run(name, func(t *testing.T) {
			rules := numberedRules(c.rules)
			got := kept(func(m *Memo) {
				for i := range c.queries {
					sel := selection(t, fmt.Sprintf(c.query, i))
					for _, r := range rules {
						m.Evaluate(context.Background(), sel, r)
					}
				}
			})
			t.Logf("%d queries, %d rules: %d KiB kept", c.queries, c.rules, got>>10)
			if got > c.limit {
				t.Errorf("%d MiB kept, want at most %d", got>>20, c.limit>>20)
			}
		})
	}
}

// Every field of a selection is part of its key, and so is where one text ends and the next begins.
func TestMemoTellsSelectionsApart(t *testing.T) {
	for typ, fields := range map[reflect.Type]int{reflect.TypeFor[logql.Selection](): 6, reflect.TypeFor[logql.Matcher](): 3,
		reflect.TypeFor[logql.Stage](): 2, reflect.TypeFor[logql.Filter](): 2, reflect.TypeFor[Rule](): 4} {
		if typ.NumField() != fields {
			t.Errorf("%s has %d fields, the key covers %d", typ, typ.NumField(), fields)
		}
	}
	filter := func(kind, value string) []logql.Filter { return []logql.Filter{{Kind: kind, Value: value}} }
	seen := map[string]int{}
	for i, sel := range []logql.Selection{
		{},
		{Counting: true},
		{Rewritten: true},
		{NoRollups: true},
		{Unmodelled: []string{"a"}},
		{Unmodelled: []string{"a", ""}},
		{Unmodelled: []string{"", "a"}},
		{Matchers: []logql.Matcher{{Name: "a", Op: "=", Value: "b"}}},
		{Matchers: []logql.Matcher{{Name: "a", Op: "!=", Value: "b"}}},
		{Matchers: []logql.Matcher{{Name: "a", Op: "=", Value: "c"}}},
		{Matchers: []logql.Matcher{{Name: "a=", Op: "", Value: "b"}}},
		{Matchers: []logql.Matcher{{Name: "a", Op: "=", Value: "b"}, {Name: "a", Op: "=", Value: "b"}}},
		{Stages: []logql.Stage{{}}},
		{Stages: []logql.Stage{{Negative: true}}},
		{Stages: []logql.Stage{{Alternatives: filter("contains", "a")}}},
		{Stages: []logql.Stage{{Alternatives: filter("regex", "a")}}},
		{Stages: []logql.Stage{{Alternatives: filter("contains", "b")}}},
		{Stages: []logql.Stage{{Alternatives: append(filter("contains", "a"), filter("contains", "b")...)}}},
		{Stages: []logql.Stage{{Alternatives: filter("contains", "a")}, {Alternatives: filter("contains", "b")}}},
	} {
		k := string(appendSelection(nil, sel))
		if j, ok := seen[k]; ok {
			t.Errorf("selections %d and %d share a key", j, i)
		}
		seen[k] = i
	}
}

// The memo gives the verdict each pair gets on its own, whatever order rules come in and whatever
// their IDs: two rules that share an ID are still two rules.
func TestMemoAnswersAsEvaluateDoes(t *testing.T) {
	var sels []logql.Selection
	for _, q := range []string{`{service_name="checkout"}`, `{service_name="checkout"} |= "job 1"`, `count_over_time({service_name="checkout"} |= "job 1" [1m])`,
		`{service_name="auth"}`, `{service_name="checkout"} != "job 2"`, `{service_name="checkout"} |= "$v"`} {
		sels = append(sels, selection(t, q))
	}
	rules := numberedRules(4)
	for i := range rules {
		rules[i].ID = "same"
	}
	rules = append(rules, Rule{ID: "same", Scope: map[string]string{"service_name": "auth"}, Language: rules[1].Language},
		Rule{ID: "same", Scope: rules[1].Scope, Language: rules[1].Language, Structured: true})
	var m Memo
	for round := range 2 {
		for i := range rules {
			r := rules[(i*5+round)%len(rules)]
			for _, sel := range sels {
				got, want := m.Evaluate(context.Background(), sel, r), Evaluate(sel, r)
				if !want.Used {
					want = Verdict{Counting: want.Counting}
				}
				if !reflect.DeepEqual(got, want) {
					t.Errorf("round %d, rule %d: got %+v, want %+v", round, i, got, want)
				}
			}
		}
	}
	if len(m.verdicts) != len(rules)*len(sels) {
		t.Errorf("%d verdicts kept, want %d", len(m.verdicts), len(rules)*len(sels))
	}
}
