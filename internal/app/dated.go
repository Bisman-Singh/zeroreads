package app

import (
	"fmt"
	"strings"

	"github.com/Bisman-Singh/zeroreads/internal/rule"
)

// datedConsequence says what a fixed date in a rule's language means for the report and for emit.
// A rule with rewrites is still emitted: the rewritten queries count its rollup records.
func datedConsequence(rewrites bool) string {
	s := "The rule matches only lines of that date and stops matching once it has passed, so its volume is left out of the totals"
	if rewrites {
		return s + "; emit still writes it, since its rewritten queries count its rollup records"
	}
	return s + ", and emit leaves it out unless run with -include-dated"
}

// datedText is a fixed date as the messages print it.
func datedText(fixed string) string {
	if strings.ContainsRune(fixed, '#') {
		return fixed + ", # standing for any digit"
	}
	return fixed
}

// WithoutDated is rf without the rules whose language holds a fixed date, as emit writes it by
// default, and a message for each such rule. A rule with rewrites stays, since its rewritten queries
// count its rollup records; once its date has passed it matches nothing, so they count the same.
func (rf *RulesFile) WithoutDated() (*RulesFile, []string) {
	out := *rf
	out.Rules = nil
	var notes []string
	for _, r := range rf.Rules {
		fixed := rule.Dated(r.Language, rf.GeneratedAt)
		switch {
		case fixed == "":
			out.Rules = append(out.Rules, r)
		case len(r.Rewrites) > 0:
			out.Rules = append(out.Rules, r)
			notes = append(notes, fmt.Sprintf("rule %s holds the fixed date %s; it is emitted anyway, since its rewritten queries count its rollup records", r.ID, datedText(fixed)))
		default:
			notes = append(notes, fmt.Sprintf("rule %s is left out: its language holds the fixed date %s, so it matches only lines of that date and stops matching once it has passed; pass -include-dated to emit it", r.ID, datedText(fixed)))
		}
	}
	return &out, notes
}
