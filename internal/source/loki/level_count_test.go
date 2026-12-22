package loki

import "testing"

// The count of a rule's lines by level is recognised as the analyzer's own query.
func TestLevelCountsAreOwn(t *testing.T) {
	const by = "sum by (level, detected_level, log_level) (count_over_time("
	for _, q := range []string{
		by + "{app=\"checkout\"} |~ `ok` [86400s]))",
		by + `{app="checkout"} | json zeroreads_field="msg" | zeroreads_field=~` + "`ok` [86400s]))",
	} {
		if !sends(q) {
			t.Errorf("%s counts as another client's", q)
		}
	}
}
