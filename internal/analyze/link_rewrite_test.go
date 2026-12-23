package analyze

import "testing"

// rewrite edits the expr fields of a Grafana object. A query inside a link is text in a URL, so it
// cannot be rewritten, and a link that counts a rule's lines must rule a rollup out.
func TestALinkIsNotRewritten(t *testing.T) {
	c := actingCand("checkout", `\ADEBUG [0-9a-f]{2} flushed\z`, 9000)
	c.StreamLabels = map[string]bool{"service_name": true}
	pol := DefaultPolicy()
	pol.Actions = []string{"rollup"}
	for _, path := range []string{"dashboard:d/link:0/a/0", "librarypanel:l/link:0/a/0", "alertrule:r/link:0/a/0"} {
		q := UsageQuery{Source: "grafana", Origin: "d", Store: "grafana", StoreURL: "http://g", Path: path, Org: 1,
			Expr: `sum(count_over_time({service_name="checkout"} |= "DEBUG" [5m]))`}
		recs, err := Decide([]Candidate{c}, []UsageQuery{q}, nil, nil, pol)
		if err != nil {
			t.Fatal(err)
		}
		if recs[0].Action == "rollup" {
			t.Errorf("%s: rollup, with a rewrite of the link that nothing can apply: %+v", path, recs[0].Rewrites)
		}
	}
}
