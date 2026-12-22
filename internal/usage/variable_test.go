package usage

import (
	"testing"

	"github.com/Bisman-Singh/zeroreads/internal/logql"
)

// Grafana replaces $ and any word characters, so a variable's name can start with a digit. What it
// holds is unknown, so it never excludes a line, wherever it stands.
func TestVariableNamesStartWithADigit(t *testing.T) {
	for _, q := range []string{
		`{service_name="checkout"} |= "$5xx refresh"`,
		`{service_name="checkout"} |~ "$5xx"`,
		`{service_name="checkout"} != "$1"`,
		`{service_name="$2nd"}`,
		`{service_name=~"$2nd"}`,
		`label_replace(count_over_time({service_name="checkout"} |= "$5xx" [5m]), "a", "$1", "b", "(.*)")`,
	} {
		p, err := logql.Parse(q)
		if err != nil {
			t.Fatalf("%s: %v", q, err)
		}
		if v := Evaluate(p.Selections[0], health); !v.Used {
			t.Errorf("%s: %s", q, v.Reason)
		}
		if Covers(p.Selections[0], health) {
			t.Errorf("%s: a query with a variable cannot be known to keep every line", q)
		}
	}
}

// The $1 of label_replace is no part of what the query selects, so it widens nothing.
func TestLabelReplaceArgumentsSelectNothing(t *testing.T) {
	p, err := logql.Parse(`label_replace(count_over_time({service_name="checkout"} |= "order placed" [5m]), "a", "$1", "b", "(.*)")`)
	if err != nil {
		t.Fatal(err)
	}
	if v := Evaluate(p.Selections[0], health); v.Used || len(v.Widened) > 0 {
		t.Errorf("read by %+v", v)
	}
}
