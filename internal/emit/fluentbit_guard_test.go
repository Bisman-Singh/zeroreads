package emit

import (
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

	"github.com/Bisman-Singh/zeroreads/internal/dialect"
)

// Every text path a rule reads has a filter that takes the rule off a record whose text names a
// level, after the rules are tagged and before anything is counted or removed.
func TestFluentBitChecksEveryTextPath(t *testing.T) {
	rules := []Rule{
		{ID: "r-plain", ScopeAttr: "service.name", ScopeValue: "checkout", Language: `\Atick [0-9]+\z`, Action: "drop"},
		{ID: "r-field", ScopeAttr: "service.name", ScopeValue: "orders", Field: "msg", Language: `\Atick [0-9]+\z`, Action: "drop"},
	}
	out, err := FluentBit([][]byte{[]byte(fluentBitUnit)}, fbTarget(), rules, Enforce)
	if err != nil {
		t.Fatal(err)
	}
	var cfg struct {
		Pipeline struct {
			Filters []struct {
				Name, Match, Alias, Remove string
				Condition                  []string
			}
		}
	}
	if err := yaml.Unmarshal(out, &cfg); err != nil {
		t.Fatal(err)
	}
	severe, err := dialect.Onigmo(SevereLinePattern)
	if err != nil {
		t.Fatal(err)
	}
	filters := cfg.Pipeline.Filters
	lastTag, firstCount := -1, len(filters)
	for i, f := range filters {
		if strings.HasPrefix(f.Alias, "zeroreads_tag_") {
			lastTag = i
		}
		if f.Name == "log_to_metrics" && i < firstCount {
			firstCount = i
		}
	}
	for _, path := range []string{"text", "$body['msg']"} {
		at := -1
		for i, f := range filters {
			if f.Name == "modify" && f.Match == "app" && f.Remove == "zeroreads_rule" && slices.Equal(f.Condition, []string{"Key_value_matches " + path + " " + severe}) {
				at = i
			}
		}
		if at <= lastTag || at >= firstCount {
			t.Errorf("%s: its text guard is filter %d; it must run after filter %d, the last tag, and before filter %d, the first count", path, at, lastTag, firstCount)
		}
	}
}
