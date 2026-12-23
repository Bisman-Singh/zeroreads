package topology

import (
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/Bisman-Singh/zeroreads/internal/automaton"
)

// FluentBitConfig is a merged Fluent Bit YAML configuration.
type FluentBitConfig struct {
	Filters []map[string]any
	Outputs []map[string]any
}

// LoadFluentBit merges Fluent Bit YAML files (later files win; lists are replaced). A configuration
// with includes, in any spelling, is refused: Fluent Bit adds the included files' pipelines to its
// own, which these merge rules do not model.
func LoadFluentBit(files ...[]byte) (*FluentBitConfig, error) {
	merged, err := MergeFluentBit(files)
	if err != nil {
		return nil, err
	}
	if inc, ok := merged["includes"]; ok {
		return nil, fmt.Errorf("topology: fluent bit includes %v are not followed, so their outputs and filters would be unseen; "+
			"give zeroreads one configuration with the included files' contents in it", inc)
	}
	p := asMap(merged["pipeline"])
	c := &FluentBitConfig{}
	for i, x := range asList(p["filters"]) {
		f, err := foldKeys(asMap(x))
		if err != nil {
			return nil, fmt.Errorf("topology: fluent bit filter %d: %w", i, err)
		}
		c.Filters = append(c.Filters, f)
	}
	for i, x := range asList(p["outputs"]) {
		o, err := foldKeys(asMap(x))
		var procs map[string]any
		if err == nil {
			procs, err = foldKeys(asMap(o["processors"]))
		}
		if err != nil {
			return nil, fmt.Errorf("topology: fluent bit output %d: %w", i, err)
		}
		if _, ok := o["processors"]; ok {
			o["processors"] = procs
		}
		c.Outputs = append(c.Outputs, o)
	}
	return c, nil
}

// MergeFluentBit merges Fluent Bit YAML files like MergeFiles, with the section names zeroreads reads
// spelled in lower case first: Fluent Bit matches them case-insensitively, so Pipeline is pipeline.
func MergeFluentBit(files [][]byte) (map[string]any, error) {
	return mergeFiles("fluent bit", files, func(m map[string]any) error {
		if err := foldNames(m, "includes", "pipeline"); err != nil {
			return err
		}
		return foldNames(asMap(m["pipeline"]), "inputs", "filters", "outputs")
	})
}

// foldNames renames each key of m that equals one of names ignoring case to that name.
func foldNames(m map[string]any, names ...string) error {
	for _, name := range names {
		var found []string
		for k := range m {
			if strings.EqualFold(k, name) {
				found = append(found, k)
			}
		}
		if err := oneSpelling(found); err != nil {
			return err
		}
		if len(found) == 1 && found[0] != name {
			m[name] = m[found[0]]
			delete(m, found[0])
		}
	}
	return nil
}

// foldKeys lower-cases a map's keys: Fluent Bit reads plugin property names and processor groups
// case-insensitively, so Match and match are the same property.
func foldKeys(m map[string]any) (map[string]any, error) {
	spellings := map[string][]string{}
	for k := range m {
		spellings[strings.ToLower(k)] = append(spellings[strings.ToLower(k)], k)
	}
	out := make(map[string]any, len(m))
	for lower, found := range spellings {
		if err := oneSpelling(found); err != nil {
			return nil, err
		}
		out[lower] = m[found[0]]
	}
	return out, nil
}

// oneSpelling refuses two keys that differ only in case: Fluent Bit reads both, and one map key
// cannot say which value is meant.
func oneSpelling(found []string) error {
	if len(found) < 2 {
		return nil
	}
	sort.Strings(found)
	return fmt.Errorf("%s are one name to Fluent Bit, which reads each of them; give it once", strings.Join(found, " and "))
}

func asList(v any) []any { l, _ := v.([]any); return l }

// ID names a Fluent Bit plugin instance: its alias, else name#index.
func ID(m map[string]any, i int) string {
	if a, ok := m["alias"].(string); ok && a != "" {
		return a
	}
	return fmt.Sprintf("%v#%d", m["name"], i)
}

// tagMatcher returns the plugin's tag language as an anchored RE2 pattern. ok is false when it cannot
// be modelled, in which case callers must assume it matches every tag. A pattern with an environment
// variable, which Fluent Bit replaces before reading it, can be any pattern.
func tagMatcher(m map[string]any) (string, bool) {
	for _, k := range []string{"match", "match_regex"} {
		if v, _ := m[k].(string); strings.Contains(v, "${") {
			return "", false
		}
	}
	if re, ok := m["match_regex"].(string); ok && re != "" {
		if _, err := regexp.Compile(re); err != nil {
			return "", false
		}
		return re, true
	}
	if g, ok := m["match"].(string); ok && g != "" {
		return automaton.Glob(g), true
	}
	return "", true // no match: the plugin receives nothing
}

// intersects reports whether two tag languages can share a tag; "" is a plugin that receives none.
func intersects(a, b string) bool { return b != "" && automaton.Overlap(a, b) }

// OutputsReceiving returns the outputs that can receive a record carrying exactly tag; an output
// whose tag matching cannot be modelled is assumed to receive it.
func (c *FluentBitConfig) OutputsReceiving(tag string) []string {
	exact := automaton.Glob(tag)
	var out []string
	for i, o := range c.Outputs {
		if re, ok := tagMatcher(o); !ok || intersects(exact, re) {
			out = append(out, ID(o, i))
		}
	}
	sort.Strings(out)
	return out
}

// GlobMatches reports whether a Fluent Bit Match glob matches tag.
func GlobMatches(glob, tag string) bool {
	return automaton.Overlap(automaton.Glob(glob), automaton.Glob(tag))
}

// FluentBitDownstream returns the outputs that can receive records tagged by match after the filter
// aliased after, and the filters after that point that re-emit (rewrite_tag) or count
// (log_to_metrics) those records.
func (c *FluentBitConfig) FluentBitDownstream(match, after string) (outputs map[string]string, derived []string, err error) {
	start := 0
	if after != "" {
		start = -1
		for i, f := range c.Filters {
			if f["alias"] == after {
				start = i + 1
			}
		}
		if start < 0 {
			return nil, nil, fmt.Errorf("topology: no filter with alias %s", after)
		}
	}
	tags := automaton.Glob(match)
	for i, f := range c.Filters[start:] {
		name, _ := f["name"].(string)
		if !strings.EqualFold(name, "rewrite_tag") && !strings.EqualFold(name, "log_to_metrics") {
			continue
		}
		re, ok := tagMatcher(f)
		if !ok || intersects(tags, re) {
			derived = append(derived, ID(f, start+i))
		}
	}
	outputs = map[string]string{}
	for i, o := range c.Outputs {
		re, ok := tagMatcher(o)
		if !ok || intersects(tags, re) {
			outputs[ID(o, i)] = fmt.Sprint(o["name"])
		}
	}
	sort.Strings(derived)
	return outputs, derived, nil
}

// fluentBitPassThrough are the filters that only drop records: a record leaves one as it entered,
// or not at all.
var fluentBitPassThrough = map[string]bool{"grep": true, "throttle": true}

// fluentBitPasses reports whether filter f, named name in lower case, passes records on unchanged.
// expect only checks them, unless its action is result_key, which adds the result to every record.
func fluentBitPasses(f map[string]any, name string) bool {
	if name != "expect" {
		return fluentBitPassThrough[name]
	}
	action, set := f["action"]
	s, isString := action.(string)
	return !set || isString && (strings.EqualFold(s, "warn") || strings.EqualFold(s, "exit"))
}

// FluentBitRewrites returns what can change the records tagged by match after the filter aliased
// after: every later filter that can receive them, other than one that only drops or checks records
// and the re-emitting and counting ones FluentBitDownstream reports, and the log processors of every
// output that can receive them. What they pass on is not the record the rules matched, so the
// evidence, which describes what is stored, no longer describes it.
func (c *FluentBitConfig) FluentBitRewrites(match, after string) ([]string, error) {
	start := 0
	if after != "" {
		start = -1
		for i, f := range c.Filters {
			if f["alias"] == after {
				start = i + 1
			}
		}
		if start < 0 {
			return nil, fmt.Errorf("topology: no filter with alias %s", after)
		}
	}
	tags := automaton.Glob(match)
	receives := func(m map[string]any) bool {
		re, ok := tagMatcher(m)
		return !ok || intersects(tags, re)
	}
	var out []string
	for i, f := range c.Filters[start:] {
		name, _ := f["name"].(string)
		name = strings.ToLower(name)
		if fluentBitPasses(f, name) || name == "rewrite_tag" || name == "log_to_metrics" || !receives(f) {
			continue
		}
		out = append(out, ID(f, start+i))
	}
	for i, o := range c.Outputs {
		if p := asMap(o["processors"]); len(asList(p["logs"])) > 0 && receives(o) {
			out = append(out, ID(o, i)+" processors")
		}
	}
	sort.Strings(out)
	return out, nil
}
