package topology

import (
	"fmt"
	"path"
	"slices"
	"sort"
	"strings"
)

// VectorConfig is a merged Vector configuration.
type VectorConfig struct {
	Sources    map[string]map[string]any
	Transforms map[string]map[string]any
	Sinks      map[string]map[string]any
}

// LoadVector merges Vector YAML files (later files win).
func LoadVector(files ...[]byte) (*VectorConfig, error) {
	merged, err := MergeFiles("vector", files)
	if err != nil {
		return nil, err
	}
	c := &VectorConfig{Sources: section(merged, "sources"), Transforms: section(merged, "transforms"), Sinks: section(merged, "sinks")}
	for id, t := range c.Transforms {
		if _, err := c.inputs(t); err != nil {
			return nil, fmt.Errorf("topology: transform %s: %w", id, err)
		}
	}
	for id, s := range c.Sinks {
		if _, err := c.inputs(s); err != nil {
			return nil, fmt.Errorf("topology: sink %s: %w", id, err)
		}
	}
	return c, nil
}

func section(m map[string]any, k string) map[string]map[string]any {
	out := map[string]map[string]any{}
	for id, v := range asMap(m[k]) {
		out[id] = asMap(v)
	}
	return out
}

// inputs are a component's input references. Vector replaces environment variables in its
// configuration before reading it, so a reference with one can name any component: refused.
func (c *VectorConfig) inputs(comp map[string]any) ([]string, error) {
	in, err := stringList(comp["inputs"])
	if err != nil {
		return nil, err
	}
	for _, ref := range in {
		if strings.Contains(ref, "$") {
			return nil, fmt.Errorf("input %q names an environment variable, which is not expanded here; give the configuration with it expanded", ref)
		}
	}
	return in, nil
}

// consumes reports whether an input reference selects component id: exact, a named output of it
// ("id.output"), or a glob pattern matching either.
func consumes(ref, id string) bool {
	if ref == id || strings.HasPrefix(ref, id+".") {
		return true
	}
	if strings.ContainsAny(ref, "*?[") {
		if ok, _ := path.Match(ref, id); ok {
			return true
		}
		base := strings.SplitN(ref, ".", 2)[0]
		if ok, _ := path.Match(base, id); ok {
			return true
		}
	}
	return false
}

// Consumers lists the transforms and sinks that take id as an input.
func (c *VectorConfig) Consumers(id string) (transforms, sinks []string) {
	for tid, t := range c.Transforms {
		in, _ := c.inputs(t)
		for _, ref := range in {
			if consumes(ref, id) {
				transforms = append(transforms, tid)
				break
			}
		}
	}
	for sid, s := range c.Sinks {
		in, _ := c.inputs(s)
		for _, ref := range in {
			if consumes(ref, id) {
				sinks = append(sinks, sid)
				break
			}
		}
	}
	sort.Strings(transforms)
	sort.Strings(sinks)
	return transforms, sinks
}

// VectorDownstream returns every sink reachable from component id, with a path to each, and the
// log_to_metric transforms on the way (they turn logs into metrics: counting consumers).
func (c *VectorConfig) VectorDownstream(id string) (map[string][]string, []string, error) {
	if _, ok := c.Sources[id]; !ok {
		if _, ok := c.Transforms[id]; !ok {
			return nil, nil, fmt.Errorf("topology: vector component %s not found", id)
		}
	}
	sinks := map[string][]string{}
	var derived []string
	seen := map[string]bool{}
	var walk func(from string, pathSoFar []string)
	walk = func(from string, pathSoFar []string) {
		if seen[from] {
			return
		}
		seen[from] = true
		ts, ss := c.Consumers(from)
		for _, s := range ss {
			if _, dup := sinks[s]; !dup {
				sinks[s] = append(append([]string(nil), pathSoFar...), from+"->"+s)
			}
		}
		for _, t := range ts {
			if typ, _ := c.Transforms[t]["type"].(string); typ == "log_to_metric" && !slices.Contains(derived, t) {
				derived = append(derived, t)
			}
			walk(t, append(append([]string(nil), pathSoFar...), from+"->"+t))
		}
	}
	walk(id, nil)
	sort.Strings(derived)
	return sinks, derived, nil
}

// vectorPassThrough are the transform types that only drop or route events: an event leaves one as
// it entered, or not at all. sample also adds its rate to each event unless sample_rate_key is empty.
var vectorPassThrough = map[string]bool{"filter": true, "route": true, "exclusive_route": true, "throttle": true, "dedupe": true}

// VectorRewrites returns the transforms after component id, on the way to any sink, that can change
// an event: what they send on is not the event the rules matched at id, so the evidence, which
// describes what is stored, no longer describes it. log_to_metric transforms are left to
// VectorDownstream, a remap whose program is empty or only "." changes nothing, and any other type,
// unknown ones included, can change the event.
func (c *VectorConfig) VectorRewrites(id string) ([]string, error) {
	if _, ok := c.Sources[id]; !ok {
		if _, ok := c.Transforms[id]; !ok {
			return nil, fmt.Errorf("topology: vector component %s not found", id)
		}
	}
	var out []string
	seen := map[string]bool{}
	var walk func(from string)
	walk = func(from string) {
		ts, _ := c.Consumers(from)
		for _, t := range ts {
			if seen[t] {
				continue
			}
			seen[t] = true
			if c.mayRewrite(c.Transforms[t]) {
				out = append(out, t)
			}
			walk(t)
		}
	}
	walk(id)
	sort.Strings(out)
	return out, nil
}

func (c *VectorConfig) mayRewrite(t map[string]any) bool {
	typ, _ := t["type"].(string)
	switch {
	case typ == "log_to_metric" || vectorPassThrough[typ]:
		return false
	case typ == "sample":
		key, isString := t["sample_rate_key"].(string)
		return !isString || key != ""
	case typ == "remap":
		src, isString := t["source"].(string)
		_, hasFile := t["file"]
		_, hasFiles := t["files"]
		return !isString || hasFile || hasFiles || (strings.TrimSpace(src) != "" && strings.TrimSpace(src) != ".")
	}
	return true
}
