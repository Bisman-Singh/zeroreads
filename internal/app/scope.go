package app

import (
	"cmp"
	"errors"
	"fmt"
)

// The default scope: Loki stores the resource attribute service.name as the label service_name.
const (
	defaultOTelAttribute = "service.name"
	defaultLokiLabel     = "service_name"
)

// defaults fills in the scope's names, and records the one left to its default beside another one set
// to something else: nothing then says that both name the same thing.
func (s *ScopeConfig) defaults() {
	attr, label := s.OTelAttribute, s.LokiLabel
	s.OTelAttribute, s.LokiLabel = cmp.Or(attr, defaultOTelAttribute), cmp.Or(label, defaultLokiLabel)
	switch {
	case attr == "" && s.LokiLabel != defaultLokiLabel:
		s.unset = "otel_attribute"
	case label == "" && s.OTelAttribute != defaultOTelAttribute:
		s.unset = "loki_label"
	}
}

// removesByAttribute reports whether rules in format remove lines by scope.otel_attribute. Vector's and
// Fluent Bit's remove by vector.scope_path and fluentbit.scope_key, which are required settings.
func removesByAttribute(format string) bool { return format == "collector" || format == "policy" }

// mismatch is why the scope's two names may not mean the same thing, or "". Readers are judged on the
// lines with a Loki label, and the rules remove the lines with a resource attribute: when the two
// differ, a rule removes lines nobody judged.
func (s ScopeConfig) mismatch() string {
	switch s.unset {
	case "otel_attribute":
		return fmt.Sprintf("scope.loki_label is %s but scope.otel_attribute is not set: readers are judged on the Loki label %s "+
			"while the rules remove lines by the resource attribute %s, its default when unset; set scope.otel_attribute to the resource attribute that Loki stores as %s",
			s.LokiLabel, s.LokiLabel, s.OTelAttribute, s.LokiLabel)
	case "loki_label":
		return fmt.Sprintf("scope.otel_attribute is %s but scope.loki_label is not set: readers are judged on the Loki label %s, its default when unset, "+
			"while the rules remove lines by the resource attribute %s; set scope.loki_label to the label that Loki stores %s as",
			s.OTelAttribute, s.LokiLabel, s.OTelAttribute, s.OTelAttribute)
	}
	return ""
}

// checkScope refuses to emit, verify or rewrite for rules of format whose scope has one name set and
// the other left to its default. Analyze only says so: its report is right about the label's lines, and
// without a rule in a pipeline nothing is removed.
func (c *Config) checkScope(rf *RulesFile, format string) error {
	if why := c.Scope.mismatch(); why != "" && len(rf.Rules) > 0 && removesByAttribute(format) {
		return errors.New(why)
	}
	return nil
}

// scopeChanges are the reasons the rules may remove other lines than the ones judged now: they were
// made for another label or attribute than the configuration names.
func (c *Config) scopeChanges(rf *RulesFile, format string) []string {
	var out []string
	if label := cmp.Or(c.Scope.LokiLabel, defaultLokiLabel); rf.LokiLabel != label {
		out = append(out, fmt.Sprintf("the rules were made for scope.loki_label %s, and it is %s now; run analyze again", rf.LokiLabel, label))
	}
	if !removesByAttribute(format) {
		return out
	}
	attr := cmp.Or(c.Scope.OTelAttribute, defaultOTelAttribute)
	for _, r := range rf.Rules {
		if r.ScopeAttr != attr {
			return append(out, fmt.Sprintf("the rules remove lines by the resource attribute %s, and scope.otel_attribute is %s now; run analyze again", r.ScopeAttr, attr))
		}
	}
	return out
}
