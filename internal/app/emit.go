package app

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"
)

// CheckEmit refuses rules that the configuration no longer allows, before emit writes them for the
// given format. Analyze decided them under the policy and against the pipeline it read then: since
// then a rule may have been exempted or its action taken out of policy.actions, and the pipeline may
// have gained a destination without evidence. The error pattern in force decides which lines are
// error-like, whatever pattern a rule was analysed under. A configuration for another runtime than
// the one analysed would enforce in front of destinations nobody checked. Without rules emit writes
// the pipeline unchanged, so there is nothing to refuse.
func CheckEmit(c *Config, rf *RulesFile, format string) error {
	if len(rf.Rules) == 0 {
		return nil
	}
	if format != "policy" && format != c.Runtime {
		return fmt.Errorf("-format %s, but the configuration's runtime is %s: the rules were checked against the destinations of the %s pipeline, not of a %s one; set runtime: %s and run analyze again",
			format, c.Runtime, c.Runtime, format, format)
	}
	if err := c.checkScope(rf, format); err != nil {
		return err
	}
	if changed := c.scopeChanges(rf, format); len(changed) > 0 {
		return errors.New(strings.Join(changed, "; "))
	}
	errorLike, err := c.errorLike()
	if err != nil {
		return err
	}
	text := &disclosure{show: c.Output.ShowText}
	for _, r := range rf.Rules {
		if !slices.Contains(c.Policy.Actions, r.Action) {
			return fmt.Errorf("rule %s: its action %s is no longer in policy.actions; run analyze again", r.ID, r.Action)
		}
		entry, err := c.exemptBy(r)
		if err != nil {
			return err
		}
		if entry != "" {
			return fmt.Errorf("rule %s is exempt by policy.exempt entry %q, and an exempt rule never gets an action; run analyze again", r.ID, entry)
		}
		why, err := errorLikeRule(r, errorLike, text)
		if err != nil {
			return err
		}
		if why != "" {
			return fmt.Errorf("rule %s: under the error pattern in force, %s; verify -o FILE writes the rules without it, so emit FILE, or when nothing is enforced yet, run analyze again", r.ID, why)
		}
	}
	if format == "policy" {
		return nil // a policy file names no pipeline to check
	}
	gaps, err := c.topologyGaps(&Report{})
	if err != nil {
		return err
	}
	if open := c.unacknowledged(gaps, &disclosure{show: true}); len(open) > 0 { // emit's errors go to the person running it
		return fmt.Errorf("the %s pipeline has gaps the policy does not acknowledge, so no rule is safe to enforce there: %s", c.Runtime, strings.Join(open, "; "))
	}
	return nil
}

// OldRules warns that the rules were decided so long ago that no line of the evidence they rest on is
// inside today's evidence window, or is "" when they were not. A reader stored since then is unknown to
// them. It is a warning, not a refusal: verify checks the same rules against today's readers.
func OldRules(c *Config, rf *RulesFile, now time.Time) string {
	if len(rf.Rules) == 0 {
		return ""
	}
	const check = "; run verify on them, or analyze again, before enforcing them"
	if rf.GeneratedAt.IsZero() {
		return "warning: the rules file does not say when its rules were decided, so a reader added since is unknown to them" + check
	}
	if age := now.Sub(rf.GeneratedAt); age > c.Evidence.Window.Duration {
		return fmt.Sprintf("warning: these rules were decided on %s, longer ago than the evidence window of %s, so a reader added since is unknown to them%s",
			rf.GeneratedAt.UTC().Format(time.DateOnly), shortDuration(c.Evidence.Window.Duration), check)
	}
	return ""
}

// exemptBy is the policy.exempt entry that exempts rule r, or "" when none does. Entries are read as
// analyze reads them: one starting with r- is a rule ID, any other a regular expression matched
// against the rule's template.
func (c *Config) exemptBy(r EnforcedRule) (string, error) {
	for _, e := range c.Policy.Exempt {
		if strings.HasPrefix(e, "r-") {
			if e == r.ID {
				return e, nil
			}
			continue
		}
		re, err := regexp.Compile(e)
		if err != nil {
			return "", fmt.Errorf("policy.exempt %q: %w", e, err)
		}
		if re.MatchString(r.Template) {
			return e, nil
		}
	}
	return "", nil
}
