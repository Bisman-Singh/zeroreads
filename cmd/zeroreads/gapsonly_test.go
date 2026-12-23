package main

import (
	"bytes"
	"context"
	"os"
	"strings"
	"testing"

	"github.com/Bisman-Singh/zeroreads/internal/app"
)

// When only evidence gaps fail the rules, the verdict says that no reader was found and what to do.
func TestVerdictSaysOnlyGapsFailTheRules(t *testing.T) {
	const line = "verify: no reader was found; only the evidence gaps above fail the rules. " +
		"Fix each gap, or add its key to policy.acknowledge if nobody depends on what it can hide, and run verify again\n"
	for _, only := range []bool{true, false} {
		var b bytes.Buffer
		res := &app.VerifyResult{Violations: []app.Violation{{RuleID: "r-a", Reasons: []string{"why"}}}, Keep: &app.RulesFile{}, GapsOnly: only}
		if code, err := printVerdict(&b, res, 1, "", false); err != nil || code != 3 {
			t.Fatalf("exit %d, %v", code, err)
		}
		if strings.HasSuffix(b.String(), line) != only {
			t.Errorf("only gaps %v: %q", only, b.String())
		}
	}
}

// Only a run where every rule fails by evidence gaps alone says so: not when a rule has a reason of its
// own beside the gap.
func TestVerifyKnowsWhenOnlyGapsFailTheRules(t *testing.T) {
	cfg, rules, _, plain := verifySetup(t, "")
	b, err := os.ReadFile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfg, bytes.Replace(b, []byte("ruler-not-checked, "), nil, 1), 0o600); err != nil {
		t.Fatal(err)
	}
	run := func(path string) string {
		return stdout(t, func() {
			if code, err := runVerify(context.Background(), []string{"-c", cfg, "-rules", path, "-drift=false"}); err != nil || code != 3 {
				t.Errorf("exit %d, %v", code, err)
			}
		})
	}
	if got := run(rules); strings.Contains(got, "no reader was found") {
		t.Errorf("a rule can hold errors too: %s", got)
	}
	rf, err := app.LoadRules(rules)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rf.Rules {
		if r.ID == plain {
			rf.Rules = []app.EnforcedRule{r}
		}
	}
	one := rules + ".one.json"
	if err := app.SaveRules(one, rf); err != nil {
		t.Fatal(err)
	}
	if got := run(one); !strings.Contains(got, "no reader was found") {
		t.Errorf("only the gap fails the rule: %s", got)
	}
}
