package main

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/Bisman-Singh/zeroreads/internal/app"
)

// printVerdict prints what verify decided about the total rules it checked, and returns its exit code.
// out is the -o flag. Without show no log or query text is printed, and a note says so when some was
// left out.
func printVerdict(w io.Writer, res *app.VerifyResult, total int, out string, show bool) (code int, err error) {
	var b strings.Builder
	rules := res.RulesChecked(total)
	switch {
	case len(res.Violations) > 0:
		code = 3
		for _, v := range res.Violations {
			fmt.Fprintf(&b, "verify: rule %s is no longer safe:\n", v.RuleID)
			for _, r := range v.Reasons {
				fmt.Fprintf(&b, "  - %s\n", app.Printable(r))
			}
		}
		rest := "%d remain safe"
		if len(res.Unchecked) > 0 {
			rest = "the other %d could not be fully checked"
		}
		fmt.Fprintf(&b, "verify: %d of %d rules must be reverted; "+rest+"\n", len(res.Violations), total, len(res.Keep.Rules))
	case len(res.Unchecked) > 0:
		code = 1
		fmt.Fprintf(&b, "verify: could not check the %s; nothing is reverted, since none is proven unsafe, but a reader in the evidence that could not be read stays unknown until it can be\n", rules)
	case res.DriftUnmeasured != "":
		code = 1
		fmt.Fprintf(&b, "verify: the readers of all %s were checked and none is unsafe, but drift could not be measured\n", rules)
	case len(res.DeployedDiffs) > 0:
		fmt.Fprintf(&b, "verify: none of the %s is unsafe, so none has to be reverted\n", rules)
	default:
		fmt.Fprintf(&b, "verify: all %s are still safe\n", rules)
	}
	if note := res.DatedNote(); note != "" {
		fmt.Fprintf(&b, "verify: %s\n", note)
	}
	if len(res.DeployedDiffs) > 0 {
		code = 3
		fmt.Fprintf(&b, "verify: the %s:\n", res.DeployedNote())
		for _, d := range res.DeployedDiffs {
			fmt.Fprintf(&b, "  - %s\n", app.Printable(d))
		}
		fmt.Fprintf(&b, "verify: %s\n", res.DeployedRemedy())
	}
	revert := len(res.Violations) > 0
	if revert {
		if err := printRevert(&b, res, out, show); err != nil {
			return 0, err
		}
	}
	if res.GapsOnly {
		b.WriteString("verify: no reader was found; only the evidence gaps above fail the rules. " +
			"Fix each gap, or add its key to policy.acknowledge if nobody depends on what it can hide, and run verify again\n")
	}
	if res.TextHidden || revert && out == "-" && !show && len(res.Keep.Rules) > 0 {
		fmt.Fprintf(&b, "verify: %s\n", app.HiddenTextNote)
	}
	_, err = io.WriteString(w, b.String())
	return code, err
}

// printRevert says in one line how to revert: the rules to stop enforcing and the other rules to
// deploy, by ID, since an ID is no log or query text. So the log of a scheduled Job or of a GitHub
// Action says what to deploy. Only with -o - and show does the rules file itself follow.
func printRevert(w io.Writer, res *app.VerifyResult, out string, show bool) error {
	reverted := make([]string, len(res.Violations))
	for i, v := range res.Violations {
		reverted[i] = v.RuleID
	}
	msg := "verify: to revert, stop enforcing " + strings.Join(reverted, ", ")
	printed := false
	switch {
	case len(res.Keep.Rules) == 0:
		msg += "; no other rule is left, so deploy the pipeline config without zeroreads rules"
	case out == "-" && show:
		msg += ": emit and deploy the other rules, printed below as a rules file"
		printed = true
	case out == "" || out == "-":
		msg += ": emit and deploy the other rules, " + strings.Join(keptIDs(res), ", ") + "; -o FILE writes them as a rules file"
	default:
		msg += ": emit and deploy the other rules, written to " + app.Printable(out)
	}
	if _, err := fmt.Fprintln(w, msg); err != nil || !printed {
		return err
	}
	b, err := json.MarshalIndent(res.Keep, "", "  ")
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(w, "%s\n", b)
	return err
}

// keptIDs are the IDs of the rules verify keeps.
func keptIDs(res *app.VerifyResult) []string {
	ids := make([]string, len(res.Keep.Rules))
	for i, r := range res.Keep.Rules {
		ids[i] = r.ID
	}
	return ids
}
