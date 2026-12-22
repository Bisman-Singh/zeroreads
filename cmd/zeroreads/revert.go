package main

import (
	"fmt"
	"io"
	"strings"

	"github.com/Bisman-Singh/zeroreads/internal/app"
)

// printRevert names, by ID, the rules to stop enforcing and the other rules, which -o writes as the
// rules file to deploy, so a log written without -o, such as a GitHub Action's, says what to deploy.
// An ID is no log or query text.
func printRevert(w io.Writer, res *app.VerifyResult, out string) error {
	reverted := make([]string, len(res.Violations))
	for i, v := range res.Violations {
		reverted[i] = v.RuleID
	}
	msg := "verify: to revert, stop enforcing " + strings.Join(reverted, ", ")
	switch kept := keptIDs(res); {
	case out == "-":
		msg += "; the other rules follow" // printed after this line
	case len(kept) == 0:
		msg += "; no other rule is left, so deploy the pipeline config without zeroreads rules"
	case out == "":
		msg += ": emit and deploy the other rules, " + strings.Join(kept, ", ") + "; -o FILE writes them as a rules file"
	default:
		msg += ": emit and deploy the other rules, written to " + app.Printable(out)
	}
	_, err := fmt.Fprintln(w, msg)
	return err
}

// keptIDs are the IDs of the rules verify keeps.
func keptIDs(res *app.VerifyResult) []string {
	if res.Keep == nil {
		return nil
	}
	ids := make([]string, len(res.Keep.Rules))
	for i, r := range res.Keep.Rules {
		ids[i] = r.ID
	}
	return ids
}
