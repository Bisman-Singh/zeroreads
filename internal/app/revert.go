package app

import (
	"strings"
)

// revertSummary is the step summary's revert: the rules verify keeps, by ID, which are no log or
// query text, so a job run without -o still says what to deploy.
func revertSummary(keep *RulesFile) string {
	if keep == nil || len(keep.Rules) == 0 {
		return "\nNo other rule is left: to revert, deploy the pipeline config without zeroreads rules.\n"
	}
	ids := make([]string, len(keep.Rules))
	for i, r := range keep.Rules {
		ids[i] = Code(r.ID)
	}
	return "\nTo revert, emit and deploy the other rules: " + strings.Join(ids, ", ") +
		". `zeroreads verify -o FILE` writes them as a rules file.\n"
}
