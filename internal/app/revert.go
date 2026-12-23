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

// DeployedNote says how the deployed pipeline config was compared; the differences follow it.
func (res *VerifyResult) DeployedNote() string {
	note := "deployed pipeline config is not what emit produces for these rules with this version, "
	if res.DeployedMode == "" {
		return note + "and it is equally far from shadow and enforce mode, so which one is deployed is unknown"
	}
	return note + "compared in " + res.DeployedMode + " mode"
}

// DeployedRemedy says what settles a difference between the deployed and the emitted config. An
// upgrade that changes what emit writes is one cause, and a change by hand another.
func (res *VerifyResult) DeployedRemedy() string {
	settles := "emitting and deploying again settles it"
	if len(res.Violations) > 0 {
		settles = "the revert settles that too"
	}
	return settles + ", unless someone changed the config by hand; such a change is lost"
}
