package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The hosted runner owns the step summary file, and the image runs as another user that cannot write to
// it. The verdict must still be printed and the exit code must still say a rule is unsafe.
func TestAnUnwritableStepSummaryKeepsTheVerdict(t *testing.T) {
	cfg, rules, bad, _ := verifySetup(t, "")
	summary := filepath.Join(t.TempDir(), "summary.md")
	if err := os.WriteFile(summary, nil, 0o444); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GITHUB_STEP_SUMMARY", summary)
	var code int
	var err error
	printed := stdout(t, func() {
		code, err = runVerify(context.Background(), []string{"-c", cfg, "-rules", rules, "-drift=false"})
	})
	if err != nil || code != 3 || !strings.Contains(printed, bad) {
		t.Fatalf("exit %d, error %v, printed %q; want exit 3 naming %s", code, err, printed, bad)
	}
}
