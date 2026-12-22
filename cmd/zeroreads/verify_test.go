package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/Bisman-Singh/zeroreads/internal/app"
	"github.com/Bisman-Singh/zeroreads/internal/emit"
)

// verify -o - prints the rules that remain safe into a log the chart keeps. With text hidden it
// names them by ID, since their templates and languages are log lines.
func TestPrintKeepLeavesOutRuleText(t *testing.T) {
	res := &app.VerifyResult{Keep: &app.RulesFile{Rules: []app.EnforcedRule{
		{Rule: emit.Rule{ID: "r-a", Language: `\Acard 4111 declined\z`, Action: "drop"}, Template: "card 4111 declined"},
		{Rule: emit.Rule{ID: "r-b", Language: `\Aok\z`, Action: "drop"}, Template: "ok"},
	}}}
	var hidden, shown, none bytes.Buffer
	if err := printKeep(&hidden, res.Shown(false)); err != nil {
		t.Fatal(err)
	}
	if s := hidden.String(); strings.Contains(s, "4111") || !strings.Contains(s, "r-a, r-b") {
		t.Fatalf("text hidden: %q", s)
	}
	if err := printKeep(&shown, res.Shown(true)); err != nil {
		t.Fatal(err)
	}
	if s := shown.String(); !strings.Contains(s, "card 4111 declined") || !strings.Contains(s, `"ID": "r-b"`) {
		t.Fatalf("text shown: %q", s)
	}
	if err := printKeep(&none, (&app.VerifyResult{Keep: &app.RulesFile{}}).Shown(false)); err != nil {
		t.Fatal(err)
	}
	if s := none.String(); !strings.Contains(s, "remain safe: none") {
		t.Fatalf("no rule kept: %q", s)
	}
}
