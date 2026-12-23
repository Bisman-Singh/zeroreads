package main

import (
	"strings"
	"testing"

	"github.com/Bisman-Singh/zeroreads/internal/analyze"
	"github.com/Bisman-Singh/zeroreads/internal/app"
)

// analyze names the report it wrote with the directory joined as a path, however -o was written,
// and counts the acting rules with a fixed date.
func TestAnalyzeSummaryJoinsTheDirectory(t *testing.T) {
	rep := &app.Report{Recommendations: []analyze.Recommendation{{Action: "drop", Dated: "2026-12-22"}, {Action: "drop"}, {Action: "none"}},
		Gaps: []analyze.Gap{{Key: "k"}}}
	for dir, want := range map[string]string{
		"out/":    "3 rules, 2 act (1 with a fixed date, left out of the totals), 1 evidence gap; wrote out/report.md, report.json, rules.json",
		"out":     "3 rules, 2 act (1 with a fixed date, left out of the totals), 1 evidence gap; wrote out/report.md, report.json, rules.json",
		"./out//": "3 rules, 2 act (1 with a fixed date, left out of the totals), 1 evidence gap; wrote out/report.md, report.json, rules.json",
		".":       "3 rules, 2 act (1 with a fixed date, left out of the totals), 1 evidence gap; wrote report.md, report.json, rules.json",
	} {
		if got := analyzeSummary(rep, dir); got != want {
			t.Errorf("-o %s:\n got %s\nwant %s", dir, got, want)
		}
	}
}

// Acknowledged gaps are counted apart, so that the setting is seen to work.
func TestAnalyzeSummaryCountsAcknowledgedGaps(t *testing.T) {
	yes, no := analyze.Gap{Acknowledged: true}, analyze.Gap{}
	for want, gaps := range map[string][]analyze.Gap{
		"0 evidence gaps;":                    nil,
		"2 evidence gaps;":                    {no, no},
		"1 evidence gap, acknowledged;":       {yes},
		"2 evidence gaps, both acknowledged;": {yes, yes},
		"3 evidence gaps, all acknowledged;":  {yes, yes, yes},
		"3 evidence gaps, 1 acknowledged;":    {no, yes, no},
	} {
		if got := analyzeSummary(&app.Report{Gaps: gaps}, "out"); !strings.Contains(got, ", "+want) {
			t.Errorf("got %s, want %s", got, want)
		}
	}
}
