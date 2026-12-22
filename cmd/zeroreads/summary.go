package main

import (
	"fmt"
	"path/filepath"
	"slices"

	"github.com/Bisman-Singh/zeroreads/internal/analyze"
	"github.com/Bisman-Singh/zeroreads/internal/app"
)

// analyzeSummary is analyze's one line: what was decided and where the report went.
func analyzeSummary(rep *app.Report, dir string) string {
	acted, dated := 0, 0
	for _, r := range rep.Recommendations {
		if r.Action != "none" {
			acted++
		}
		if r.Action != "none" && r.Dated != "" {
			dated++
		}
	}
	fixed := ""
	if dated > 0 {
		fixed = fmt.Sprintf(" (%d with a fixed date, left out of the totals)", dated)
	}
	return fmt.Sprintf("%d rules, %d act%s, %s; wrote %s, report.json, rules.json",
		len(rep.Recommendations), acted, fixed, gapCount(rep.Gaps), app.Printable(filepath.Join(dir, "report.md")))
}

// withoutLines is what analyze says of the services that had no log lines, at most five by name.
func withoutLines(rep *app.Report) []string {
	const shown = 5
	out := rep.NoLines
	if n := len(out) - shown; n > 0 {
		more := "1 more service had no log lines; the report names it."
		if n > 1 {
			more = fmt.Sprintf("%d more services had no log lines; the report names them.", n)
		}
		out = append(slices.Clone(out[:shown]), more)
	}
	if rep.LabelHint != "" {
		out = append(slices.Clone(out), rep.LabelHint)
	}
	return out
}

// gapCount counts the evidence gaps, and apart those the policy accepts.
func gapCount(gaps []analyze.Gap) string {
	n, accepted := len(gaps), 0
	for _, g := range gaps {
		if g.Acknowledged {
			accepted++
		}
	}
	s := fmt.Sprintf("%d evidence gaps", n)
	if n == 1 {
		s = "1 evidence gap"
	}
	switch {
	case accepted == 0:
		return s
	case accepted < n:
		return fmt.Sprintf("%s, %d acknowledged", s, accepted)
	case n == 1:
		return s + ", acknowledged"
	case n == 2:
		return s + ", both acknowledged"
	}
	return s + ", all acknowledged"
}
