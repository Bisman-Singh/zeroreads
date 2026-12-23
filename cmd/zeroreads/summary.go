package main

import (
	"fmt"
	"path/filepath"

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
	return fmt.Sprintf("%d rules, %d act%s, %d evidence gaps; wrote %s, report.json, rules.json",
		len(rep.Recommendations), acted, fixed, len(rep.Gaps), app.Printable(filepath.Join(dir, "report.md")))
}
