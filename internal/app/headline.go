package app

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/Bisman-Singh/zeroreads/internal/analyze"
)

// headline is the report's opening: how many rules act, what they remove and what that
// costs. It gives no figure when no acting rule removes lines that recur.
func headline(rep *Report) string {
	a := tally(rep.Recommendations)
	var b strings.Builder
	fmt.Fprintf(&b, "%s decided, %d act.", count(len(rep.Recommendations), "rule"), a.acting)
	switch {
	case rep.RemovedPerDay > 0:
		b.WriteString(" " + removal(rep) + "\n\n")
	case a.acting > 0:
		b.WriteString(" No acting rule removes lines that can be expected every day, so there is no figure to report.\n\n")
	case len(rep.Recommendations) == 1:
		b.WriteString(" It is blocked, so there is no figure to report. The rule's section below says why.\n\n")
	case len(rep.Recommendations) > 1:
		fmt.Fprintf(&b, " All %d are blocked, so there is no figure to report. Each rule's section below says why.\n\n", len(rep.Recommendations))
	default:
		b.WriteString("\n\n")
	}
	if rep.RemovedPerDay > 0 {
		b.WriteString(bound(rep, a))
	}
	if a.dated > 0 {
		left := "Left out"
		if rep.RemovedPerDay > 0 {
			left += " of these figures"
		}
		fmt.Fprintf(&b, "%s: %s/day removed by %d acting %s with a fixed date. Such a rule matches only lines of that date and stops matching once it has passed.\n\n",
			left, humanBytes(rep.DatedPerDay), a.dated, plural(a.dated, "rule"))
	}
	return b.String()
}

// acts is what the headline says about the acting rules. All but acting and dated leave out rules
// with a fixed date, as the figures do.
type acts struct {
	acting, dated, bounded int
}

func tally(recs []analyze.Recommendation) acts {
	var a acts
	for _, r := range recs {
		if r.Action == "none" {
			continue
		}
		a.acting++
		if r.Dated != "" {
			a.dated++
			continue
		}
		if r.UpperBound {
			a.bounded++
		}
	}
	return a
}

// removal says what the acting rules remove a day and, at the operator's prices, a month.
func removal(rep *Report) string {
	upTo, about := "", "about "
	if rep.UpperBoundPerDay > 0 {
		upTo, about = "up to ", "up to "
	}
	s := fmt.Sprintf("Removes %s%s/day", upTo, humanBytes(rep.RemovedPerDay))
	if p := rep.Pricing; p.Set() {
		s += fmt.Sprintf(", %s a month at your prices (%s %s per GB, %s %s per million lines)",
			money(about, rep.MonthlyCost, p.Currency), decimal(p.PerGB), p.Currency, decimal(p.PerMillionLines), p.Currency)
	}
	return s + "."
}

// bound says how much of the figures is only the most that dedupe and rollup rules could remove.
func bound(rep *Report, a acts) string {
	if rep.UpperBoundPerDay <= 0 {
		return ""
	}
	s := "Of that, " + humanBytes(rep.UpperBoundPerDay) + "/day"
	if rep.Pricing.Set() {
		s += " and " + money("", rep.UpperBoundMonthlyCost, rep.Pricing.Currency) + " a month"
	}
	if rep.UpperBoundPerDay == rep.RemovedPerDay {
		s = "All of that"
	}
	return fmt.Sprintf("%s is the most %s could remove. Dedupe and rollup keep one line per interval, so they remove less than this, and almost nothing when a line comes less often than the interval.\n\n",
		s, count(a.bounded, "dedupe or rollup rule"))
}

// money is an amount with its currency. One that would round to nothing says so.
func money(about string, amount float64, currency string) string {
	if amount > 0 && amount < 0.01 {
		return "less than 0.01 " + currency
	}
	return fmt.Sprintf("%s%.2f %s", about, amount, currency)
}

// decimal is a price as its owner writes it, never with an exponent.
func decimal(v float64) string { return strconv.FormatFloat(v, 'f', -1, 64) }

func count(n int, noun string) string { return fmt.Sprintf("%d %s", n, plural(n, noun)) }

func plural(n int, noun string) string {
	if n == 1 {
		return noun
	}
	return noun + "s"
}
