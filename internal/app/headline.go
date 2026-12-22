package app

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Bisman-Singh/zeroreads/internal/analyze"
)

// headline is the report's opening: how many rules act, what they remove, what that costs, and what
// the figures rest on. It gives no figure when no acting rule removes lines that recur.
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
		b.WriteString(bound(rep, a) + basis(rep, a) + partial(rep, a))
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
	archived, aggregated   bool
	partial                []string // services that logged in less than half of the window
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
		a.archived = a.archived || r.Action == "archive"
		a.aggregated = a.aggregated || r.Action == "aggregate"
		c := r.Candidate
		if c.Logged > 0 && c.Logged < c.Window/2 && !slices.Contains(a.partial, c.Service) {
			a.partial = append(a.partial, c.Service)
		}
	}
	slices.Sort(a.partial)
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

// basis says what a cost figure rests on and leaves out.
func basis(rep *Report, a acts) string {
	p := rep.Pricing
	if !p.Set() {
		return ""
	}
	var s []string
	s = append(s, fmt.Sprintf("The cost is 30 times the daily volume, worked out from the last %s of logs.", windowText(rep.Window)))
	if p.PerGB > 0 {
		s = append(s, "A GB is 10^9 bytes of log lines.")
	}
	s = append(s, "Your log service may count differently, so this is not your billed volume, and it is not a promised saving.")
	switch {
	case a.archived && a.aggregated:
		s = append(s, "The cost of storing archived lines, and of the metrics that replace aggregated ones, is not subtracted.")
	case a.archived:
		s = append(s, "The cost of storing archived lines is not subtracted.")
	case a.aggregated:
		s = append(s, "The cost of the metrics that replace aggregated lines is not subtracted.")
	}
	return strings.Join(s, " ") + "\n\n"
}

// shownServices is how many services the headline names.
const shownServices = 5

// partial names the services with a counted rule that logged in a small part of the window: a day's
// volume worked out from it is right only when each window looks the same.
func partial(rep *Report, a acts) string {
	n := len(a.partial)
	if n == 0 {
		return ""
	}
	var names []string
	for _, svc := range a.partial[:min(n, shownServices)] {
		names = append(names, Code(svc))
	}
	more := ""
	if n > shownServices {
		more = fmt.Sprintf(" and %d more", n-shownServices)
	}
	return fmt.Sprintf("Some services logged in less than half of the last %s: %s%s. The figure is right for a job that runs every %s, too low for a new service and too high for a one-off.\n\n",
		windowText(rep.Window), strings.Join(names, ", "), more, windowText(rep.Window))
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

// windowText is a window as report.json holds it, for people: 24h for 24h0m0s and 30d for 720h0m0s.
func windowText(s string) string {
	d, err := time.ParseDuration(s)
	if err != nil {
		return s
	}
	return shortDuration(d)
}

// shortDuration is d without the units that are zero, in days from two days on.
func shortDuration(d time.Duration) string {
	const day = 24 * time.Hour
	if d >= 2*day && d%day == 0 {
		return fmt.Sprintf("%dd", d/day)
	}
	s := d.String()
	if strings.HasSuffix(s, "m0s") {
		s = strings.TrimSuffix(s, "0s")
	}
	if strings.HasSuffix(s, "h0m") {
		s = strings.TrimSuffix(s, "0m")
	}
	return s
}

func count(n int, noun string) string { return fmt.Sprintf("%d %s", n, plural(n, noun)) }

func plural(n int, noun string) string {
	if n == 1 {
		return noun
	}
	return noun + "s"
}
