package loki

import (
	"cmp"
	"regexp"
	"strconv"
	"strings"

	"github.com/Bisman-Singh/zeroreads/internal/logql"
)

// Most of a query log can be the analyzer's own reads: every run leaves thousands of lines, and the
// lines in which Loki announces a query pass queryLogLines too when they quote a read by an old one. The
// routine lines are those the read has nothing to do with, so Loki drops them and the read does not
// grow with the number of runs:
//
//   - a query line whose only source is the analyzer's tag and whose query is one it sends;
//   - an "executing query" or "query stats" line, which repeats a query that has a line of its own.
//
// Both patterns match a whole line from its first byte, in the order Loki writes it: a client's tags
// and query text come after Loki's own keys, so they cannot stand in for them. They are stricter than
// the parsers here, never looser: a line they match parses, and so does its query. Anything else, a
// query of another shape or a key out of place, is read.
//
// The pattern is part of the query, and Loki logs every query many times over, so it is kept short.
// After each character there is only one way to go on, so Go's regexp reads a line in one pass, several
// times faster than it would otherwise. TestRoutineIsOnePass keeps it so.
//
// Loki writes a pattern out for every part of a query, and Go's regexp then looks at every character of
// a class that holds both cases of each of its letters: a class such as [^ ] takes milliseconds. The
// classes here are ASCII, or leave out one case of a letter: U+212A, the Kelvin sign, is a k.
// TestPatternsAreCheapToWriteOut keeps it so.
const (
	// atCaller is a line's start up to the value of its first caller. The keys before it have plain
	// values and are not msg, path, query or source.
	atCaller = `^(?:(?:[^ "=cmpqs]|s[^ "o])[!#-~µ]* )*caller=`

	// toQuery is the rest of a metrics.go line up to the text of its first query, after its opening quote.
	toQuery = `metrics\.go[!#-~µ]* (?:(?:[^ "=qs]|s[^ "o])[!#-~µ]* )*query="`

	// ownTail is what follows the query: keys with plain values, of which exactly one is a source.
	ownTail = `" (?:[^ "=s][!#-~µ]* )*s(?:[^ "o][!#-~µ]* (?:[^ "=s][!#-~µ]* )*s)*ource=` + ownSource + `(?: (?:[^ "=s]|s[^ "o])[!#-~µ]*)*$`

	// repeats is the rest of a line that repeats a query: its msg says so, and it has no path, or that of
	// a query, so it is no pattern request.
	repeats = `(?:engine|roundtrip|handler)\.go[!#-~µ]* (?:[^ "=mp][!#-~µ]* )*` +
		`msg="(?:executing query"|query stats" component=[\w-]+ method=\w+ path=/loki/api/v1/q\w*)` +
		`(?: (?:[^ "=p]|p(?:[^ "=a]|a[^ "=t]))[!#-<>-~µ]*(?:=(?:"(?:[^"\\\n\x{212a}]|\\["\\nrt])*"|[!#-~µ]*))?)*$`
)

// The queries the analyzer sends, as they stand in a line: \" is a quote and \\ a backslash.
const (
	plain = `[^"\\\n\x{212a}\x{fffd}]`
	// quotedText is a string in double quotes or backquotes.
	quotedText = `(?:\\"` + plain + `*\\(?:\\(?:[nrt]|\\["\\])` + plain + `*\\)*"|` +
		"`[^\"\\\\\\n`\\x{212a}\\x{fffd}]*(?:\\\\[\"\\\\nt][^\"\\\\\\n`\\x{212a}\\x{fffd}]*)*`)"
	// oneLabel selects one label's value, without the closing brace.
	oneLabel = `{[A-Za-z]\w*=\\"` + plain + `+\\"`
	// stages are line filters and the stages that read a JSON field.
	stages    = `(?: |(?:![=~]|\|(?:[=~]| (?:json z\w+=|z\w+[=!]~|__error__=))) ?` + quotedText + `)*`
	overRange = `\[\w+\](?: offset (?:\d[\d.]*(?:h|ms?|s))+)?\)`
	byLabels  = `by \([A-Za-z_]\w*(?:, ?[A-Za-z_]\w*)*\) ?`
	counted   = `(?:count|bytes)_over_time\(`
	// moreLabels are further matchers. Only a read of the query log has them, by its line filter.
	moreLabels = `(?:, ?[A-Za-z_]\w*(?:=~?|![=~])\\"` + plain + `*\\")+`
)

// ownQueries is the queries the analyzer sends, for a service or for the query log by one label. With
// logSelector, reads of a query log by that selector, a pattern, are among them too. A comment can follow,
// see uncached.
func ownQueries(logSelector string) string {
	service := oneLabel + `}`
	selected := cmp.Or(logSelector, service)
	return `(?:` + selected + stages +
		`|sum(?: (?:` + byLabels + `)?)?\(` + counted + selected + stages + overRange + `\)` +
		`|count\(sum ` + byLabels + `\(` + counted + service + stages + overRange + `\)\))(?:#[0-9a-f]+)?`
}

// inLine is text as Loki writes it inside a quoted value, as a pattern.
func inLine(text string) string { return regexp.QuoteMeta(quotedInLine(text)) }

// logSelector is the pattern of the selectors a query log is read by, or "" when one label's value
// selects it, as for a service. A selector the pattern does not cover is added as it is written and as
// Loki writes it.
func (q *QueryLog) logSelector() string {
	parsed, err := logql.Parse(q.Selector)
	if err != nil || len(parsed.Selections) != 1 {
		return ""
	}
	var ms []string
	for _, m := range parsed.Selections[0].Matchers {
		ms = append(ms, m.Name+m.Op+strconv.Quote(m.Value))
	}
	forms := []string{q.Selector, "{" + strings.Join(ms, ", ") + "}"}
	covered := func(pattern string) bool {
		re := regexp.MustCompile(`^(?:` + pattern + `)$`)
		return re.MatchString(quotedInLine(forms[0]+queryLogLines)) && re.MatchString(quotedInLine(forms[1]+queryLogLines))
	}
	if covered(oneLabel + `}` + stages) {
		return ""
	}
	// Like queryLogLines, the old pattern is written so that quoting it is no query-log line.
	old := strings.NewReplacer("logs", "log[s]", "patterns", "pattern[s]").Replace(inLine(strings.ReplaceAll(oldQueryLogPattern, `\`, `\\`)))
	lines := `} \|(?:~ \\"(?:` + inLine(queryLogPattern) + `|` + old + `)\\"|= \\"` + probePrefix + `\w+\\")`
	out := oneLabel + `(?:}|` + moreLabels + lines + `)`
	if !covered(out) {
		out = `(?:` + out + `|` + inLine(strings.TrimSuffix(forms[0], "}")) + lines + `|` + inLine(strings.TrimSuffix(forms[1], "}")) + lines + `)`
	}
	return out
}

// quotedInLine is text as Loki writes it inside a quoted value.
func quotedInLine(text string) string {
	q := strconv.Quote(text)
	return q[1 : len(q)-1]
}

// routineOwn matches the analyzer's own routine query lines.
func (q *QueryLog) routineOwn() string {
	return atCaller + toQuery + ownQueries(q.logSelector()) + ownTail
}

// routine matches every routine line.
func (q *QueryLog) routine() string {
	return atCaller + `(?:` + toQuery + ownQueries(q.logSelector()) + ownTail + `|` + repeats + `)`
}
