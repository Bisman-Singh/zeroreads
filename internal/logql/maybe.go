package logql

import (
	"regexp"
	"strings"
)

// MayBeLogQL reports whether a query Parse refuses could still run on Loki: a newer Loki may accept
// syntax this parser does not know, and template variables may fill in what the text lacks. Outside
// quoted strings and comments, that is when the query has a { that opens a stream selector, or when a
// template variable stands where an expression goes, as in $query or sum(${expr}).
//
// A stream selector never follows a name in LogQL, while PromQL's metric{...} always does, whitespace
// or not, so a { after a name, right after a variable, or an empty {}, which Loki refuses, opens no
// selector. A query with a literal name before a { cannot be LogQL whatever its variables hold, so it
// is never Loki; an operator word such as or before a { is no name, as PromQL's up or {job="x"} shows.
// A variable inside [...] or {...}, in a by (...) list, after offset or @, or glued to a name stands
// for a range, a label, a number or part of a name, not for a query.
func MayBeLogQL(expr string) bool {
	toks := scanLoose(expr)
	var brackets, braces int
	var grouping []bool
	may := false
	for i, t := range toks {
		var prev, next looseTok
		if i > 0 {
			prev = toks[i-1]
		}
		if i+1 < len(toks) {
			next = toks[i+1]
		}
		switch t.kind {
		case '[':
			brackets++
		case ']':
			brackets = max(brackets-1, 0)
		case '(':
			grouping = append(grouping, prev.kind == 'i' && groupingWords[strings.ToLower(prev.text)])
		case ')':
			if len(grouping) > 0 {
				grouping = grouping[:len(grouping)-1]
			}
		case '{':
			braces++
			switch {
			case prev.kind == 'i' && !operatorWords[strings.ToLower(prev.text)]:
				return false
			case !t.space && prev.kind == 'v', next.kind == '}':
			default:
				may = true
			}
		case '}':
			braces = max(braces-1, 0)
		case 'v':
			switch {
			case strings.HasPrefix(strings.TrimLeft(t.text, "$[{"), "__"), brackets > 0, braces > 0:
			case len(grouping) > 0 && grouping[len(grouping)-1]:
			case !t.space && prev.glued(), !next.space && (next.glued() || next.kind == '{'):
			case prev.kind == 'i' && strings.EqualFold(prev.text, "offset"), prev.kind == '@':
			default:
				may = true
			}
		}
	}
	return may
}

// groupingWords open a list of label names.
var groupingWords = map[string]bool{"by": true, "without": true, "on": true, "ignoring": true, "group_left": true, "group_right": true}

// operatorWords are the names LogQL and PromQL use as operators and modifiers, which an expression
// may follow.
var operatorWords = map[string]bool{"and": true, "or": true, "unless": true, "bool": true, "offset": true,
	"by": true, "without": true, "on": true, "ignoring": true, "group_left": true, "group_right": true}

// looseTok is a token of LogQL or PromQL text: 'i' a name, 'n' a number or duration, 'v' a template
// variable, 's' a quoted string, otherwise the punctuation byte itself.
type looseTok struct {
	kind  byte
	text  string
	space bool // whitespace or a comment comes before it
}

// glued is a token a variable written right next to it forms one name or number with.
func (t looseTok) glued() bool { return t.kind == 'i' || t.kind == 'n' || t.kind == 'v' }

// oldVariable matches Grafana's older variable syntax, [[name]] or [[name:format]].
var oldVariable = regexp.MustCompile(`\A\[\[[A-Za-z0-9_]+(?::[^\]]*)?\]\]`)

// scanLoose splits text in LogQL or PromQL into tokens without ever failing, for MayBeLogQL.
func scanLoose(src string) []looseTok {
	var out []looseTok
	space := true
	for i := 0; i < len(src); {
		c := src[i]
		tok := looseTok{space: space}
		start := i
		switch {
		case c == ' ' || c == '\t' || c == '\n' || c == '\r':
			space = true
			i++
			continue
		case c == '#':
			for i < len(src) && src[i] != '\n' {
				i++
			}
			space = true
			continue
		case c == '"' || c == '\'' || c == '`':
			i++
			for i < len(src) && src[i] != c {
				if src[i] == '\\' && c != '`' {
					i++
				}
				i++
			}
			i = min(i+1, len(src))
			tok.kind = 's'
		case c == '$' && variableLen(src[i:]) > 0:
			i += variableLen(src[i:])
			tok.kind = 'v'
		case c == '[' && oldVariable.MatchString(src[i:]):
			i += len(oldVariable.FindString(src[i:]))
			tok.kind = 'v'
		case isLetter(c) || c == '_' || c == ':':
			for i < len(src) && (isLetter(src[i]) || isDigit(src[i]) || src[i] == '_' || src[i] == ':') {
				i++
			}
			tok.kind = 'i'
		case startsNumber(src[i:]):
			for i < len(src) && (isLetter(src[i]) || isDigit(src[i]) || src[i] == '_' || src[i] == '.') {
				i++
			}
			tok.kind = 'n'
		default:
			i++
			tok.kind = c
		}
		tok.text = src[start:i]
		out = append(out, tok)
		space = false
	}
	return out
}
