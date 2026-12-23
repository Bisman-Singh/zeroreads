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
			listed := len(grouping) > 0 && grouping[len(grouping)-1]
			if brackets == 0 && braces == 0 && !listed && variableIsQuery(prev, t, next) {
				may = true
			}
		}
	}
	return may
}

// variableIsQuery reports whether template variable t, outside brackets, braces and label lists, can
// stand for a query, by the tokens around it.
func variableIsQuery(prev, t, next looseTok) bool {
	switch {
	case strings.HasPrefix(strings.TrimLeft(t.text, "$[{"), "__"):
	case !t.space && prev.glued(), !next.space && (next.glued() || next.kind == '{'):
	case prev.kind == 'i' && strings.EqualFold(prev.text, "offset"), prev.kind == '@':
	default:
		return true
	}
	return false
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
		end := i + skipLoose(src[i:])
		if end > i {
			space, i = true, end
			continue
		}
		kind, n := looseToken(src[i:])
		out = append(out, looseTok{kind: kind, text: src[i : i+n], space: space})
		space = false
		i += n
	}
	return out
}

// skipLoose is the length of the whitespace character or comment src starts with, or 0.
func skipLoose(src string) int {
	switch src[0] {
	case ' ', '\t', '\n', '\r':
		return 1
	case '#':
		if n := strings.IndexByte(src, '\n'); n >= 0 {
			return n
		}
		return len(src)
	}
	return 0
}

// looseToken is the kind and length of the token src starts with.
func looseToken(src string) (kind byte, n int) {
	switch c := src[0]; {
	case c == '"' || c == '\'' || c == '`':
		return 's', quotedLen(src)
	case c == '$' && variableLen(src) > 0:
		return 'v', variableLen(src)
	case c == '[' && oldVariable.MatchString(src):
		return 'v', len(oldVariable.FindString(src))
	case isLetter(c) || c == '_' || c == ':':
		return 'i', lenWhile(src, func(c byte) bool { return isLetter(c) || isDigit(c) || c == '_' || c == ':' })
	case startsNumber(src):
		return 'n', lenWhile(src, func(c byte) bool { return isLetter(c) || isDigit(c) || c == '_' || c == '.' })
	}
	return src[0], 1
}

// quotedLen is the length of the quoted string src starts with, or of all of src when it never ends.
func quotedLen(src string) int {
	i := 1
	for i < len(src) && src[i] != src[0] {
		if src[i] == '\\' && src[0] != '`' {
			i++
		}
		i++
	}
	return min(i+1, len(src))
}

// lenWhile is how many of src's first bytes in holds for.
func lenWhile(src string, in func(byte) bool) int {
	n := 0
	for n < len(src) && in(src[n]) {
		n++
	}
	return n
}
