package automaton

import (
	"regexp/syntax"
	"strings"
)

// Words is an anchored pattern read as words separated by single spaces, for proving two patterns
// apart without a search. The zero value proves nothing.
type Words struct {
	words []word
}

// word is one word of a pattern: its text when the word is fixed.
type word struct {
	text  string
	fixed bool
}

// WordsOf reads p's words. It is the zero value unless p is anchored at both ends and every space it
// can match is written out, since only then do the words of any two matching lines line up.
func WordsOf(p *Pattern) Words {
	re, err := syntax.Parse(p.src, syntax.Perl)
	if err != nil || re.Op != syntax.OpConcat || len(re.Sub) < 2 ||
		re.Sub[0].Op != syntax.OpBeginText || re.Sub[len(re.Sub)-1].Op != syntax.OpEndText {
		return Words{}
	}
	out := []word{{fixed: true}}
	for _, sub := range re.Sub[1 : len(re.Sub)-1] {
		last := &out[len(out)-1]
		if sub.Op != syntax.OpLiteral || sub.Flags&syntax.FoldCase != 0 {
			if canHoldSpace(sub) {
				return Words{}
			}
			last.fixed = false
			continue
		}
		for i, part := range strings.Split(string(sub.Rune), " ") {
			if i > 0 {
				out = append(out, word{fixed: true})
				last = &out[len(out)-1]
			}
			last.text += part
		}
	}
	return Words{words: out}
}

// canHoldSpace reports whether re may match a text with a space in it.
func canHoldSpace(re *syntax.Regexp) bool {
	switch re.Op {
	case syntax.OpLiteral:
		return strings.ContainsRune(string(re.Rune), ' ')
	case syntax.OpCharClass:
		for i := 0; i+1 < len(re.Rune); i += 2 {
			if re.Rune[i] <= ' ' && ' ' <= re.Rune[i+1] {
				return true
			}
		}
		return false
	case syntax.OpAnyChar, syntax.OpAnyCharNotNL:
		return true
	}
	for _, sub := range re.Sub {
		if canHoldSpace(sub) {
			return true
		}
	}
	return false
}

// Apart proves that no line matches both patterns: they have different numbers of words, or a fixed
// word of one stands where the other has a different fixed word. False proves nothing.
func Apart(a, b Words) bool {
	if a.words == nil || b.words == nil {
		return false
	}
	if len(a.words) != len(b.words) {
		return true
	}
	for i, w := range a.words {
		if v := b.words[i]; w.fixed && v.fixed && w.text != v.text {
			return true
		}
	}
	return false
}
