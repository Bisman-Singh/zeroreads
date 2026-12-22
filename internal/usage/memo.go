package usage

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"maps"
	"slices"

	"github.com/Bisman-Singh/zeroreads/internal/logql"
)

// memoText bounds the text of the verdicts a memo keeps. A verdict can quote its query, so past the
// bound a "used" verdict is decided again instead of kept.
const memoText = 16 << 20

// Memo remembers the verdicts of one run by selection and rule, so a selection that many queries
// share is decided once for each rule. A verdict cut short by the caller's context is not kept. It
// holds no selection or rule, only their SHA-256, so it grows with how many there are and not with
// how long they are.
type Memo struct {
	selections, rules map[[sha256.Size]byte]uint32 // in the order first met
	verdicts          map[memoKey]*Verdict         // nil for a selection that does not read the rule's lines
	text              int                          // bytes of text in verdicts
	buf               []byte
}

// memoKey is a selection and a rule by their numbers in one memo.
type memoKey struct{ selection, rule uint32 }

// Evaluate is EvaluateContext, answered from the memo when this selection and rule were decided. An
// unused verdict comes without its reason.
func (m *Memo) Evaluate(ctx context.Context, sel logql.Selection, r Rule) Verdict {
	if m.verdicts == nil {
		m.selections, m.rules, m.verdicts = map[[sha256.Size]byte]uint32{}, map[[sha256.Size]byte]uint32{}, map[memoKey]*Verdict{}
	}
	m.buf = appendSelection(m.buf[:0], sel)
	key := memoKey{selection: number(m.selections, m.buf)}
	m.buf = appendRule(m.buf[:0], r)
	key.rule = number(m.rules, m.buf)
	unused := Verdict{Counting: sel.Counting}
	if v, ok := m.verdicts[key]; ok {
		if v == nil {
			return unused
		}
		return *v
	}
	v := EvaluateContext(ctx, sel, r)
	switch {
	case v.Stopped:
		return v
	case !v.Used:
		m.verdicts[key] = nil
		return unused
	}
	if n := v.textSize(); m.text+n <= memoText {
		m.text += n
		m.verdicts[key] = &v
	}
	return v
}

// textSize is how many bytes of text v holds.
func (v Verdict) textSize() int {
	n := len(v.Reason) + len(v.Witness)
	for _, w := range v.Widened {
		n += len(w)
	}
	return n
}

// number is the number of b in seen, the next free one when b is new.
func number(seen map[[sha256.Size]byte]uint32, b []byte) uint32 {
	h := sha256.Sum256(b)
	n, ok := seen[h]
	if !ok {
		n = uint32(len(seen)) // a run holds far fewer than 1<<32 selections
		seen[h] = n
	}
	return n
}

// appendSelection appends everything in sel to b. Each text and list is written after its length, so
// two different selections never give the same bytes.
func appendSelection(b []byte, sel logql.Selection) []byte {
	b = appendFlags(b, sel.Counting, sel.Rewritten, sel.NoRollups)
	b = binary.AppendUvarint(b, uint64(len(sel.Matchers)))
	for _, m := range sel.Matchers {
		b = appendTexts(b, m.Name, m.Op, m.Value)
	}
	b = binary.AppendUvarint(b, uint64(len(sel.Stages)))
	for _, st := range sel.Stages {
		b = appendFlags(b, st.Negative)
		b = binary.AppendUvarint(b, uint64(len(st.Alternatives)))
		for _, f := range st.Alternatives {
			b = appendTexts(b, f.Kind, f.Value)
		}
	}
	b = binary.AppendUvarint(b, uint64(len(sel.Unmodelled)))
	return appendTexts(b, sel.Unmodelled...)
}

// appendRule appends to b what a verdict depends on: the rule's scope and language, not its ID.
func appendRule(b []byte, r Rule) []byte {
	b = appendFlags(b, r.Structured)
	b = appendTexts(b, r.Language.String())
	for _, k := range slices.Sorted(maps.Keys(r.Scope)) {
		b = appendTexts(b, k, r.Scope[k])
	}
	return b
}

func appendTexts(b []byte, texts ...string) []byte {
	for _, t := range texts {
		b = append(binary.AppendUvarint(b, uint64(len(t))), t...)
	}
	return b
}

func appendFlags(b []byte, flags ...bool) []byte {
	for _, f := range flags {
		if f {
			b = append(b, 1)
		} else {
			b = append(b, 0)
		}
	}
	return b
}
