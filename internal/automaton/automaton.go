// Package automaton decides questions about regular languages written in RE2 syntax, with Go's
// regexp semantics: does some string match all of these patterns and none of those?
//
// It works directly on the program Go's own regexp/syntax compiles, so a pattern here means exactly
// what it means to Go's regexp package, which is also what Loki and the OpenTelemetry Collector use.
// Matching is search semantics (like regexp.MatchString): a pattern matches a string if it matches
// any substring, subject to its anchors. Wrap a pattern in \A(?:...)\z for whole-string semantics.
//
// Every "found" answer carries a witness string, and the witness is re-checked with the real regexp
// package before it is returned. A mismatch is reported as an error, never as an answer.
package automaton

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"regexp/syntax"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Pattern is a compiled RE2 pattern.
type Pattern struct {
	src  string
	prog *syntax.Prog
	re   *regexp.Regexp
}

// MaxProgram bounds the instructions one pattern may compile to. Each repetition copies what it
// repeats, so a few bytes of pattern can stand for millions of instructions, and compiling costs
// about 500 bytes each. Public dashboard regexes compile to under 100; a rule language needs about
// two per character a token may span, and at most about 2,000 per token.
const MaxProgram = 100000

// QueryProgram bounds what all the regexes of one query selection may compile to together. The
// selections of public dashboards need at most about 100; past it a query is too complex to decide,
// so a few bytes of query cannot fill the memory however many regexes it holds.
const QueryProgram = 10000

// ErrTooLarge is returned for a pattern whose program would exceed MaxProgram. It is an ErrLimit, so
// callers treat it as "unknown".
var ErrTooLarge = fmt.Errorf("%w: pattern compiles to more than %d instructions", ErrLimit, MaxProgram)

// Parse parses an RE2 pattern with Go's default Perl flags, and refuses it with ErrTooLarge when its
// program would exceed MaxProgram, before any repetition is expanded.
func Parse(expr string) (*syntax.Regexp, error) {
	re, err := syntax.Parse(expr, syntax.Perl)
	if err != nil {
		return nil, err
	}
	if size(re)+2 > MaxProgram {
		return nil, ErrTooLarge
	}
	return re, nil
}

// Size is an upper bound on the instructions expr compiles to, read from its parse tree. Anything
// above MaxProgram is reported as MaxProgram+1.
func Size(expr string) (int, error) {
	re, err := syntax.Parse(expr, syntax.Perl)
	if err != nil {
		return 0, err
	}
	return min(size(re)+2, MaxProgram+1), nil
}

// MaxClassRanges and MaxClassLetters bound the character classes of one query selection: the ranges
// they hold, and the characters among them that Go looks up case variants of each time it writes the
// regex out, about 125,000 for a class such as [^,]. A class is one instruction, so QueryProgram does
// not see either. Together they allow about 100 of the widest classes.
const (
	MaxClassRanges  = 20000
	MaxClassLetters = 12500000
)

// Classes is how many ranges the character classes of expr hold and how many characters with possible
// case variants they cover, a repeated class counted each time. A count above its bound is reported
// as the bound plus one.
func Classes(expr string) (ranges, letters int, err error) {
	re, err := syntax.Parse(expr, syntax.Perl)
	if err != nil {
		return 0, 0, err
	}
	ranges, letters = classes(re)
	return ranges, letters, nil
}

// firstCased and lastCased enclose every character with a case variant, as regexp/syntax counts them.
const firstCased, lastCased = 0x41, 0x1e943

func classes(re *syntax.Regexp) (ranges, letters int) {
	for i := 0; re.Op == syntax.OpCharClass && i+1 < len(re.Rune); i += 2 {
		ranges++
		letters += max(0, int(min(re.Rune[i+1], lastCased))-int(max(re.Rune[i], firstCased))+1)
	}
	for _, s := range re.Sub {
		r, l := classes(s)
		ranges, letters = min(ranges+r, MaxClassRanges+1), min(letters+l, MaxClassLetters+1)
	}
	if re.Op == syntax.OpRepeat {
		n := max(re.Min, re.Max, 1) // Max is -1 when it has no end
		ranges, letters = ranges*n, letters*n
	}
	return min(ranges, MaxClassRanges+1), min(letters, MaxClassLetters+1)
}

// size bounds the program of re as Go's parser estimates it, saturating above MaxProgram so nested
// repetitions cannot overflow. The compiled program adds two instructions: a fail and the match.
func size(re *syntax.Regexp) int {
	const over = MaxProgram + 1
	n := 0
	switch re.Op {
	case syntax.OpLiteral:
		n = len(re.Rune)
	case syntax.OpCapture, syntax.OpStar:
		n = 2 + size(re.Sub[0])
	case syntax.OpPlus, syntax.OpQuest:
		n = 1 + size(re.Sub[0])
	case syntax.OpConcat, syntax.OpAlternate:
		for _, s := range re.Sub {
			n = min(n+size(s), over)
		}
		if re.Op == syntax.OpAlternate {
			n += len(re.Sub) - 1
		}
	case syntax.OpRepeat:
		sub := size(re.Sub[0])
		switch {
		case re.Max < 0 && re.Min == 0:
			n = 2 + sub
		case re.Max < 0:
			n = 1 + re.Min*sub
		default:
			n = re.Max*sub + re.Max - re.Min
		}
	}
	return min(max(n, 1), over)
}

// Compile parses and compiles an RE2 pattern with Go's default (Perl) flags, the same flags
// regexp.Compile uses. A pattern over MaxProgram is refused with ErrTooLarge.
func Compile(expr string) (*Pattern, error) {
	ast, err := Parse(expr)
	if err != nil {
		return nil, err
	}
	re, err := regexp.Compile(expr)
	if err != nil {
		return nil, err
	}
	prog, err := syntax.Compile(ast.Simplify())
	if err != nil {
		return nil, err
	}
	return &Pattern{src: expr, prog: prog, re: re}, nil
}

// MustCompile is Compile that panics on error. For patterns that are constants.
func MustCompile(expr string) *Pattern {
	p, err := Compile(expr)
	if err != nil {
		panic(err)
	}
	return p
}

// Literal returns a pattern matching any string that contains s.
func Literal(s string) *Pattern { return MustCompile(regexp.QuoteMeta(s)) }

// String returns the source expression.
func (p *Pattern) String() string { return p.src }

// Regexp returns the equivalent compiled Go regexp.
func (p *Pattern) Regexp() *regexp.Regexp { return p.re }

// Term is one constraint: the string must match Pattern, or must not match it when Negate is set.
type Term struct {
	Pattern *Pattern
	Negate  bool
}

// ErrLimit is returned when a question needs more states, or more work, than the caller allowed.
// Callers must treat it as "unknown", never as "no".
var ErrLimit = errors.New("automaton: state or work limit exceeded")

// DefaultLimit bounds the explored product states.
const DefaultLimit = 200000

// workPerState bounds the work of a question as a multiple of its state limit. A step costs one
// unit per pattern and one per state live in it, for every character-class cell: a pattern of many
// Unicode classes has hundreds of cells, and one of nested repetitions hundreds of live states, so
// counting product states alone does not bound time. The largest of 2,277 public dashboard queries
// needs about 1.1 million units; the bound for the default limit is 6.4 million.
const workPerState = 32

// closurePerState bounds, the same way, the instructions closures visit. A chain of empty-width
// steps is walked again at every position, so a pattern of them costs time with few states. A visit
// is cheaper than a step and counted apart: proving the runtime line guard within the default error
// pattern takes 1.6 million visits; the bound for the default limit is 12.8 million.
const closurePerState = 64

// Glob is the anchored pattern of a wildcard expression, where * matches any run of characters and
// everything else is literal, as index names and Fluent Bit tags use them.
func Glob(g string) string {
	parts := strings.Split(g, "*")
	for i, p := range parts {
		parts[i] = regexp.QuoteMeta(p)
	}
	return `\A` + strings.Join(parts, ".*") + `\z`
}

// Overlap reports whether two patterns can match the same string. A pattern that does not compile,
// or a question too large to decide, counts as overlapping: callers use it to prove things apart.
func Overlap(a, b string) bool {
	pa, err1 := Compile(a)
	pb, err2 := Compile(b)
	if err1 != nil || err2 != nil {
		return true
	}
	_, found, err := Intersects(pa, pb, 0)
	return err != nil || found
}

// Witness searches for a string satisfying every term. It returns the string and true if one exists,
// or "" and false if none exists. It returns ErrLimit if deciding needs more than limit states.
func Witness(terms []Term, limit int) (string, bool, error) {
	return WitnessContext(context.Background(), terms, limit)
}

// WitnessContext is Witness that stops with ctx's error once ctx is done. Callers must treat that
// as "unknown", like ErrLimit.
func WitnessContext(ctx context.Context, terms []Term, limit int) (string, bool, error) {
	if len(terms) == 0 {
		return "", true, nil
	}
	if limit <= 0 {
		limit = DefaultLimit
	}
	s := newSearch(terms)
	w, ok, err := s.run(ctx, limit)
	if err != nil || !ok {
		return "", ok, err
	}
	for _, t := range terms {
		if t.Pattern.re.MatchString(w) == t.Negate {
			return "", false, fmt.Errorf("automaton: witness %q fails %q (negate=%v); internal error", w, t.Pattern.src, t.Negate)
		}
	}
	return w, true, nil
}

// Intersects reports whether some string matches both patterns, with a witness.
func Intersects(a, b *Pattern, limit int) (string, bool, error) {
	return Witness([]Term{{Pattern: a}, {Pattern: b}}, limit)
}

// Subset reports whether every string matching a also matches b. When it does not, the returned
// string matches a and not b.
func Subset(a, b *Pattern, limit int) (bool, string, error) {
	return SubsetContext(context.Background(), a, b, limit)
}

// SubsetContext is Subset that stops with ctx's error once ctx is done.
func SubsetContext(ctx context.Context, a, b *Pattern, limit int) (bool, string, error) {
	w, found, err := WitnessContext(ctx, []Term{{Pattern: a}, {Pattern: b, Negate: true}}, limit)
	if err != nil {
		return false, "", err
	}
	return !found, w, nil
}

// Accepts runs the automaton on s. It exists so tests can compare it with regexp.MatchString.
func (p *Pattern) Accepts(s string) bool {
	m := newMachine(p.prog)
	st := m.start()
	prev := ctxStart
	for _, r := range s {
		next := classOf(r)
		cl, matched, _ := m.closure(st, prev, next)
		if matched {
			return true
		}
		st = m.step(cl, r)
		prev = next
	}
	_, matched, _ := m.closure(st, prev, ctxEnd)
	return matched
}

// context classes of the characters around a position, as far as empty-width assertions care.
type ctx uint8

const (
	ctxStart   ctx = iota // before the first rune
	ctxEnd                // after the last rune
	ctxWord               // [0-9A-Za-z_]
	ctxNewline            // \n
	ctxOther
)

func classOf(r rune) ctx {
	switch {
	case r == '\n':
		return ctxNewline
	case r < utf8.RuneSelf && syntax.IsWordChar(r):
		return ctxWord
	}
	return ctxOther
}

func isWord(c ctx) bool { return c == ctxWord }

// emptyOK reports whether an empty-width assertion holds between prev and next.
func emptyOK(op syntax.EmptyOp, prev, next ctx) bool {
	if op&syntax.EmptyBeginText != 0 && prev != ctxStart {
		return false
	}
	if op&syntax.EmptyEndText != 0 && next != ctxEnd {
		return false
	}
	if op&syntax.EmptyBeginLine != 0 && prev != ctxStart && prev != ctxNewline {
		return false
	}
	if op&syntax.EmptyEndLine != 0 && next != ctxEnd && next != ctxNewline {
		return false
	}
	if op&syntax.EmptyWordBoundary != 0 && isWord(prev) == isWord(next) {
		return false
	}
	if op&syntax.EmptyNoWordBoundary != 0 && isWord(prev) != isWord(next) {
		return false
	}
	return true
}

// machine runs one program with search semantics.
type machine struct {
	prog *syntax.Prog
	seen *visits
}

func newMachine(prog *syntax.Prog) machine {
	return machine{prog: prog, seen: &visits{mark: make([]uint32, len(prog.Inst))}}
}

// visits marks the instructions one closure has reached. A mark holds the closure's generation, so
// starting the next closure clears every mark at once. stack is kept between closures.
type visits struct {
	gen   uint32
	mark  []uint32
	stack []uint32
}

func (v *visits) next() {
	if v.gen++; v.gen == 0 {
		clear(v.mark)
		v.gen = 1
	}
}

// first reports whether pc is reached for the first time in this closure, and marks it.
func (v *visits) first(pc uint32) bool {
	if v.mark[pc] == v.gen {
		return false
	}
	v.mark[pc] = v.gen
	return true
}

// state is a sorted set of program counters waiting at a position (before epsilon closure). The
// program start is re-added at every position, which gives search semantics.
type state []uint32

func (m machine) start() state { return state{uint32(m.prog.Start)} }

// closure follows epsilon transitions from st plus the program start, given the characters around
// the position. It returns the consuming instructions reached, whether Match was reached, and how
// many instructions it visited: a chain of empty-width steps is walked again at every position.
func (m machine) closure(st state, prev, next ctx) ([]uint32, bool, int) {
	m.seen.next()
	var out []uint32
	matched := false
	visited := 0
	stack := append(append(m.seen.stack[:0], uint32(m.prog.Start)), st...)
	for len(stack) > 0 {
		pc := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if !m.seen.first(pc) {
			continue
		}
		visited++
		in := &m.prog.Inst[pc]
		switch in.Op {
		case syntax.InstAlt, syntax.InstAltMatch:
			stack = append(stack, in.Out, in.Arg)
		case syntax.InstCapture, syntax.InstNop:
			stack = append(stack, in.Out)
		case syntax.InstEmptyWidth:
			if emptyOK(syntax.EmptyOp(in.Arg), prev, next) {
				stack = append(stack, in.Out)
			}
		case syntax.InstMatch:
			matched = true
		case syntax.InstFail:
		default: // consuming instructions
			out = append(out, pc)
		}
	}
	m.seen.stack = stack
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out, matched, visited
}

// step consumes r from the consuming instructions cl.
func (m machine) step(cl []uint32, r rune) state {
	var next []uint32
	for _, pc := range cl {
		in := &m.prog.Inst[pc]
		if in.MatchRune(r) {
			next = append(next, in.Out)
		}
	}
	sort.Slice(next, func(i, j int) bool { return next[i] < next[j] })
	return dedup(next)
}

func dedup(s []uint32) state {
	if len(s) < 2 {
		return s
	}
	out := s[:1]
	for _, v := range s[1:] {
		if v != out[len(out)-1] {
			out = append(out, v)
		}
	}
	return out
}

// ranges returns the rune ranges (inclusive pairs) the consuming instruction pc accepts.
func (m machine) ranges(pc uint32) [][2]rune {
	in := &m.prog.Inst[pc]
	switch in.Op {
	case syntax.InstRuneAny:
		return [][2]rune{{0, unicode.MaxRune}}
	case syntax.InstRuneAnyNotNL:
		return [][2]rune{{0, '\n' - 1}, {'\n' + 1, unicode.MaxRune}}
	case syntax.InstRune1:
		return [][2]rune{{in.Rune[0], in.Rune[0]}}
	case syntax.InstRune:
		if len(in.Rune) == 1 {
			r0 := in.Rune[0]
			out := [][2]rune{{r0, r0}}
			if syntax.Flags(in.Arg)&syntax.FoldCase != 0 {
				for r := unicode.SimpleFold(r0); r != r0; r = unicode.SimpleFold(r) {
					out = append(out, [2]rune{r, r})
				}
			}
			return out
		}
		var out [][2]rune
		for i := 0; i+1 < len(in.Rune); i += 2 {
			out = append(out, [2]rune{in.Rune[i], in.Rune[i+1]})
		}
		return out
	}
	panic(fmt.Sprintf("automaton: unexpected consuming op %v", in.Op))
}

// search explores the product of all machines on the fly.
type search struct {
	terms    []Term
	machines []machine
}

func newSearch(terms []Term) *search {
	s := &search{terms: terms}
	for _, t := range terms {
		s.machines = append(s.machines, newMachine(t.Pattern.prog))
	}
	return s
}

// node is one product state. matched[i] means machine i has already matched; its pcs are dropped.
type node struct {
	pcs     []state
	matched []bool
	prev    ctx
	parent  int
	via     rune
}

func (n *node) key() string {
	var b strings.Builder
	b.WriteByte(byte(n.prev))
	for i, st := range n.pcs {
		if n.matched[i] {
			b.WriteString("|M")
			continue
		}
		b.WriteByte('|')
		for _, pc := range st {
			fmt.Fprintf(&b, "%d,", pc)
		}
	}
	return b.String()
}

// classCuts are boundaries that separate context classes, so each alphabet cell has one class.
var classCuts = []rune{'\n', '\n' + 1, '0', '9' + 1, 'A', 'Z' + 1, '_', '_' + 1, 'a', 'z' + 1, utf8.RuneSelf}

func (s *search) run(ctx context.Context, limit int) (string, bool, error) {
	nodes := []*node{s.start()}
	seen := map[string]bool{nodes[0].key(): true}
	work, maxWork := 0, limit*workPerState
	walked, maxWalked := 0, limit*closurePerState
	for qi := 0; qi < len(nodes); qi++ {
		if err := ctx.Err(); err != nil {
			return "", false, err
		}
		n := nodes[qi]
		accepts, visited := s.acceptsAtEnd(n)
		if accepts {
			return s.witness(nodes, qi), true, nil
		}
		closures, more := s.closures(n)
		if walked += visited + more; walked > maxWalked {
			return "", false, ErrLimit
		}
		live := liveStates(closures)
		for _, cell := range cells(s.cuts(closures)) {
			rep, ok := representative(cell)
			if !ok {
				continue
			}
			if work += len(s.machines) + live[classOf(rep)]; work > maxWork {
				return "", false, ErrLimit
			}
			child, alive := s.child(qi, rep, closures[classOf(rep)])
			if !alive {
				continue
			}
			k := child.key()
			if seen[k] {
				continue
			}
			seen[k] = true
			nodes = append(nodes, child)
			if len(nodes) > limit {
				return "", false, ErrLimit
			}
		}
	}
	return "", false, nil
}

// liveStates is, for each class of the next rune, how many states all machines step on it.
func liveStates(closures map[ctx][]closure) [ctxOther + 1]int {
	var live [ctxOther + 1]int
	for c, row := range closures {
		for _, cl := range row {
			live[c] += len(cl.pcs)
		}
	}
	return live
}

// start is the search's first state: every machine at its start, before any rune.
func (s *search) start() *node {
	n := &node{prev: ctxStart, parent: -1}
	for _, m := range s.machines {
		n.pcs = append(n.pcs, m.start())
		n.matched = append(n.matched, false)
	}
	return n
}

// closure is one machine's states after the empty-width steps before the next rune.
type closure struct {
	pcs     []uint32
	matched bool
}

// closures are every machine's closures for each class the next rune can have: empty-width
// assertions (word boundaries, line anchors) depend on it. visited is the instructions they walked.
func (s *search) closures(n *node) (out map[ctx][]closure, visited int) {
	out = map[ctx][]closure{}
	for _, c := range []ctx{ctxWord, ctxNewline, ctxOther} {
		row := make([]closure, len(s.machines))
		for i, m := range s.machines {
			if n.matched[i] {
				row[i] = closure{matched: true}
				continue
			}
			var v int
			row[i].pcs, row[i].matched, v = m.closure(n.pcs[i], n.prev, c)
			visited += v
		}
		out[c] = row
	}
	return out, visited
}

// cuts are the rune boundaries where some machine's next step can change: every rune between two
// cuts leads to the same states, so one representative per cell covers them all.
func (s *search) cuts(closures map[ctx][]closure) []rune {
	cuts := append([]rune(nil), classCuts...)
	for _, row := range closures {
		for i, c := range row {
			for _, pc := range c.pcs {
				for _, r := range s.machines[i].ranges(pc) {
					cuts = append(cuts, r[0], r[1]+1)
				}
			}
		}
	}
	return cuts
}

// child is the state after rune rep; alive is false when a negated pattern has matched, which no
// extension can undo.
func (s *search) child(parent int, rep rune, row []closure) (*node, bool) {
	child := &node{prev: classOf(rep), parent: parent, via: rep}
	for i, c := range row {
		if c.matched && s.terms[i].Negate {
			return nil, false
		}
		child.matched = append(child.matched, c.matched)
		if c.matched {
			child.pcs = append(child.pcs, nil)
			continue
		}
		child.pcs = append(child.pcs, s.machines[i].step(c.pcs, rep))
	}
	return child, true
}

// acceptsAtEnd reports whether the string ending at n satisfies every term, and how many
// instructions its closures walked.
func (s *search) acceptsAtEnd(n *node) (bool, int) {
	visited := 0
	for i, m := range s.machines {
		acc := n.matched[i]
		if !acc {
			var v int
			_, acc, v = m.closure(n.pcs[i], n.prev, ctxEnd)
			visited += v
		}
		if acc == s.terms[i].Negate {
			return false, visited
		}
	}
	return true, visited
}

func (s *search) witness(nodes []*node, i int) string {
	var rs []rune
	for ; nodes[i].parent >= 0; i = nodes[i].parent {
		rs = append(rs, nodes[i].via)
	}
	for l, r := 0, len(rs)-1; l < r; l, r = l+1, r-1 {
		rs[l], rs[r] = rs[r], rs[l]
	}
	return string(rs)
}

// cells turns cut points into disjoint half-open rune intervals covering [0, MaxRune].
func cells(cuts []rune) [][2]rune {
	cuts = append(cuts, 0, unicode.MaxRune+1)
	sort.Slice(cuts, func(i, j int) bool { return cuts[i] < cuts[j] })
	var out [][2]rune
	for i := 0; i+1 < len(cuts); i++ {
		lo, hi := cuts[i], cuts[i+1]
		if lo == hi || lo < 0 || lo > unicode.MaxRune {
			continue
		}
		if hi > unicode.MaxRune+1 {
			hi = unicode.MaxRune + 1
		}
		out = append(out, [2]rune{lo, hi - 1})
	}
	return out
}

// representative picks a rune from the cell that can occur in a Go string, preferring a space so
// witnesses stay readable. Surrogates cannot occur in valid UTF-8: a cell that starts inside the
// surrogate block is represented by its last rune if that is valid, and skipped otherwise.
func representative(c [2]rune) (rune, bool) {
	lo, hi := c[0], c[1]
	if lo <= ' ' && ' ' <= hi {
		return ' ', true
	}
	if utf8.ValidRune(lo) {
		return lo, true
	}
	if utf8.ValidRune(hi) {
		return hi, true
	}
	return 0, false
}
