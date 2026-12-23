package rule

import (
	"regexp"
	"regexp/syntax"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Dated is the fixed date a removal language holds, or "" when it holds none. A language inferred
// from lines that all carry the same date keeps that date as literal text, so the rule matches only
// lines of that date and stops matching once it has passed: its measured volume never recurs. A date
// counts as fixed when its month or day is literal, or when an epoch time's literal digits leave at
// most a month open. at is when the rule was made: a number that would be an epoch time far from it
// is a number, not a time. A time of day alone is no fixed date, since it recurs every day. A language
// that lists alternatives, such as the two dates of a window over midnight, holds a fixed date when
// every alternative does.
//
// In the result a # stands for any digit.
func Dated(language string, at time.Time) string {
	re, err := syntax.Parse(language, syntax.Perl)
	if err != nil {
		return "" // not a language analyze writes; the emitters refuse it
	}
	parts := partsOf(re)
	var merged strings.Builder
	for _, p := range parts {
		merged.WriteString(p.merged)
	}
	if d := fixedDate(merged.String(), at); d != "" {
		return d
	}
	return (&dateLists{at: at}).find(parts)
}

// fixedDate is the first fixed date in a shape, or "".
func fixedDate(s string, at time.Time) string {
	for _, find := range []func(string, time.Time) string{numericDate, ordinalDate, namedMonthDate, klogDate, versionLikeDate, epochTime} {
		if d := find(s, at); d != "" {
			return strings.ReplaceAll(d, string(moreDigits), string(anyDigit))
		}
	}
	return ""
}

// part is a stretch of a language: its shape, and the shapes of its alternatives when it lists some.
type part struct {
	merged string
	listed []string
}

// partsOf splits a language into its stretches, in order.
func partsOf(re *syntax.Regexp) []part {
	subs := []*syntax.Regexp{re}
	if re.Op == syntax.OpConcat {
		subs = re.Sub
	}
	out := make([]part, len(subs))
	for i, sub := range subs {
		out[i].merged = shapeOf(sub)
		if l := alternatives(sub); len(l) > 1 {
			out[i].listed = l
		}
	}
	return out
}

const (
	// maxAlternatives bounds the alternatives read out of one part: inference lists 16 values at most.
	maxAlternatives = 64
	// maxDateLists is how many lists in a row can make up one date: its day, month and year.
	maxDateLists = 3
	// maxCombinations bounds the combinations of those lists that are tried.
	maxCombinations = 256
	// dateContext is how much of a shape is looked at on each side of a list. It is more than the longest
	// date and what tells it from a version.
	dateContext = 64
)

// alternatives are the shapes of everything re lists, as inference writes a few values. The parser
// moves what alternatives share in front of them, so lists nest. A part that lists nothing, or too
// much, is its one merged shape.
func alternatives(re *syntax.Regexp) []string {
	merged := []string{shapeOf(re)}
	var out []string
	switch re.Op {
	case syntax.OpAlternate:
		for _, sub := range re.Sub {
			if out = append(out, alternatives(sub)...); len(out) > maxAlternatives {
				return merged
			}
		}
		return out
	case syntax.OpCharClass:
		if merged[0] != string(unknown) {
			return merged // one character, or a digit
		}
		for i := 0; i < len(re.Rune); i += 2 {
			if re.Rune[i+1]-re.Rune[i] >= maxAlternatives {
				return merged
			}
			for r := re.Rune[i]; r <= re.Rune[i+1]; r++ {
				out = append(out, string(r))
			}
		}
		if len(out) > maxAlternatives {
			return merged
		}
		return out
	case syntax.OpQuest:
		if re.Sub[0].Op == syntax.OpCharClass {
			return merged
		}
		return append([]string{""}, alternatives(re.Sub[0])...)
	case syntax.OpConcat:
		out = []string{""}
		for _, sub := range re.Sub {
			next := alternatives(sub)
			if len(out)*len(next) > maxAlternatives {
				return merged
			}
			out = joinEach(out, next)
		}
		return out
	}
	return merged
}

// joinEach is every text of a followed by every text of b.
func joinEach(a, b []string) []string {
	out := make([]string, 0, len(a)*len(b))
	for _, x := range a {
		for _, y := range b {
			out = append(out, x+y)
		}
	}
	return out
}

// dateLists finds a date that a language lists the values of: 2026-11-30 or 2026-12-01 in one list, or
// Nov or Dec in one and 30 or 01 in the next. Each alternative is tried in its place, and all of them must
// hold a fixed date. The fewest lists that settle it are used. Only the text near the lists is looked at,
// so the work grows with the length of the language and not with its square.
type dateLists struct {
	at     time.Time
	merged string // the whole shape
	starts []int  // where each part starts in it, and its end
	tried  int    // the bytes of shapes looked at
}

func (d *dateLists) find(parts []part) string {
	var lists []int
	var b strings.Builder
	for i, p := range parts {
		if len(p.listed) > 1 {
			lists = append(lists, i)
		}
		d.starts = append(d.starts, b.Len())
		b.WriteString(p.merged)
	}
	d.merged, d.starts = b.String(), append(d.starts, b.Len())
	for n := 1; n <= maxDateLists; n++ {
		for i := 0; i+n <= len(lists); i++ {
			if dates := d.ofEach(parts, lists[i:i+n]); len(dates) > 0 && !everyMonth(dates) {
				return eitherOf(dates)
			}
		}
	}
	return ""
}

// ofEach is the fixed date of every combination of the given lists, the other lists merged, or nil when
// a combination holds none, the lists are too far apart for one date, or there are too many.
func (d *dateLists) ofEach(parts []part, lists []int) []string {
	first, last := d.starts[lists[0]], d.starts[lists[len(lists)-1]+1]
	combinations := 1
	digits := false
	for n, i := range lists {
		if n > 0 && d.starts[i]-d.starts[lists[n-1]+1] > dateContext {
			return nil
		}
		if combinations *= len(parts[i].listed); combinations > maxCombinations {
			return nil
		}
		digits = digits || slices.ContainsFunc(parts[i].listed, holdsDigit)
	}
	// A cut stands for more digits, which end no date and start none.
	before, after := d.merged[:first], d.merged[last:]
	if len(before) > dateContext {
		before = string(moreDigits) + before[len(before)-dateContext:]
	}
	if len(after) > dateContext {
		after = after[:dateContext] + string(moreDigits)
	}
	if !digits && !holdsDigit(before) && !holdsDigit(after) && !holdsDigit(d.merged[first:last]) {
		return nil // every date has one
	}
	var dates []string
	for n := range combinations {
		var b strings.Builder
		b.WriteString(before)
		at := first
		for _, i := range lists {
			l := parts[i].listed
			b.WriteString(d.merged[at:d.starts[i]])
			b.WriteString(l[n%len(l)])
			n, at = n/len(l), d.starts[i+1]
		}
		b.WriteString(after)
		d.tried += b.Len()
		date := fixedDate(b.String(), d.at)
		if date == "" {
			return nil
		}
		if !slices.Contains(dates, date) {
			dates = append(dates, date)
		}
	}
	return dates
}

// holdsDigit reports whether a shape holds a digit. A cut or a run of more digits alone is none.
func holdsDigit(s string) bool { return strings.ContainsAny(s, "0123456789#") }

// everyMonth reports whether the dates name all twelve months and leave the year open: such a language
// matches lines all year round.
func everyMonth(dates []string) bool {
	months := map[string]bool{}
	for _, d := range dates {
		if m := monthOf.FindStringSubmatch(d); m != nil {
			months[strings.ToLower(m[1]+m[2]+m[3])] = true
		}
	}
	return len(months) == 12
}

// eitherOf names the dates, at most three of them.
func eitherOf(dates []string) string {
	if n := len(dates); n > 3 {
		dates = append(slices.Clone(dates[:2]), strconv.Itoa(n-2)+" more")
	}
	return strings.Join(dates, " or ")
}

// A shape is a language written as one character per position: a fixed character is itself, and
// the marks below stand for the rest.
const (
	anyDigit   = '#'    // one digit, any
	moreDigits = '~'    // any number of further digits
	unknown    = '\x00' // anything else that is not one fixed character
	edge       = '\x01' // the start or end of the text
)

// maxShape bounds a shape's length: a language's own repetitions cap at 1000.
const maxShape = 1 << 16

// shapeOf writes a parsed language as a shape. It is exact for the concatenations of literals,
// enumerations and digit runs that inference writes; anything else becomes unknown, which can only
// hide a date, never invent one.
func shapeOf(re *syntax.Regexp) string {
	switch re.Op {
	case syntax.OpLiteral:
		return string(re.Rune)
	case syntax.OpCharClass:
		return classShape1(re.Rune)
	case syntax.OpBeginLine, syntax.OpBeginText, syntax.OpEndLine, syntax.OpEndText:
		return string(edge)
	case syntax.OpEmptyMatch, syntax.OpWordBoundary, syntax.OpNoWordBoundary:
		return ""
	case syntax.OpCapture:
		return shapeOf(re.Sub[0])
	case syntax.OpConcat:
		var b strings.Builder
		for _, sub := range re.Sub {
			b.WriteString(shapeOf(sub))
			if b.Len() > maxShape {
				return string(unknown)
			}
		}
		return b.String()
	case syntax.OpAlternate:
		return mergeShapes(re.Sub)
	case syntax.OpStar, syntax.OpPlus, syntax.OpQuest, syntax.OpRepeat:
		return repeatShape(re)
	}
	return string(unknown)
}

// classShape1 is one position of a character class: a digit when the class holds only digits, the
// character itself when it holds one.
func classShape1(ranges []rune) string {
	if len(ranges) == 2 && ranges[0] == ranges[1] {
		return string(ranges[0])
	}
	for i := 0; i < len(ranges); i += 2 {
		if ranges[i] < '0' || ranges[i+1] > '9' {
			return string(unknown)
		}
	}
	return string(anyDigit)
}

// repeatShape is a repetition: a run of digits is written as its fewest digits and, when it can be
// longer, a mark for more; a fixed count of anything else is written out.
func repeatShape(re *syntax.Regexp) string {
	lo, hi := re.Min, re.Max
	switch re.Op {
	case syntax.OpStar:
		lo, hi = 0, -1
	case syntax.OpPlus:
		lo, hi = 1, -1
	case syntax.OpQuest:
		lo, hi = 0, 1
	}
	sub := shapeOf(re.Sub[0])
	if sub == string(anyDigit) {
		s := strings.Repeat(string(anyDigit), lo)
		if hi != lo {
			s += string(moreDigits)
		}
		return s
	}
	if lo == hi && lo*len(sub) <= maxShape {
		return strings.Repeat(sub, lo)
	}
	return string(unknown)
}

// mergeShapes is an enumeration: where every alternative has the same character it is kept, where
// they differ only in digits it is any digit. Alternatives of different lengths are unknown.
func mergeShapes(subs []*syntax.Regexp) string {
	shapes := make([][]rune, len(subs))
	for i, sub := range subs {
		shapes[i] = []rune(shapeOf(sub))
		if len(shapes[i]) != len(shapes[0]) {
			return string(unknown)
		}
	}
	out := make([]rune, len(shapes[0]))
	for i := range out {
		out[i] = shapes[0][i]
		for _, s := range shapes[1:] {
			switch {
			case s[i] == out[i]:
			case isDigitShape(s[i]) && isDigitShape(out[i]):
				out[i] = anyDigit
			default:
				out[i] = unknown
			}
		}
	}
	return string(out)
}

func isDigitShape(r rune) bool { return r == anyDigit || r >= '0' && r <= '9' }

// fixed reports whether a part of a shape is all literal digits.
func fixed(part string) bool {
	if part == "" {
		return false
	}
	for _, r := range part {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// fits reports whether the literal digits of part, a number of the same width as lo and hi, can be
// a value in [lo, hi]: each of its digits that is literal is checked against the range.
func fits(part string, lo, hi int) bool {
	part = strings.TrimRight(part, string(moreDigits))
	least, errLeast := strconv.Atoi(strings.ReplaceAll(part, string(anyDigit), "0"))
	most, errMost := strconv.Atoi(strings.ReplaceAll(part, string(anyDigit), "9"))
	return errLeast == nil && errMost == nil && most >= lo && least <= hi
}

// shapeD is a digit position in a shape pattern, and notD what may follow a number.
const (
	shapeD = `[0-9#]`
	notD   = `(?:[^0-9#~]|$)`
)

var (
	// 2026-12-22 and 2026/12/22, as ISO 8601, RFC 3339 and most log formats write a date.
	isoDate = regexp.MustCompile(`(?:^|[^0-9#~])(` + shapeD + `{4})([-/])(` + shapeD + `{2})([-/])(` + shapeD + `{2})` + notD)
	// 20261222T081422, the ISO 8601 basic format, only with its time.
	basicDate = regexp.MustCompile(`(?:^|[^0-9#~])(` + shapeD + `{4})(` + shapeD + `{2})(` + shapeD + `{2})T` + shapeD + `{4}`)
	// 22.12.2026, 22/12/2026, 12/22/2026 and 22-12-2026, day and month either way round.
	dayMonthYear = regexp.MustCompile(`(?:^|[^0-9#~.])(` + shapeD + `{1,2})([-/.])(` + shapeD + `{1,2})([-/.])(` + shapeD + `{4})(?:$|[^0-9#~.]|\.(?:$|[^0-9#~]))`)
)

// numericDate is the first date written in digits whose month or day is fixed.
func numericDate(s string, _ time.Time) string {
	for _, m := range isoDate.FindAllStringSubmatchIndex(s, -1) {
		y, sep1, mo, sep2, d := s[m[2]:m[3]], s[m[4]:m[5]], s[m[6]:m[7]], s[m[8]:m[9]], s[m[10]:m[11]]
		if sep1 == sep2 && fits(y, 1970, 2099) && fits(mo, 1, 12) && fits(d, 1, 31) && (fixed(mo) || fixed(d)) {
			return s[m[2]:m[11]]
		}
	}
	for _, m := range basicDate.FindAllStringSubmatchIndex(s, -1) {
		y, mo, d := s[m[2]:m[3]], s[m[4]:m[5]], s[m[6]:m[7]]
		if fits(y, 1970, 2099) && fits(mo, 1, 12) && fits(d, 1, 31) && (fixed(mo) || fixed(d)) {
			return s[m[2]:m[7]]
		}
	}
	return dayMonthYearDate(s)
}

// dayMonthYearDate is the first date that ends in its year and whose month or day is fixed.
func dayMonthYearDate(s string) string {
	for _, m := range dayMonthYear.FindAllStringSubmatchIndex(s, -1) {
		a, sep1, b, sep2, y := s[m[2]:m[3]], s[m[4]:m[5]], s[m[6]:m[7]], s[m[8]:m[9]], s[m[10]:m[11]]
		if sep1 != sep2 || (sep1 == "." && (len(a) != 2 || len(b) != 2)) || !fits(y, 1970, 2099) {
			continue
		}
		dayFirst := fits(a, 1, 31) && fits(b, 1, 12)
		monthFirst := fits(a, 1, 12) && fits(b, 1, 31)
		if (dayFirst || monthFirst) && (fixed(a) || fixed(b)) {
			return s[m[2]:m[11]]
		}
	}
	return ""
}

// 2026-356T08:14, the ISO 8601 ordinal date, only with its time: without one it reads as a ticket or
// invoice number.
var ordinal = regexp.MustCompile(`(?:^|[^0-9#~A-Za-z_-])(` + shapeD + `{4})-([0-9]{2}` + shapeD + `)T` + shapeD + `{2}:?` + shapeD + `{2}`)

// ordinalDate is the first ordinal date fixed to at most ten days.
func ordinalDate(s string, _ time.Time) string {
	for _, m := range ordinal.FindAllStringSubmatchIndex(s, -1) {
		if fits(s[m[2]:m[3]], 1970, 2099) && fits(s[m[4]:m[5]], 1, 366) {
			return s[m[2]:m[5]]
		}
	}
	return ""
}

// Dates a version, a build or a plain number can look like: 2026.12.22, 2026_12_22 and 20261222.
var versionLike = regexp.MustCompile(shapeD + `{4}([._]?)` + shapeD + `{2}([._]?)` + shapeD + `{2}`)

var (
	// timeAfter is a time of day right after a date.
	timeAfter = regexp.MustCompile(`\A[ T_-]` + shapeD + `{2}:` + shapeD + `{2}`)
	// nameAfter is what may follow a date in the name of an index or a file of data: the end of the
	// name, a data file's extension, or a rollover number or time. A package's extension, a fourth
	// number or a suffix such as -rc1 makes it a version.
	nameAfter = regexp.MustCompile(`\A(?:$|[^0-9#~A-Za-z_.+\x00-]|\.(?:$|[^0-9#~A-Za-z_\x00])|` +
		`\.(?:log|json|jsonl|ndjson|txt|csv|tsv|sql|dump|bak|parquet|gz|zst)(?:$|[^0-9A-Za-z_])|` +
		`-(?:` + shapeD + `{4}|` + shapeD + `{6})(?:$|[^0-9#~A-Za-z_\x00]))`)
	// nameBefore is a name a date is joined to, such as logs- or app.log. before it.
	nameBefore = regexp.MustCompile(`(?:[A-Za-z][0-9#~]*[_-]|\x00[_-]|\.log\.)$`)
	// keyBefore is a field whose value is a date.
	keyBefore = regexp.MustCompile(`(?i)(?:^|[^a-z])(?:date|day|time|timestamp|ts)["']?[=:] ?["']?$`)
	// versionBefore is a word that makes what follows a version.
	versionBefore = regexp.MustCompile(`(?i)(?:^|[^a-z])(?:v|ver|version|rel|release|build|tag|rev|revision|patch)["']?[ =:_-]*["']?$`)
)

// versionLikeDays is how far before at such a date may lie. The lines were sampled just before at, so
// a date in them is a recent one, and most versions and numbers are not.
const versionLikeDays = 7

// versionLikeDate is the first date in a form a version or number shares, told from one by a date of
// the last days and by what stands around it.
func versionLikeDate(s string, at time.Time) string {
	for _, m := range versionLike.FindAllStringSubmatchIndex(s, -1) {
		d, sep := s[m[0]:m[1]], s[m[2]:m[3]]
		if sep != s[m[4]:m[5]] || !recentDate(d, sep, at) {
			continue
		}
		before, after := s[:m[0]], s[m[1]:]
		if versionBefore.MatchString(before) || joinsNumber(before) {
			continue
		}
		if timeAfter.MatchString(after) {
			return d
		}
		named := nameBefore.MatchString(before) || keyBefore.MatchString(before)
		starts := before == "" || before == string(edge)
		alone := sep == "." && starts || sep == "_" && !strings.HasSuffix(before, "_") && !strings.HasSuffix(before, "-")
		if (named || alone) && nameAfter.MatchString(after) {
			return d
		}
	}
	return ""
}

// joinsNumber reports whether what follows before continues a number, a word or a dotted name.
func joinsNumber(before string) bool {
	if strings.HasSuffix(before, ".log.") {
		return false
	}
	return joined.MatchString(before)
}

var joined = regexp.MustCompile(`[0-9#~A-Za-z.]$`)

// recentDate reports whether d, a year, month and day joined by sep, can be one of the last days
// before at. Its year and month must be fixed, and the first digit of its day when nothing separates
// them, or most eight-digit numbers of one length would do.
func recentDate(d, sep string, at time.Time) bool {
	day := len(d) - 2
	if !fixed(d[:4]) || !fixed(d[day-len(sep)-2:day-len(sep)]) || sep == "" && !fixed(d[day:day+1]) {
		return false
	}
	for back := -1; back <= versionLikeDays; back++ {
		if sameDigits(d, at.AddDate(0, 0, -back).UTC().Format("2006"+sep+"01"+sep+"02")) {
			return true
		}
	}
	return false
}

// sameDigits reports whether text fits a shape of the same length, where # is any digit.
func sameDigits(shape, text string) bool {
	for i := range len(shape) {
		if shape[i] != text[i] && shape[i] != anyDigit {
			return false
		}
	}
	return true
}

// month is an English month name, short or long, as log timestamps write it.
const month = `(?i:jan(?:uary)?|feb(?:ruary)?|mar(?:ch)?|apr(?:il)?|may|june?|july?|aug(?:ust)?|sept?(?:ember)?|oct(?:ober)?|nov(?:ember)?|dec(?:ember)?)`

var namedMonth = []*regexp.Regexp{
	// 22/Dec/2026:08:14:22 in the common and combined log formats, and 22-Dec-2026.
	regexp.MustCompile(`(?:^|[^0-9#~A-Za-z])((?P<d>` + shapeD + `{1,2})[/-]` + month + `[/-](?P<y>` + shapeD + `{4}))` + notD),
	// Tue, 22 Dec 2026 08:14:22 GMT in RFC 1123 and RFC 2822.
	regexp.MustCompile(`(?:^|[^0-9#~A-Za-z])((?P<d>` + shapeD + `{1,2}) ` + month + ` (?P<y>` + shapeD + `{4}))` + notD),
	// Dec 22, 2026 and December 22 2026.
	regexp.MustCompile(`(?:^|[^A-Za-z])(` + month + ` (?P<d>` + shapeD + `{1,2})~?,? (?P<y>` + shapeD + `{4}))` + notD),
	// Dec 22 08:14:22 in syslog and the date command, the day padded with a space or not.
	regexp.MustCompile(`(?:^|[^A-Za-z])(` + month + `  ?(?P<d>` + shapeD + `{1,2})~? (?P<h>` + shapeD + `{2}):(?P<mi>` + shapeD + `{2}))` + notD),
}

// monthOf is the month of a date without a fixed year: a name before a day and a time, klog's month and
// day, or the month after an open year.
var monthOf = regexp.MustCompile(`(?i)^(?:([a-z]{3})[a-z]*  ?` + shapeD + `+~? .*:.*|([0-9]{2})` + shapeD + `{2}|[0-9]*#[0-9#]*[-/]([0-9]{2})[-/].*)$`)

// namedMonthDate is the first date with its month written as a name, which is always fixed; its
// day, year and time must be possible ones.
func namedMonthDate(s string, _ time.Time) string {
	ranges := map[string][2]int{"d": {1, 31}, "y": {1970, 2099}, "h": {0, 23}, "mi": {0, 59}}
	for _, re := range namedMonth {
	next:
		for _, m := range re.FindAllStringSubmatchIndex(s, -1) {
			for name, r := range ranges {
				if i := re.SubexpIndex(name); i > 0 && !fits(s[m[2*i]:m[2*i+1]], r[0], r[1]) {
					continue next
				}
			}
			return s[m[2]:m[3]]
		}
	}
	return ""
}

// I1222 08:14:22.123456, the klog header: level, month and day, time.
var klogHeader = regexp.MustCompile(`(?:^|[^0-9#~A-Za-z])[IWEF\x00](` + shapeD + `{2})(` + shapeD + `{2}) ` + shapeD + `{2}:` + shapeD + `{2}:` + shapeD + `{2}`)

// klogDate is the first klog header whose month or day is fixed.
func klogDate(s string, _ time.Time) string {
	for _, m := range klogHeader.FindAllStringSubmatchIndex(s, -1) {
		mo, d := s[m[2]:m[3]], s[m[4]:m[5]]
		if fits(mo, 1, 12) && fits(d, 1, 31) && (fixed(mo) || fixed(d)) {
			return s[m[2]:m[5]]
		}
	}
	return ""
}

// An epoch time is ten digits of seconds or thirteen of milliseconds, standing alone: a letter,
// digit, dot, dash or underscore beside it makes it part of a name, version or ID.
var epochNumber = regexp.MustCompile(`(?:^|[^0-9#~A-Za-z_.\x00-])(` + shapeD + `{10}|` + shapeD + `{13})(?:$|[^0-9#~A-Za-z_\x00-])`)

// epochSpan is the most an epoch time's open digits may leave open for it to count as a fixed date.
const epochSpan = 31 * 24 * time.Hour

// epochPlausible is how far before at an epoch time may lie and still be read as the time its lines
// were written; one day after at allows for clock skew.
const epochPlausible = 400 * 24 * time.Hour

// epochTime is the first epoch time whose literal leading digits fix it to at most a month around at.
func epochTime(s string, at time.Time) string {
	for _, m := range epochNumber.FindAllStringSubmatchIndex(s, -1) {
		n := s[m[2]:m[3]]
		unit := time.Second
		if len(n) == 13 {
			unit = time.Millisecond
		}
		prefix := n[:len(n)-len(strings.TrimLeft(n, "0123456789"))]
		open := len(n) - len(prefix)
		if prefix == "" || open > 15 {
			continue
		}
		scale := int64(1)
		for range open {
			scale *= 10
		}
		p, err := strconv.ParseInt(prefix, 10, 64)
		if err != nil {
			continue
		}
		from := time.Unix(p*scale, 0)
		if unit == time.Millisecond {
			from = time.UnixMilli(p * scale)
		}
		span := time.Duration(scale) * unit
		if span <= epochSpan && from.Before(at.Add(24*time.Hour)) && from.Add(span).After(at.Add(-epochPlausible)) {
			return n
		}
	}
	return ""
}
