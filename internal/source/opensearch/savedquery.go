package opensearch

import (
	"regexp"
	"strings"
)

type savedQuery struct {
	Query    any     `json:"query"`
	Language string  `json:"language"`
	Dataset  dataset `json:"dataset"`
}

// queryToken splits a PPL or SQL query into white space, comments, quoted text, words and single
// characters. A comment or a quote that does not end runs to the end of the text.
var queryToken = regexp.MustCompile("\\s+|/\\*(?:[^*]|\\*+[^*/])*(?:\\*+/|\\**\\z)|--(?:\\s[^\\n]*|\\z)|#[^\\n]*" +
	"|'[^']*(?:'|\\z)|\"[^\"]*(?:\"|\\z)|`[^`]*(?:`|\\z)|[^\\s|,;()\\[\\]'\"`=/#]+|.")

var (
	// fromWord finds FROM as a word, or at a sign or digit, since SQL needs no space there.
	fromWord = regexp.MustCompile(`(?i)(?:\A|[^a-z_])from(?:\z|[^a-z0-9_])`)
	// sourceWord finds the fields PPL names an index with.
	sourceWord = regexp.MustCompile(`(?i)(?:\A|[^a-z0-9_])(?:source|index)\z`)
	// moreSources finds the commands that name further indices in other places.
	moreSources = regexp.MustCompile(`(?i)\b(?:join|lookup|graphlookup|multisearch|union|append|appendcols|appendpipe)\b`)
	// listEnd finds the words that end a list of tables.
	listEnd = regexp.MustCompile(`(?i)\A(?:where|group|order|having|limit)\z`)
	// escapedQuote finds a quote that some of the languages escape and others do not.
	escapedQuote = regexp.MustCompile("\\\\['\"`]")
)

// sources are the indices the query names itself, which can be others than its dataset. bounded is false
// when it may read others: a FROM or a source with no name that can be read, or a command that names
// more.
func (q savedQuery) sources() (names []string, bounded bool) {
	text, _ := q.Query.(string)
	switch strings.ToLower(q.Language) {
	case "", "kuery", "lucene", "dql":
		return nil, true // these filter the index pattern's documents and name no index
	}
	if escapedQuote.MatchString(text) {
		return nil, false // where its strings end is unknown
	}
	r := sourceReader{text: text}
	for _, at := range queryToken.FindAllStringIndex(text, -1) {
		r.token(at[0], at[1])
		if r.unbounded {
			return nil, false
		}
	}
	r.end(len(text))
	if r.unbounded || r.state == expected {
		return nil, false
	}
	return r.names, true
}

// sourceState is where in a query a token stands.
type sourceState int

const (
	outside  sourceState = iota // no index name is expected
	assigned                    // after the word source or index: an equals sign makes the next word a name
	expected                    // the next word is a name
	inName                      // directly after a part of a name
	inList                      // after a name: a comma means another one
)

// sourceReader collects the index names of a query, one token at a time.
type sourceReader struct {
	text      string
	names     []string
	unbounded bool // the query may read an index that is not in names
	state     sourceState
	nameStart int
	parens    bool // a parenthesis is open before the expected name
	grouped   bool // a list of tables held a parenthesis, so it can go on after one closes
}

// tokenKind is what a token is for a sourceReader.
type tokenKind int

const (
	sign tokenKind = iota
	word
	quoted
	blank // white space or a comment
	open  // a comment or a quote that does not end
)

func kindOf(token string) tokenKind {
	first := token[0]
	switch {
	case strings.HasPrefix(token, "/*"):
		if len(token) < len("/**/") || !strings.HasSuffix(token, "*/") {
			return open
		}
		return blank
	case first == '#' || strings.TrimSpace(token) == "" || token == "--" || strings.HasPrefix(token, "--") && strings.TrimSpace(token[2:3]) == "":
		return blank
	case first == '\'' || first == '"' || first == '`':
		if len(token) == 1 || token[len(token)-1] != first {
			return open
		}
		return quoted
	case len(token) == 1 && strings.Contains("|,;()[]=/", token):
		return sign
	}
	return word
}

// hidesNames reports whether what follows a token can name indices that are not read.
func hidesNames(token string, kind tokenKind) bool {
	return kind == open || kind == word && moreSources.MatchString(token)
}

func (r *sourceReader) token(start, end int) {
	token := r.text[start:end]
	kind := kindOf(token)
	if hidesNames(token, kind) || strings.HasPrefix(r.text[start:], "//") {
		r.unbounded = true // two slashes start a comment in PPL, which can hold a lone quote
		return
	}
	if r.state == inName && (kind == word || kind == quoted) {
		return // a name in several parts
	}
	r.end(start)
	if kind == blank {
		return
	}
	if r.state == assigned {
		r.state = outside
		if token == "=" {
			r.state, r.parens = expected, false
			return
		}
	}
	switch {
	case kind == word && (r.state != expected || strings.EqualFold(token, "from")) && fromWord.MatchString(token):
		r.unbounded = !strings.EqualFold(token[len(token)-len("from"):], "from") // the name is joined to it
		r.state, r.parens = expected, false
	case r.state == expected:
		r.expect(token, kind, start)
	case r.state == inList && token == "(":
		r.unbounded = true // a table function, which names its table in its own way
	case r.grouped && token == ")":
		r.state = inList
	case r.state == inList && token == ",":
		r.state, r.parens = expected, false
	case kind == word && sourceWord.MatchString(token):
		r.state = assigned
	case r.state == inList && (kind == sign || listEnd.MatchString(token)):
		r.state = outside
	}
}

// expect reads the token where an index name belongs.
func (r *sourceReader) expect(token string, kind tokenKind, start int) {
	switch {
	case token == "(":
		r.parens, r.grouped = true, true
	case token == "=" || r.parens && strings.EqualFold(token, "select"):
		r.state = outside // a field named from, or a subquery, whose own FROM names the indices
	case kind == word || kind == quoted:
		r.state, r.nameStart = inName, start
	default:
		r.unbounded = true
	}
}

// end closes the name that ends at this byte, if there is one.
func (r *sourceReader) end(at int) {
	if r.state != inName {
		return
	}
	r.state = inList
	for _, name := range strings.Split(strings.NewReplacer("`", "", `"`, "", "'", "").Replace(r.text[r.nameStart:at]), ",") {
		name = strings.TrimSpace(name)
		if name == "" || strings.ContainsAny(name[:1], "-<") || strings.Contains(name, "--") {
			r.unbounded = true // no index name, a date expression, or a comment joined to a name
		}
		r.names = append(r.names, name)
	}
}
