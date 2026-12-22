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
	const (
		outside  = iota // no index name is expected
		assigned        // after the word source or index: an equals sign makes the next word a name
		expected        // the next word is a name
		inName          // directly after a part of a name
		inList          // after a name: a comma means another one
	)
	state, nameStart := outside, 0
	parens, fits := false, true
	end := func(at int) {
		if state != inName {
			return
		}
		state = inList
		for _, name := range strings.Split(strings.NewReplacer("`", "", `"`, "", "'", "").Replace(text[nameStart:at]), ",") {
			name = strings.TrimSpace(name)
			if name == "" || strings.ContainsAny(name[:1], "-<") || strings.Contains(name, "--") {
				fits = false // no index name, a date expression, or a comment joined to a name
			}
			names = append(names, name)
		}
	}
	for _, at := range queryToken.FindAllStringIndex(text, -1) {
		token := text[at[0]:at[1]]
		first := token[0]
		blank := strings.TrimSpace(token) == "" || first == '#' || strings.HasPrefix(token, "/*") || strings.HasPrefix(token, "--") && blankComment(token)
		quoted := strings.IndexByte("'\"`", first) >= 0
		if quoted && (len(token) == 1 || token[len(token)-1] != first) || strings.HasPrefix(token, "/*") && (len(token) < 4 || !strings.HasSuffix(token, "*/")) {
			return nil, false // it does not end
		}
		if blank {
			end(at[0])
			continue
		}
		word := !quoted && (len(token) > 1 || strings.IndexByte("|,;()[]=/", first) < 0)
		if word && moreSources.MatchString(token) {
			return nil, false
		}
		if state == inName && (word || quoted) {
			continue // a name in several parts
		}
		end(at[0])
		if state == assigned {
			if state = outside; token == "=" {
				state, parens = expected, false
				continue
			}
		}
		if word && state != expected || word && strings.EqualFold(token, "from") {
			if fromWord.MatchString(token) {
				if !strings.EqualFold(token[len(token)-len("from"):], "from") {
					return nil, false // the name is joined to it
				}
				state, parens = expected, false
				continue
			}
		}
		switch {
		case state == expected && token == "(":
			parens = true
		case state == expected && parens && strings.EqualFold(token, "select"):
			state = outside // the FROM of the subquery names the indices
		case state == expected && (word || quoted):
			state, nameStart = inName, at[0]
		case state == expected && token == "=":
			state = outside // a field named from
		case state == expected:
			return nil, false
		case state == inList && token == ",":
			state, parens = expected, false
		case word && sourceWord.MatchString(token):
			state = assigned
		case state == inList && !quoted && (!word || listEnd.MatchString(token)):
			state = outside
		}
	}
	end(len(text))
	if state == expected || !fits {
		return nil, false
	}
	return names, true
}

// blankComment reports whether a token that starts with two hyphens is a comment and not a word.
func blankComment(token string) bool { return len(token) == 2 || strings.TrimSpace(token[2:3]) == "" }
