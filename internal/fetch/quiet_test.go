package fetch

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"testing"
	"time"

	"go.yaml.in/yaml/v3"
)

type statusError struct{ body string }

func (e statusError) Error() string { return "src: HTTP 500: " + e.body }
func (statusError) Quiet() string   { return "src: HTTP 500" }

// Quiet keeps what failed and drops what a server answered or a request asked: bodies, a URL's
// query, a URL that does not parse, values that did not decode and a server's own message.
func TestQuietLeavesOutAnswersAndQueries(t *testing.T) {
	text := "card 4111"
	_, parseErr := url.Parse("/explore%zz?q=" + text)
	typeErr := json.Unmarshal([]byte(`{"a":4111}`), &struct{ A int8 }{})
	yamlErr := yaml.Unmarshal([]byte(text), &map[string]any{})
	syntaxErr := json.Unmarshal([]byte(text), &map[string]any{})
	for name, c := range map[string]struct {
		err  error
		want string
	}{
		"answer":     {fmt.Errorf("list: %w", statusError{text}), "list: src: HTTP 500"},
		"request":    {&url.Error{Op: "Get", URL: "http://loki:3100/loki/api/v1/query?query=" + url.QueryEscape(text) + "#x", Err: statusError{text}}, "Get http://loki:3100/loki/api/v1/query: src: HTTP 500"},
		"bad url":    {fmt.Errorf("bad path: %w", parseErr), "bad path: a URL does not parse"},
		"json type":  {fmt.Errorf("decode: %w", typeErr), `decode: json: cannot unmarshal number into field "a"`},
		"json":       {syntaxErr, "the answer is not valid JSON at byte 1"},
		"yaml":       {fmt.Errorf("loki: decode rules: %w", yamlErr), "loki: decode rules: yaml: the answer does not have the expected shape"},
		"said":       {fmt.Errorf("v1 conversion failed: %w", Said(text)), "v1 conversion failed: its message is left out"},
		"own wraps":  {fmt.Errorf("rule r-1: %w", errors.New("plain")), "rule r-1: plain"},
		"not suffix": {fmt.Errorf("pages: %w; shrink the page", statusError{text}), "src: HTTP 500"},
	} {
		if !strings.Contains(c.err.Error(), "4111") && name != "own wraps" && name != "json" {
			t.Fatalf("%s: the test error quotes nothing: %v", name, c.err)
		}
		if got := Quiet(c.err); got != c.want || strings.Contains(got, "4111") {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
	if Quietf("list: %v", "no error") != "" || Quietf("count: %v %v", nil, statusError{text}) != "count: <nil> src: HTTP 500" {
		t.Fatal("Quietf")
	}
}

// An answer that could not be read keeps, in quiet form, what was wrong and where, and drops the text
// it held: a value, a decoder's quote of it, or a name yaml repeats.
func TestQuietKeepsWhereAnAnswerWentWrong(t *testing.T) {
	const text = "card4111"
	at := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	for name, c := range map[string]struct {
		err  error
		want string
	}{
		"text":        {Unexpected("a timestamp %q is not a whole number", text), `a timestamp "[left out]" is not a whole number`},
		"number":      {Unexpected("a value %q is not a number", json.Number(text)), `a value "[left out]" is not a number`},
		"name":        {Unexpected("a rule in %s is neither alert nor record: %s", Name("ns/g"), text), "a rule in ns/g is neither alert nor record: [left out]"},
		"time":        {Unexpected("a line at %s holds %s", at, text), "a line at 2026-12-21T12:00:00Z holds [left out]"},
		"json type":   {Decode([]byte(`{"a":4111}`), &struct{ A string }{}), "it holds a number at a where a string belongs"},
		"json":        {Decode([]byte(text), &map[string]any{}), "it is not JSON at byte 1"},
		"yaml type":   {Undecodable(yaml.Unmarshal([]byte("a: "+text), &map[string][]int{})), "it does not have the expected shape: line 1: a string where a list belongs"},
		"yaml anchor": {Undecodable(yaml.Unmarshal([]byte("a: *"+text), &map[string]any{})), "it does not parse"},
		"yaml syntax": {Undecodable(yaml.Unmarshal([]byte("a: b\n"+text+": c: d\n"), &map[string]any{})), "yaml: line 2 does not parse"},
		"text value":  {Decode([]byte(`{"t":"`+text+`"}`), &struct{ T time.Time }{}), "it does not parse"},
	} {
		if got, want := Quiet(fmt.Errorf("loki: rules: %w", c.err)), "loki: rules: the answer could not be read: "+c.want; got != want {
			t.Errorf("%s: %q, want %q (full text %q)", name, got, want, c.err)
		}
	}
}
