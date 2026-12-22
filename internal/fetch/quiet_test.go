package fetch

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

type statusError struct{ body string }

func (e statusError) Error() string { return "src: HTTP 500: " + e.body }
func (statusError) Quiet() string   { return "src: HTTP 500" }

// Quiet keeps what failed and drops what a server answered or a request asked: bodies, a URL's
// query, a URL that does not parse, values that did not decode and a server's own message.
func TestQuietLeavesOutAnswersAndQueries(t *testing.T) {
	const text = "card 4111"
	_, parseErr := url.Parse("/explore%zz?q=" + text)
	var typeErr error = json.Unmarshal([]byte(`{"a":4111}`), &struct{ A int8 }{})
	var yamlErr error = yaml.Unmarshal([]byte(text), &map[string]any{})
	var syntaxErr error = json.Unmarshal([]byte(text), &map[string]any{})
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
