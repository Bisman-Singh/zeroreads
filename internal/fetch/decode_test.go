package fetch

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"go.yaml.in/yaml/v3"
)

// An answer that arrived and could not be read is one kind of failure whatever decoded it, and only a
// request that brought nothing back is an outage.
func TestUndecodableIsNoOutage(t *testing.T) {
	var list []struct {
		UID string `json:"uid"`
	}
	var rules map[string][]struct {
		Name string `yaml:"name"`
	}
	for name, c := range map[string]struct {
		err    error
		outage bool
	}{
		"refused":         {errors.New("dial tcp: connection refused"), true},
		"error status":    {fmt.Errorf("grafana: /api/orgs: HTTP 500: upstream"), true},
		"json shape":      {Decode([]byte(`{"not":"a list"}`), &list), false},
		"not json":        {Decode([]byte(`{"hits":`), &list), false},
		"yaml shape":      {Undecodable(yaml.Unmarshal([]byte("- just\n- a list\n"), &rules)), false},
		"not yaml":        {Undecodable(yaml.Unmarshal([]byte("a: b: c\n"), &rules)), false},
		"unexpected":      {Unexpected("expected streams, got %q", "matrix"), false},
		"wrapped":         {fmt.Errorf("loki: rules: %w", Decode([]byte(`[1]`), &rules)), false},
		"wrapped refusal": {fmt.Errorf("reading the query log: %w", errors.New("i/o timeout")), true},
	} {
		if c.err == nil {
			t.Fatalf("%s: no error", name)
		}
		if got := Unanswered(c.err); got != c.outage {
			t.Errorf("%s: Unanswered %v, want %v: %v", name, got, c.outage, c.err)
		}
	}
	if Unanswered(nil) || Undecodable(nil) != nil {
		t.Error("no error is neither an outage nor undecodable")
	}
}

// A decode failure reaches step summaries and verify's output, so it says what the answer held in
// words, not in Go's type syntax, and never quotes a value from the answer.
func TestUndecodableSaysWhatInWords(t *testing.T) {
	var list []struct {
		UID string `json:"uid"`
	}
	var resp struct {
		Data struct {
			Result []struct {
				Values [][]string `json:"values"`
			} `json:"result"`
		} `json:"data"`
	}
	var at struct {
		T time.Time `json:"t"`
	}
	var rules map[string][]struct {
		Rules []struct {
			Expr int `yaml:"expr"`
		} `yaml:"rules"`
	}
	for _, c := range []struct {
		err  error
		want string
	}{
		{Decode([]byte(`{"not":"a list"}`), &list), "the answer could not be read: it holds an object at the top level where a list belongs"},
		{Decode([]byte(`{"data":{"result":[{"values":"x"}]}}`), &resp), "it holds a string at data.result.0.values where a list belongs"},
		{Decode([]byte(`{"t":7}`), &at), "where a string belongs"},
		{Decode([]byte(`{"hits":`), &list), "it is not JSON: unexpected end of JSON input at byte 8"},
		{Undecodable(yaml.Unmarshal([]byte("- just\n- a list\n"), &rules)), "it does not have the expected shape: line 1: a list where an object belongs"},
		{Undecodable(yaml.Unmarshal([]byte("ns:\n  - rules:\n      - expr: '{app=\"pay\"} into secret'\n"), &rules)), "line 3: a string where a number belongs"},
	} {
		got := c.err.Error()
		if !strings.Contains(got, c.want) || strings.Contains(got, "struct") || strings.Contains(got, "Go ") || strings.Contains(got, "pay") {
			t.Errorf("%q, want %q in words", got, c.want)
		}
	}
}
