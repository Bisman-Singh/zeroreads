package app

import (
	"slices"
	"strings"
	"testing"

	"github.com/Bisman-Singh/zeroreads/internal/analyze"
	"github.com/Bisman-Singh/zeroreads/internal/source/loki"
)

// A record at info with an error in a field beside its text names that field; one that says there
// was no error does not.
func TestSampledErrorFields(t *testing.T) {
	c := &Config{}
	c.defaults()
	lines := c.templatedTexts([]loki.Entry{
		{Line: `{"level":"info","msg":"request done","error":"dial tcp: connection refused"}`},
		{Line: `{"level":"info","msg":"request done","err":{"type":"Error","message":"db gone"}}`},
		{Line: `{"level":"info","msg":"request done"}`, Labels: map[string]string{"exception_message": "db gone"}},
		{Line: `{"level":"info","msg":"request done","error":null}`},
		{Line: `{"level":"info","msg":"request done","error":""}`},
		{Line: `{"level":"info","msg":"request done","error":false,"err":0,"exception":"none"}`},
		{Line: `{"level":"info","msg":"request done","error":{},"err":[]}`},
	}, "msg")
	want := []string{"error", "err", "exception.message", "", "", "", ""}
	if !slices.Equal(lines.errors, want) {
		t.Fatalf("error fields %q, want %q", lines.errors, want)
	}
}

func TestErrorFieldsBlockARule(t *testing.T) {
	c := analyze.Candidate{Service: "checkout", Language: `\Arequest [0-9]+ done\z`, Structured: true, Field: "msg", ErrorFields: []string{"error"}}
	recs, err := analyze.Decide([]analyze.Candidate{c}, nil, nil, nil, analyze.DefaultPolicy())
	if err != nil {
		t.Fatal(err)
	}
	if why := strings.Join(recs[0].Blockers, "; "); recs[0].Action != "none" || !strings.Contains(why, "an error in their field error") {
		t.Fatalf("action %s, blockers %q", recs[0].Action, why)
	}
}
