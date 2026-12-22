package app

import (
	"testing"

	"github.com/Bisman-Singh/zeroreads/internal/source/loki"
)

// A structured record's level can be a JSON number, as pino and bunyan write it: it reaches the
// analysis as its decimal text, which the guard pattern reads.
func TestSampledRecordLevelsKeepNumbers(t *testing.T) {
	c := &Config{Scope: ScopeConfig{SeverityKeys: []string{"level", "severity"}}}
	lines := c.templatedTexts([]loki.Entry{
		{Line: `{"level":50,"msg":"request done"}`},
		{Line: `{"level":30,"msg":"request done"}`},
		{Line: `{"severity":45.5,"msg":"request done"}`},
		{Line: `{"level":"warn","msg":"request done"}`},
		{Line: `{"level":true,"msg":"request done"}`},
		{Line: `{"msg":"request done"}`},
	}, "msg")
	want := []string{"50", "30", "45.5", "warn", "", ""}
	if len(lines.levels) != len(want) {
		t.Fatalf("levels %q, want %q", lines.levels, want)
	}
	for i := range want {
		if lines.levels[i] != want[i] {
			t.Errorf("line %d: level %q, want %q", i, lines.levels[i], want[i])
		}
	}
}
