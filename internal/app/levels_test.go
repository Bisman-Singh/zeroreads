package app

import (
	"slices"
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

// Loggers name the level field in many ways, and a line can carry several: a level of warning or
// above in any of them is the line's level.
func TestSampledLevelsOfCommonLoggers(t *testing.T) {
	c := &Config{}
	c.defaults()
	entries := []loki.Entry{
		{Line: `{"levelname":"ERROR","msg":"request done"}`},                                           // Python
		{Line: `{"LogLevel":"Error","msg":"request done"}`},                                            // .NET
		{Line: `{"@level":"error","msg":"request done"}`},                                              // hclog
		{Line: `{"@l":"Error","msg":"request done"}`},                                                  // Serilog
		{Line: `{"PRIORITY":"3","msg":"request done"}`},                                                // journald
		{Line: `{"s":"E","msg":"request done"}`},                                                       // MongoDB
		{Line: `{"s":3,"msg":"request done"}`},                                                         // three seconds
		{Line: `{"levelname":"ERROR","msg":"x"}`, Labels: map[string]string{"detected_level": "info"}}, // one field of two
		{Line: `{"msg":"request done"}`, Labels: map[string]string{"level": "info", "_level": "error"}},
		{Line: `{"levelname":"INFO","msg":"request done"}`},
	}
	want := []string{"ERROR", "Error", "error", "Error", "3", "E", "", "ERROR", "error", "INFO"}
	if got := c.templatedTexts(entries, "msg").levels; !slices.Equal(got, want) {
		t.Fatalf("levels %q, want %q", got, want)
	}
}
