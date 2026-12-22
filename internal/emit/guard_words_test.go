package emit

import (
	"strings"
	"testing"
)

// Level values each matched by one alternative of SeverePattern alone; every one stops the rule.
var everyLevelWord = heartbeats([]map[string]string{
	{"level": "PANI"}, {"level": "panic"}, {"severity": "SEVERE"}, {"level": "FTL"}, {"level": "ERR"},
	{"level": "alert"}, {"level": "emerg"}, {"level": "CRIT"}, {"severity": "(E)"}, {"level": "INFO"},
}, []bool{false, false, false, false, false, false, false, false, false, true})

func TestCollectorGuardsEveryLevelWord(t *testing.T) {
	collectorGuard(t, `\AINFO heartbeat [0-9]+\z`, everyLevelWord)
}

// lineLevelWords are the level words SevereLinePattern knows. A plain-text line that starts with any
// of them stops the rule.
var lineLevelWords = []string{"WARN", "WARNING", "WRN", "ERR", "ERROR", "EROR", "ERRO", "FATAL", "FATA", "FTL",
	"CRIT", "CRITICAL", "PANIC", "PANI", "PNC", "DPANIC", "SEVERE", "ALERT", "EMERG", "EMERGENCY", "fail"}

func TestCollectorGuardsEveryLineLevelWord(t *testing.T) {
	var cases []guardCase
	lang := `\A(?:INFO`
	for i, w := range lineLevelWords {
		cases = append(cases, guardCase{text: w + ": tick " + string(rune('a'+i))})
		lang += "|" + w
	}
	lang += `): tick [a-z]\z`
	cases = append(cases, guardCase{text: "INFO: tick z", removed: true})
	collectorGuard(t, lang, cases)
}

// The line guard reads the first 64 characters: a level word right after 64 of them still stops the
// rule, one after 65 does not.
func TestCollectorLineGuardBoundary(t *testing.T) {
	at64 := strings.Repeat("x", 63) + " WARN tick"
	at65 := strings.Repeat("x", 64) + " WARN tick"
	collectorGuard(t, `\Ax+ WARN tick\z`, []guardCase{{text: at64}, {text: at65, removed: true}})
}
