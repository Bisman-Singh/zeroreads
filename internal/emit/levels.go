package emit

import (
	"encoding/json"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// DefaultSeverityKeys are the level fields always checked, by the analysis in Loki's labels, metadata
// and structured records, and by the guard in every runtime. LetterKey is checked besides them.
func DefaultSeverityKeys() []string {
	return append([]string{"level", "severity", "lvl", "loglevel", "log.level"}, wordSeverityKeys()...)
}

// wordSeverityKeys are the default level fields whose loggers write a word, or a number as text.
// Field names are case sensitive, so each spelling loggers use is listed: Python's levelname, .NET's
// LogLevel, hclog's @level, Serilog's @l, journald's PRIORITY.
func wordSeverityKeys() []string {
	return []string{"severity_text", "detected_level", "levelname", "log_level", "LogLevel", "Level", "LEVEL",
		"@level", "@l", "SeverityText", "PRIORITY"}
}

// LetterKey is MongoDB's level field. Its name is too short to trust with any level: elsewhere s is a
// number of seconds or a size, so only the letters MongoDB writes for warning, error and fatal count.
const LetterKey = "s"

const severeLetter = `\A[WEF]\z`

// DefaultErrorKeys are the fields that hold an error beside a record's level: a record reported at
// info with one of them set still tells of an error. The dotted ones are OpenTelemetry's.
func DefaultErrorKeys() []string {
	return []string{"error", "err", "exception", "exception.type", "exception.message"}
}

// errorObjects are the error fields that can hold an object with a message, as pino writes err. Fluent
// Bit's conditions read strings only, so it checks the message.
func errorObjects() []string { return []string{"error", "err", "exception"} }

// noError is what a logger writes into an error field when there is no error.
const noError = `[ \t]*(?:null|nil|<nil>|none|false|0|-|\{\}|\[\])?[ \t]*`

// noErrorValue matches an error field's text when it holds no error.
const noErrorValue = `(?i)\A` + noError + `\z`

var (
	severeLevelRe  = regexp.MustCompile(SeverePattern)
	severeLetterRe = regexp.MustCompile(severeLetter)
	noErrorRe      = regexp.MustCompile(noErrorValue)
)

// SevereLevel reports whether a level field's value is a warning or above, as the guard reads it.
func SevereLevel(value string) bool { return severeLevelRe.MatchString(value) }

// SevereLetterLevel is SevereLevel for LetterKey.
func SevereLetterLevel(value string) bool { return severeLetterRe.MatchString(value) }

// HoldsError reports whether a decoded JSON value of an error field is an error, as the guard reads it.
// Fluent Bit's guard reads only text there, or the message of an object.
func HoldsError(v any) bool {
	text := ""
	switch v := v.(type) {
	case nil:
		return false
	case string:
		text = v
	case float64:
		text = strconv.FormatFloat(v, 'f', -1, 64)
	default:
		b, err := json.Marshal(v)
		if err != nil {
			return true // not a value JSON decoding gives; a field that is set counts
		}
		text = string(b)
	}
	return !noErrorRe.MatchString(text)
}

// fieldGuards are the OTTL conditions that hold only when no level field of r's record is at warning
// or above and no error field is set. All fields are read in one expression, one per line, with <nil>
// for an absent one: a condition of its own for each would repeat the pattern for every field of
// every rule.
func (r Rule) fieldGuards(configured []string) []string {
	letter := []string{LetterKey}
	if slices.Contains(configured, LetterKey) {
		letter = nil // configured as a level field like any other
	}
	guards := []string{
		"not IsMatch(" + r.fieldLines(withDefaults(DefaultSeverityKeys(), configured, sameString)) + ", " + ottlString(`(?im)^`+severeValue) + ")",
		"IsMatch(" + r.fieldLines(DefaultErrorKeys()) + ", " + ottlString(`(?i)\A`+noError+`(?:\n`+noError+`)*\z`) + ")",
	}
	for _, k := range letter {
		for _, f := range r.fields(k) {
			guards = append(guards, "not IsMatch("+f+", "+ottlString(severeLetter)+")")
		}
	}
	return guards
}

// fields are where key can be in r's record: the attributes, and a structured body.
func (r Rule) fields(key string) []string {
	out := []string{"log.attributes[" + ottlString(key) + "]"}
	if r.Field != "" {
		out = append(out, "log.body["+ottlString(key)+"]")
	}
	return out
}

// fieldLines is the OTTL expression for the text of every key's fields, one per line.
func (r Rule) fieldLines(keys []string) string {
	var all []string
	for _, k := range keys {
		all = append(all, r.fields(k)...)
	}
	return "Concat([" + strings.Join(all, ", ") + `], "\n")`
}
