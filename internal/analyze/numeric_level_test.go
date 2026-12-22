package analyze

import (
	"strings"
	"testing"
)

// Node.js loggers such as pino and bunyan write a number as the level: 40 warn, 50 error, 60 fatal.
// Syslog and GELF write 0 to 4 for emergency to warning. Those numbers are warning or above; the
// info and debug numbers of both, 30 and below and 5 to 7, are not. Monolog and Google Cloud write 300 and
// up for a warning or worse, and 100 to 299 below it.
func TestSampledNumericLevelsAreSevere(t *testing.T) {
	for sev, blocked := range map[string]bool{"40": true, "50": true, "60": true, "99": true, "300": true, "400": true, "45.5": true, "0": true, "3": true, "4": true,
		"30": false, "20": false, "10": false, "5": false, "6": false, "7": false, "-1": false, "39.9": false,
		"100": false, "200": false, "250": false, "299": false} {
		c := heartbeat
		c.Severities = []string{sev}
		recs, _ := Decide([]Candidate{c}, nil, nil, nil, DefaultPolicy())
		if (recs[0].Action == "none") != blocked {
			t.Errorf("severity %q: action %s, blockers %v", sev, recs[0].Action, recs[0].Blockers)
		}
	}
}

// An unparsed JSON body carries its numeric level in the text, anywhere in the line. Other numbers
// in the line do not make it error-like.
func TestJSONBodyNumericLevelsAreErrorLike(t *testing.T) {
	decide := func(lang string) Recommendation {
		recs, err := Decide([]Candidate{cand("checkout", "<*>", lang, false)}, nil, nil, nil, DefaultPolicy())
		if err != nil {
			t.Fatal(err)
		}
		return recs[0]
	}
	for _, lang := range []string{
		`\A\{"level":(?:30|50),"time":[0-9]{13},"msg":"request done"\}\z`,
		`\A\{"level":[0-9]{2},"msg":"request done"\}\z`,
		`\A\{"level": 40,"msg":"request done"\}\z`,
		`\A\{"lvl":"60","msg":"request done"\}\z`,
		`\A\{"version":"1.1","host":"web-1","short_message":"request done","level":3\}\z`,
		`\A\{"name":"api","hostname":"h[0-9]{40,60}","pid":[0-9]+,"level":50,"msg":"request done"\}\z`,
	} {
		if r := decide(lang); r.Action != "none" || !strings.Contains(strings.Join(r.Blockers, ";"), "error-like") {
			t.Errorf("%s: action %s, blockers %v", lang, r.Action, r.Blockers)
		}
	}
	for _, lang := range []string{
		`\A\{"level":30,"time":[0-9]{13},"msg":"request done"\}\z`,
		`\A\{"level":(?:10|20|30),"msg":"request done"\}\z`,
		`\A\{"version":"1.1","short_message":"request done","level":6\}\z`,
		`\A\{"level":30,"count":50,"status":500,"msg":"request done"\}\z`,
	} {
		if r := decide(lang); r.Action != "aggregate" {
			t.Errorf("%s: action %s, blockers %v", lang, r.Action, r.Blockers)
		}
	}
}
