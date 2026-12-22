package analyze

import "testing"

// Each sampled level value below is matched by one alternative of the guard pattern alone, and each
// blocks the rule.
func TestSampledLevelWordsAreSevere(t *testing.T) {
	for _, sev := range []string{"PANI", "panic", "SEVERE", "alert", "emerg", "emergency", "ERR"} {
		c := heartbeat
		c.Severities = []string{sev}
		recs, _ := Decide([]Candidate{c}, nil, nil, nil, DefaultPolicy())
		if recs[0].Action != "none" {
			t.Errorf("severity %q is warning or above but the rule may remove it: %+v", sev, recs[0].Action)
		}
	}
}
