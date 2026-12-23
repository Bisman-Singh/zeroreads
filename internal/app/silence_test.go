package app

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"
)

// evidence.max_silence is how long the query log may go without a line. A longer silence is a gap that
// names the setting and what keeps the log from looking silent.
func TestMaxSilenceDecidesWhichHoleIsAGap(t *testing.T) {
	now := time.Now()
	for _, c := range []struct {
		window, limit, hole time.Duration // a limit of 0 leaves the setting at its default
		gap                 bool
	}{
		{24 * time.Hour, 0, 7 * time.Hour, true},
		{24 * time.Hour, 8 * time.Hour, 7 * time.Hour, false},
		{24 * time.Hour, 8 * time.Hour, 9 * time.Hour, true},
		{24 * time.Hour, 2 * time.Hour, 3 * time.Hour, true},
		{5 * 24 * time.Hour, 60 * time.Hour, 55 * time.Hour, false}, // longer than the read looks for
		{5 * 24 * time.Hour, 60 * time.Hour, 65 * time.Hour, true},
	} {
		from := now.Add(-c.window)
		lines := append(queriesEvery(from, from.Add(time.Hour), 10*time.Minute), queriesEvery(from.Add(time.Hour+c.hole), now, 10*time.Minute)...)
		cfg := verifyConfig(t, fakeOwnLogs(t, lines).URL)
		cfg.Evidence.Window.Duration = c.window
		limit := 6 * time.Hour
		if c.limit > 0 {
			limit = c.limit
			cfg.Evidence.MaxSilence.Duration = c.limit
		}
		_, _, gaps := cfg.evidence(context.Background(), now, []string{"checkout"}, &Report{})
		why := ""
		for _, g := range gaps {
			if g.Key == "querylog-silent" {
				why = g.Reason
			}
		}
		if (why != "") != c.gap {
			t.Errorf("hole %s with max_silence %s: gap %q", c.hole, limit, why)
		}
		if c.gap && (!strings.Contains(why, fmt.Sprintf("longer than evidence.max_silence of %s", limit)) || !strings.Contains(why, "A scheduled query, such as verify's own")) {
			t.Errorf("the gap must name the setting and the way out: %q", why)
		}
	}
}
