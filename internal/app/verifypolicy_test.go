package app

import (
	"context"
	"strings"
	"testing"
	"time"
)

// The error pattern in force when verify runs decides, not the default: a word the operator added
// to policy.error_pattern after a rule was enforced fails that rule.
func TestVerifyUsesTheConfiguredErrorPattern(t *testing.T) {
	now := time.Now()
	srv := fakeOwnLogs(t, queriesEvery(now.Add(-24*time.Hour), now, 30*time.Minute))
	c := verifyConfig(t, srv.URL)
	c.Policy.ErrorPattern = `(?i)\bretrying\b`
	rf := rulesFor(t, c,
		enforced("r-retry", "checkout", `\AINFO retrying sync [0-9]+\z`),
		enforced("r-beat", "checkout", `\AINFO heartbeat ok\z`))
	res, err := Verify(context.Background(), c, rf, now, VerifyOptions{})
	if err != nil {
		t.Fatal(err)
	}
	v := violations(res)
	if !strings.Contains(v["r-retry"], "error-like") || len(v) != 1 {
		t.Fatalf("violations %v, keep %+v", v, res.Keep.Rules)
	}
}

// The documented threshold is six hours: a silence of 6h30m is a gap, one of 5h50m is not.
func TestQueryLogSilenceThresholdIsSixHours(t *testing.T) {
	now := time.Now()
	from := now.Add(-24 * time.Hour)
	for _, c := range []struct {
		hole time.Duration // the silence is the hole plus the 10 minutes after the last line before it
		gap  bool
	}{{6*time.Hour + 20*time.Minute, true}, {5*time.Hour + 40*time.Minute, false}} {
		lines := append(queriesEvery(from, from.Add(time.Hour), 10*time.Minute), queriesEvery(from.Add(time.Hour+c.hole), now, 10*time.Minute)...)
		cfg := verifyConfig(t, fakeOwnLogs(t, lines).URL)
		_, _, gaps := cfg.evidence(context.Background(), now, []string{"checkout"}, &Report{})
		silent := 0
		for _, g := range gaps {
			if g.Key == "querylog-silent" {
				silent++
			}
		}
		if (silent == 1) != c.gap {
			t.Errorf("hole %s: %d querylog-silent gaps, want gap=%v", c.hole, silent, c.gap)
		}
	}
}

// A rollup's reader is named without its query unless text is shown, like any other reader.
func TestRollupReasonLeavesOutTheQuery(t *testing.T) {
	const expr = `sum by (zeroreads_rule) (count_over_time({service_name="a"} |= "order placed" [5m]))`
	hidden := &disclosure{}
	if r := hidden.rollupReason("grafana", "dashboard:d/panel:1/A", expr); strings.Contains(r, "order placed") || !hidden.hidden ||
		!strings.Contains(r, "dashboard:d/panel:1/A would count or show") {
		t.Fatalf("hidden: %q, flag %v", r, hidden.hidden)
	}
	shown := &disclosure{show: true}
	if r := shown.rollupReason("grafana", "dashboard:d/panel:1/A", expr); !strings.Contains(r, "order placed") || shown.hidden {
		t.Fatalf("shown: %q", r)
	}
}
