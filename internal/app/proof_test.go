package app

import (
	"context"
	"testing"
	"time"

	"github.com/Bisman-Singh/zeroreads/internal/source/loki"
)

// Stopping verify while it waits for its marker query, by Ctrl-C or a deadline on the context, is a
// check that did not finish: it reverts no rule.
func TestVerifyStoppedDuringTheProofRevertsNothing(t *testing.T) {
	c, rf := verifySetup(t, queryLogLoki(t).URL, down(t).URL, true)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	res, err := Verify(ctx, c, rf, time.Now(), VerifyOptions{})
	if err != nil {
		return // stopping with an error is fine
	}
	if len(res.Violations) != 0 {
		t.Fatalf("a stopped check asks to revert: %+v; kept %d of 2 rules; unchecked %q", res.Violations, len(res.Keep.Rules), res.Unchecked)
	}
}

// A proof that waited its full time and never saw its marker says the query log is not written: a gap
// that fails the rules. A proof that could not run because a request failed, or was stopped while it
// waited, is an outage, whichever Loki failed.
func TestProofGapOutageOnlyWhenARequestFailed(t *testing.T) {
	up := queryLogLoki(t)
	ql := func(url string) *loki.QueryLog {
		return &loki.QueryLog{Logs: &loki.Client{Base: url}, Selector: `{service_name="loki"}`}
	}
	for _, c := range []struct {
		name         string
		logs, target string
		stop         time.Duration // the run is stopped this long after the proof starts
		outage       bool
	}{
		{"marker never logged", up.URL, up.URL, 0, false},
		{"target down", up.URL, down(t).URL, 0, true},
		{"query log down", down(t).URL, up.URL, 0, true},
		{"stopped while waiting", up.URL, up.URL, 500 * time.Millisecond, true},
	} {
		ctx, cancel := context.WithCancel(context.Background())
		if c.stop > 0 {
			time.AfterFunc(c.stop, cancel)
		}
		err := ql(c.logs).ProveLive(ctx, &loki.Client{Base: c.target}, time.Second+c.stop*10)
		cancel()
		if err == nil {
			t.Fatalf("%s: the proof passed", c.name)
		}
		if g := proofGap("querylog-not-live", err); g.Outage != c.outage {
			t.Errorf("%s: outage %v, want %v: %v", c.name, g.Outage, c.outage, err)
		}
	}
}
