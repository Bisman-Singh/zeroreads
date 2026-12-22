package app

import (
	"fmt"

	"github.com/Bisman-Singh/zeroreads/internal/fetch"
)

// maxTimeouts is how many measurements in a row may time out. One that does is about its own query: its
// lines get no rule, and the others are still measured. That many in a row are about Loki: it is down
// or cannot keep up, and waiting a minute for each of the rest would end in a report full of skips.
const maxTimeouts = 3

// patience decides when measurements that time out are Loki's failure rather than one query's.
type patience struct {
	answered int   // measurements that finished
	row      int   // timeouts since the last measurement that did not time out
	last     error // the last timeout
}

// answer records a measurement that finished.
func (p *patience) answer() { p.answered, p.row = p.answered+1, 0 }

// refuse records one that Loki refused or that was never sent: no measurement, but no timeout either.
func (p *patience) refuse() { p.row = 0 }

// timeout records one that timed out, and returns an error once too many did in a row.
func (p *patience) timeout(err error) error {
	p.row, p.last = p.row+1, err
	if p.row < maxTimeouts {
		return nil
	}
	return fmt.Errorf("loki is down or too slow: %d measurements in a row timed out, so no report is written; the last: %w", p.row, err)
}

// none returns an error when every measurement timed out: a report would hold nothing but skips.
func (p *patience) none() error {
	if p.last == nil || p.answered > 0 {
		return nil
	}
	return fmt.Errorf("loki is down or too slow: every measurement timed out, so no report is written; the last: %w", p.last)
}

// timedOutReason says that what was measured timed out, without the query, which the request's error repeats.
func timedOutReason(what string, err error) string { return what + " timed out: " + fetch.Quiet(err) }
