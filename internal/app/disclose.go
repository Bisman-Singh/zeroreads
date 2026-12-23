package app

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"

	"github.com/Bisman-Singh/zeroreads/internal/analyze"
	"github.com/Bisman-Singh/zeroreads/internal/fetch"
)

// HiddenTextNote says what verify left out and how to see it.
const HiddenTextNote = "log lines and query text are left out; set output.show_text: true in the config to print them"

// disclosure decides whether verify prints log lines and query text. Both are left out unless the
// config asks for them: verify's output goes to CI logs and step summaries, which anyone can read on a
// public repository. Without them a reason still names the reader, where it is stored and how it
// reads, which is enough to find it and act.
type disclosure struct {
	show   bool
	hidden bool // something was left out
}

// readerReason is why a query reads a rule's lines: its source and origin, and, when shown, its query,
// an example line it reads and what was assumed about it.
func (d *disclosure) readerReason(source, origin, expr, witness string, widened []string) string {
	if d.show {
		msg := fmt.Sprintf("%s %s reads these lines: %s (e.g. %q)", source, origin, expr, witness)
		if len(widened) > 0 {
			msg += " (assumed: " + strings.Join(widened, "; ") + ")"
		}
		return msg
	}
	d.hidden = true
	msg := source + " " + origin + " reads these lines"
	if len(widened) > 0 {
		msg += fmt.Sprintf(" (assumed: %d parts of the query are not modelled)", len(widened))
	}
	return msg
}

// query names one query: its source and origin, and its text only when shown, else a short hash
// that tells two queries of one origin apart.
func (d *disclosure) query(source, origin, expr string) string {
	if d.show {
		return fmt.Sprintf("%s %s: %s", source, origin, expr)
	}
	d.hidden = true
	h := sha256.Sum256([]byte(expr))
	return fmt.Sprintf("%s %s, query %s", source, origin, hex.EncodeToString(h[:6]))
}

// rollupReason is why a query would count or show a rollup's records.
func (d *disclosure) rollupReason(source, origin, expr string) string {
	if d.show {
		return fmt.Sprintf("%s %s would count or show this rule's rollup records: %s", source, origin, expr)
	}
	d.hidden = true
	return source + " " + origin + " would count or show this rule's rollup records"
}

// errorLike is why a rule's lines can be error-like, with the example line only when lines are shown.
func (d *disclosure) errorLike(why, example string, ok bool) string {
	switch {
	case !ok:
		return why
	case d.show:
		return fmt.Sprintf("%s, e.g. %q", why, example)
	}
	d.hidden = true
	return why
}

// gap is a gap's reason, without what a source answered unless text is shown: a source's error can
// quote its stored queries and lines, and the queries zeroreads sent it.
func (d *disclosure) gap(g analyze.Gap) string {
	if d.show || g.Quiet == "" || g.Quiet == g.Reason {
		return g.Reason
	}
	d.hidden = true
	return g.Quiet
}

// err is an error's text, without what a source answered unless text is shown.
func (d *disclosure) err(err error) string {
	if q := fetch.Quiet(err); !d.show && q != err.Error() {
		d.hidden = true
		return q
	}
	return err.Error()
}

// drift leaves out the stored lines drift quotes, unless they are shown.
func (d *disclosure) drift(ds []RuleDrift) {
	if d.show {
		return
	}
	for i := range ds {
		if len(ds[i].Examples) > 0 {
			ds[i].Examples, d.hidden = nil, true
		}
	}
}
