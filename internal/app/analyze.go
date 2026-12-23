package app

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Bisman-Singh/zeroreads/internal/analyze"
	"github.com/Bisman-Singh/zeroreads/internal/emit"
	"github.com/Bisman-Singh/zeroreads/internal/fetch"
	"github.com/Bisman-Singh/zeroreads/internal/logql"
	"github.com/Bisman-Singh/zeroreads/internal/pricing"
	"github.com/Bisman-Singh/zeroreads/internal/rule"
	"github.com/Bisman-Singh/zeroreads/internal/source/grafana"
	"github.com/Bisman-Singh/zeroreads/internal/source/loki"
	"github.com/Bisman-Singh/zeroreads/internal/templating"
	"github.com/Bisman-Singh/zeroreads/internal/topology"
)

// Report is the full result of one analysis.
type Report struct {
	partRead        *loki.LeftOutError       // set when Loki counts lines in the query log that it does not answer with
	GeneratedAt     time.Time                `json:"generated_at"`
	DrainVersion    string                   `json:"drain_version"`
	Window          string                   `json:"window"`
	EvidenceWindow  string                   `json:"evidence_window"`
	Services        []string                 `json:"services"`
	Recommendations []analyze.Recommendation `json:"recommendations"`
	Skipped         []Skipped                `json:"skipped"`
	Gaps            []analyze.Gap            `json:"gaps"`
	Notes           []string                 `json:"notes"`
	// NoLines says, per service without a log line in the window, what was looked for and which
	// settings to check. LabelHint is what the scope label holds in this Loki, "" when it is not known.
	NoLines       []string        `json:"no_lines,omitempty"`
	LabelHint     string          `json:"label_hint,omitempty"`
	Evidence      EvidenceSummary `json:"evidence"`
	Pricing       pricing.Price   `json:"pricing"`
	RemovedPerDay float64         `json:"removed_bytes_per_day"`
	// MonthlyCost is the saving per month at the operator's prices, 0 when none were given.
	MonthlyCost float64 `json:"monthly_cost"`
	// UpperBoundPerDay and UpperBoundMonthlyCost are the parts of RemovedPerDay and MonthlyCost that
	// come from rules marked UpperBound: dedupe and rollup rules, which may remove much less.
	UpperBoundPerDay      float64 `json:"upper_bound_bytes_per_day"`
	UpperBoundMonthlyCost float64 `json:"upper_bound_monthly_cost"`
	// DatedPerDay is what the acting rules with a fixed date removed per day while their lines were
	// written. It does not recur, so RemovedPerDay and MonthlyCost leave it out.
	DatedPerDay float64 `json:"dated_bytes_per_day"`
	// Readers says how many readers were decided exactly and what was assumed for the others.
	Readers ReaderSummary `json:"readers"`
}

// Skipped is a template that got no rule, and why.
type Skipped struct {
	Service  string `json:"service"`
	Template string `json:"template"`
	Samples  int    `json:"samples"`
	Reason   string `json:"reason"`

	timeout error // the measurement that timed out, when that is the reason
}

// EvidenceSummary says what usage evidence was read.
type EvidenceSummary struct {
	QueryLogLive    string    `json:"query_log_live"`
	QueryLogQueries int       `json:"query_log_queries"`
	QueryLogLines   int       `json:"query_log_lines"`
	QueryLogOldest  time.Time `json:"query_log_oldest"`
	RulerRules      int       `json:"ruler_rules"`
	GrafanaQueries  int       `json:"grafana_queries"`
	// OpenSearchUses counts audited requests, monitors and saved objects that may read documents.
	OpenSearchUses       int      `json:"opensearch_uses"`
	OpenSearchAuditLines int      `json:"opensearch_audit_lines"`
	Sinks                []string `json:"sinks"`
}

// lokiClient is the client for the analysed Loki.
func (c *Config) lokiClient() (*loki.Client, error) {
	return lokiClient(c.Loki.URL, c.Loki.OrgID, c.Loki.Username, "loki", c.Loki.PasswordEnv, c.Loki.BearerTokenEnv)
}

// queryLogClient is the client for the Loki holding Loki's own logs. It gets loki's credentials only
// when it is that same Loki; settings under evidence.query_log override them.
func (c *Config) queryLogClient() (*loki.Client, error) {
	q := c.Evidence.QueryLog
	org, user, passEnv, tokenEnv := q.OrgID, q.Username, q.PasswordEnv, q.BearerTokenEnv
	if strings.TrimRight(q.URL, "/") == strings.TrimRight(c.Loki.URL, "/") {
		org = cmp.Or(org, c.Loki.OrgID)
		if user == "" && tokenEnv == "" {
			user, passEnv, tokenEnv = c.Loki.Username, c.Loki.PasswordEnv, c.Loki.BearerTokenEnv
		}
	}
	return lokiClient(q.URL, org, user, "evidence.query_log", passEnv, tokenEnv)
}

func lokiClient(url, org, user, setting, passwordEnv, tokenEnv string) (*loki.Client, error) {
	password, err := secret(setting+".password_env", passwordEnv)
	if err != nil {
		return nil, err
	}
	token, err := secret(setting+".bearer_token_env", tokenEnv)
	if err != nil {
		return nil, err
	}
	return &loki.Client{Base: url, OrgID: org, Username: user, Password: password, BearerToken: token}, nil
}

func (c *Config) selector(service string) string {
	return "{" + c.Scope.LokiLabel + "=" + strconv.Quote(service) + "}"
}

// linesIn is the log query selecting a service's stored lines in language, which for a structured
// service applies to its templated field; an empty language selects every line.
func (c *Config) linesIn(service, field, language string) string {
	sel := c.selector(service)
	switch {
	case language == "":
		return sel
	case field == "":
		return sel + " |~ " + logql.Quote(language)
	}
	return fmt.Sprintf("%s | json zeroreads_field=%s | zeroreads_field=~%s", sel, strconv.Quote(field), logql.Quote(language))
}

// rangeOf is a LogQL range covering d, in whole seconds.
func rangeOf(d time.Duration) string { return "[" + strconv.FormatInt(int64(d/time.Second), 10) + "s]" }

// volumeQuery counts (or sums bytes of) a service's stored lines in language over window.
func (c *Config) volumeQuery(fn, service, field, language string, window time.Duration) string {
	return fmt.Sprintf("sum(%s(%s %s))", fn, c.linesIn(service, field, language), rangeOf(window))
}

// Analyze gathers every piece of evidence and decides.
func Analyze(ctx context.Context, c *Config, now time.Time) (*Report, error) {
	rep := &Report{GeneratedAt: now.UTC(), Window: c.Discovery.Window.String(), EvidenceWindow: c.Evidence.Window.String()}
	v, err := templating.DrainVersion()
	if err != nil {
		return nil, fmt.Errorf("reading the embedded drain version, which rules are tied to: %w", err)
	}
	rep.DrainVersion = v
	lc, err := c.lokiClient()
	if err != nil {
		return nil, err
	}
	start := now.Add(-c.Discovery.Window.Duration)
	if why := c.Scope.mismatch(); why != "" && removesByAttribute(c.Runtime) {
		rep.Notes = append(rep.Notes, why+", then run analyze again: emit, verify and rewrite refuse these rules until then")
	}

	services := c.Scope.Services
	if len(services) == 0 {
		v, err := lc.LabelValues(ctx, c.Scope.LokiLabel, start, now)
		if err != nil {
			return nil, fmt.Errorf("listing %s values: %w", c.Scope.LokiLabel, err)
		}
		services = v
	}
	rep.Services = services
	cands, err := c.discoverAll(ctx, lc, start, now, rep)
	if err != nil {
		return nil, err
	}

	queries, scoped, gaps := c.evidence(ctx, now, services, rep)
	if err != nil {
		return nil, err
	}
	topoGaps, err := c.topologyGaps(rep)
	if err != nil {
		return nil, err
	}
	gaps = append(gaps, topoGaps...)
	acknowledged := c.Policy.Acknowledge
	if rep.partRead != nil { // what was left out can hold a reader, whatever the policy accepts
		acknowledged = slices.DeleteFunc(slices.Clone(acknowledged), func(key string) bool { return key == "querylog-unreadable" })
	}
	for i := range gaps {
		gaps[i].Acknowledged = slices.Contains(acknowledged, gaps[i].Key)
	}
	rep.Gaps = gaps

	pol := analyze.Policy{Actions: c.Policy.Actions, SamplePercent: c.Policy.SamplePercent, Acknowledged: acknowledged,
		Exempt: c.Policy.Exempt, ErrorPattern: c.errorPattern(), MinDailyBytes: c.Policy.MinDailyBytes}
	if c.Runtime != "collector" {
		var acts []string
		for _, a := range pol.Actions {
			switch {
			case a == "dedupe" && c.Runtime == "fluentbit":
				rep.Notes = append(rep.Notes, "dedupe is not offered: Fluent Bit cannot collapse lines while keeping their count")
				continue
			case a == "rollup" && c.Runtime == "fluentbit":
				rep.Notes = append(rep.Notes, "rollup is not offered: Fluent Bit cannot collapse lines while keeping their count")
				continue
			case a == "rollup":
				rep.Notes = append(rep.Notes, "rollup is not offered for "+c.Runtime+"; it is emitted for the OpenTelemetry Collector")
				continue
			}
			acts = append(acts, a)
		}
		pol.Actions = acts
	}
	// The deadline bounds the decisions alone. Discovery and the evidence take as long as the logs are
	// large, and past the deadline every query counts as a reader of every rule.
	decisions, cancel := c.decisions(ctx, time.Now())
	defer cancel()
	recs, err := analyze.DecideContext(decisions, cands, queries, scoped, gaps, pol)
	if err == nil {
		err = c.decided(ctx, decisions, rep)
	}
	if err != nil {
		return nil, err
	}
	if err := c.keepStreams(ctx, lc, recs, start, now); err != nil {
		return nil, err
	}
	if err := c.keepDisjoint(ctx, recs, now); err != nil {
		return nil, err
	}
	rep.Recommendations = recs
	rep.Readers = summarizeReaders(recs)
	rep.Pricing = pricing.Price{PerGB: c.Pricing.PerGB, PerMillionLines: c.Pricing.PerMillionLines, Currency: c.Pricing.Currency}
	rep.total(now)
	return rep, nil
}

// discoverAll discovers every service of the report, and notes in it what got no rule and which
// services have no lines.
func (c *Config) discoverAll(ctx context.Context, lc *loki.Client, start, now time.Time, rep *Report) ([]analyze.Candidate, error) {
	listed := len(c.Scope.Services) == 0
	var cands []analyze.Candidate
	var slow patience
	for _, svc := range rep.Services {
		cs, skipped, notes, err := c.discover(ctx, lc, svc, start, now, &slow)
		if errors.Is(err, errNoLines) {
			rep.NoLines = append(rep.NoLines, c.noLines(svc, listed))
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("service %s: %w", svc, err)
		}
		cands = append(cands, cs...)
		rep.Skipped = append(rep.Skipped, skipped...)
		rep.Notes = append(rep.Notes, notes...)
	}
	if err := slow.none(); err != nil {
		return nil, err
	}
	if len(rep.NoLines) > 0 || len(rep.Services) == 0 {
		rep.LabelHint = c.labelHint(ctx, lc, now)
	}
	return cands, nil
}

// keepDisjoint blocks acting rules that can match the same lines as another. It has a deadline of its
// own: one spent waiting for Loki would leave every pair unproven and block nearly all rules.
func (c *Config) keepDisjoint(ctx context.Context, recs []analyze.Recommendation, now time.Time) error {
	pairs, cancel := c.decisions(ctx, time.Now())
	defer cancel()
	if err := analyze.KeepDisjoint(pairs, recs, now); err != nil {
		return err
	}
	return ctx.Err() // stopped: unproven pairs would mean nothing
}

// total adds up what the acting rules remove per day and month. A rule whose language holds a fixed
// date is marked and counted apart, since the lines it matches are not written again.
func (rep *Report) total(now time.Time) {
	for i := range rep.Recommendations {
		r := &rep.Recommendations[i]
		if r.Action == "none" {
			continue
		}
		if r.Dated = rule.Dated(r.Candidate.Language, now); r.Dated != "" {
			rep.DatedPerDay += r.RemovedBytesPerDay
			continue
		}
		rep.RemovedPerDay += r.RemovedBytesPerDay
		linesPerDay := r.Candidate.Lines / r.Candidate.Window.Hours() * 24
		frac := 1.0
		if r.Action == "sample" {
			frac = float64(100-r.Keep) / 100
		}
		cost := rep.Pricing.Monthly(r.RemovedBytesPerDay, linesPerDay*frac)
		rep.MonthlyCost += cost
		if r.UpperBound {
			rep.UpperBoundPerDay += r.RemovedBytesPerDay
			rep.UpperBoundMonthlyCost += cost
		}
	}
}

// subWindows is how many pieces a slice's share is read from, so a burst at the start of a slice
// cannot take its whole share.
const subWindows = 20

// sample reads up to SampleLinesPerService lines of a service spread over the window: it counts
// the lines in each slice first, gives each slice a share of the budget proportional to its count,
// and reads each slice's share spread over sub-windows, so bursts neither waste nor exhaust it. It
// also returns the time from the first to the last slice that holds a line.
func (c *Config) sample(ctx context.Context, lc *loki.Client, svc string, start, end time.Time) ([]loki.Entry, time.Duration, error) {
	slices := split(start, end, c.Discovery.Slices)
	counts := make([]int, len(slices))
	total := 0
	for i, w := range slices {
		v, err := c.scalar(ctx, lc, c.volumeQuery("count_over_time", svc, "", "", w.End.Sub(w.Start)), w.End)
		if err != nil {
			return nil, 0, err
		}
		counts[i] = int(v)
		total += int(v)
	}
	var out []loki.Entry
	for i, w := range slices {
		if counts[i] == 0 {
			continue
		}
		share := max(int(float64(c.Discovery.SampleLinesPerService)*float64(counts[i])/float64(total)), 1)
		if share >= counts[i] {
			all, err := lc.QueryRange(ctx, c.selector(svc), w.Start, w.End, loki.MaxLines)
			if err != nil {
				return nil, 0, err
			}
			out = append(out, all...)
			continue
		}
		parts := min(subWindows, share)
		for _, sw := range split(w.Start, w.End, parts) {
			part, err := lc.Sample(ctx, c.selector(svc), sw.Start, sw.End, (share+parts-1)/parts)
			if err != nil {
				return nil, 0, err
			}
			out = append(out, part...)
		}
	}
	return out, logged(slices, counts), nil
}

// logged is the time from the start of the first window with a line to the end of the last.
func logged(windows []Window, counts []int) time.Duration {
	first, last := -1, -1
	for i, n := range counts {
		if n == 0 {
			continue
		}
		if first < 0 {
			first = i
		}
		last = i
	}
	if first < 0 {
		return 0
	}
	return windows[last].End.Sub(windows[first].Start)
}

// split divides [start, end) into n consecutive windows; the last one ends exactly at end.
func split(start, end time.Time, n int) []Window {
	step := end.Sub(start) / time.Duration(n)
	out := make([]Window, n)
	for i := range out {
		out[i] = Window{Start: start.Add(time.Duration(i) * step), End: start.Add(time.Duration(i+1) * step)}
	}
	out[n-1].End = end
	return out
}

// discover samples one service, templates it, infers languages and measures each exactly. It fails with
// errNoLines when the service has no line in the window.
func (c *Config) discover(ctx context.Context, lc *loki.Client, svc string, start, end time.Time, slow *patience) ([]analyze.Candidate, []Skipped, []string, error) {
	field := c.Scope.Structured[svc]
	entries, span, err := c.sample(ctx, lc, svc, start, end)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("sampling: %w", err)
	}
	if span == 0 {
		return nil, nil, nil, errNoLines
	}
	names, err := lc.LabelNames(ctx, c.selector(svc), start, end)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("stream labels: %w", err)
	}
	streamLabels := map[string]bool{}
	for _, n := range names {
		streamLabels[n] = true
	}
	lines := c.templatedTexts(entries, field)
	var notes []string
	if lines.unstructured > 0 {
		notes = append(notes, fmt.Sprintf("%s: %d sampled lines are not JSON records with a string %q field; they get no rule", svc, lines.unstructured, field))
	}
	if len(lines.inputs) == 0 {
		return nil, nil, notes, nil
	}
	tmpls, err := c.templates(ctx, field, lines.inputs)
	if err != nil {
		return nil, nil, nil, err
	}
	groups := map[string][]string{}
	levelsBy, errorsBy := setsBy{}, setsBy{}
	for i, t := range tmpls {
		groups[t] = append(groups[t], lines.texts[i])
		levelsBy.add(t, lines.levels[i])
		errorsBy.add(t, lines.errors[i])
	}
	m := measure{lc: lc, svc: svc, field: field, window: end.Sub(start), logged: span, end: end, streamLabels: streamLabels}
	var cands []analyze.Candidate
	var skipped []Skipped
	unlevelled := 0.0
	for _, tpl := range slices.Sorted(maps.Keys(groups)) {
		cand, skip, err := c.candidate(ctx, m, tpl, groups[tpl], slices.Sorted(maps.Keys(levelsBy[tpl])))
		switch {
		case err != nil:
			return nil, nil, nil, err
		case skip != nil:
			skipped = append(skipped, *skip)
			if skip.timeout == nil {
				slow.refuse()
			} else if err := slow.timeout(skip.timeout); err != nil {
				return nil, nil, nil, err
			}
		default:
			cand.ErrorFields = slices.Sorted(maps.Keys(errorsBy[tpl]))
			cands = append(cands, cand)
			slow.answer()
			unlevelled += cand.Unlevelled
		}
	}
	if unlevelled > 0 {
		notes = append(notes, fmt.Sprintf("%s: Loki stored %.0f of the lines rules were decided on without a level (no detected_level), "+
			"so an error among them is known only by its text or from the sampled lines", svc, unlevelled))
	}
	return cands, skipped, notes, nil
}

// setsBy is a set of values per template.
type setsBy map[string]map[string]bool

// add puts v, unless it is empty, in template t's set.
func (s setsBy) add(t, v string) {
	if v == "" {
		return
	}
	if s[t] == nil {
		s[t] = map[string]bool{}
	}
	s[t][v] = true
}

// templatedLines are a service's sampled lines as drain templates them: the whole line, or the
// templated field of a structured record, with the level each line carries and the name of a field
// that holds an error on it (aligned by index).
type templatedLines struct {
	inputs       []templating.Input
	texts        []string
	levels       []string
	errors       []string
	unstructured int // records of a structured service without a string field: they get no rule
}

func (c *Config) templatedTexts(entries []loki.Entry, field string) templatedLines {
	var out templatedLines
	for _, e := range entries {
		if field == "" {
			out.inputs = append(out.inputs, templating.Input{Body: e.Line})
			out.texts = append(out.texts, e.Line)
			out.levels = append(out.levels, c.levelOf(e, nil))
			out.errors = append(out.errors, errorFieldOf(e, nil))
			continue
		}
		var m map[string]any
		if err := json.Unmarshal([]byte(e.Line), &m); err != nil {
			out.unstructured++
			continue
		}
		v, ok := m[field].(string)
		if !ok {
			out.unstructured++
			continue
		}
		out.inputs = append(out.inputs, templating.Input{Fields: m})
		out.texts = append(out.texts, v)
		out.levels = append(out.levels, c.levelOf(e, m))
		out.errors = append(out.errors, errorFieldOf(e, m))
	}
	return out
}

// lokiName is a field's name as Loki stores it in a label or structured metadata: every character
// that a label name cannot hold becomes an underscore.
func lokiName(key string) string { return notLabel.ReplaceAllString(key, "_") }

var notLabel = regexp.MustCompile(`[^a-zA-Z0-9_]`)

// levelOf reads a line's level from Loki's labels and structured metadata and, for structured
// records, from the record's own fields, where a number such as pino's 50 is read as its decimal text.
// A line can carry several level fields: one at warning or above wins, as it does for the guard.
func (c *Config) levelOf(e loki.Entry, record map[string]any) string {
	first := ""
	for _, k := range c.Scope.SeverityKeys {
		for _, v := range valuesOf(k, e, record) {
			if emit.SevereLevel(v) {
				return v
			}
			first = cmp.Or(first, v)
		}
	}
	for _, v := range valuesOf(emit.LetterKey, e, record) {
		if emit.SevereLetterLevel(v) {
			return v
		}
	}
	return first
}

// valuesOf are the values of level field k on a line: its label, or the name Loki stores it under,
// and a structured record's own field.
func valuesOf(k string, e loki.Entry, record map[string]any) []string {
	out := []string{e.Labels[k], e.Labels[lokiName(k)]}
	switch v := record[k].(type) {
	case string:
		out = append(out, v)
	case float64:
		out = append(out, strconv.FormatFloat(v, 'f', -1, 64))
	}
	return slices.DeleteFunc(out, func(v string) bool { return v == "" })
}

// errorFieldOf names the field that holds an error on a line, in Loki's labels and structured
// metadata or in a structured record's own fields, or "" when none does.
func errorFieldOf(e loki.Entry, record map[string]any) string {
	for _, k := range emit.DefaultErrorKeys() {
		if emit.HoldsError(e.Labels[k]) || emit.HoldsError(e.Labels[lokiName(k)]) || emit.HoldsError(record[k]) {
			return k
		}
	}
	return ""
}

// templates runs the embedded drain processor over the inputs twice: the first pass converges the
// parse tree, the second assigns every line its final template, so early lines are not left under
// cold-start literal templates.
func (c *Config) templates(ctx context.Context, field string, inputs []templating.Input) ([]string, error) {
	dcfg := templating.DefaultConfig()
	dcfg.BodyField = field
	for _, m := range c.Drain.MaskingRules {
		dcfg.MaskingRules = append(dcfg.MaskingRules, templating.MaskRule{Name: m.Name, Pattern: m.Pattern})
	}
	dcfg.SeedTemplates = c.Drain.SeedTemplates
	eng, err := templating.New(ctx, dcfg)
	if err != nil {
		return nil, err
	}
	defer func() { _ = eng.Close(ctx) }() // templating is done; a failed shutdown loses nothing
	if _, err := eng.Template(ctx, inputs); err != nil {
		return nil, err
	}
	return eng.Template(ctx, inputs)
}

// measure is where a service's templates are measured.
type measure struct {
	lc           *loki.Client
	svc, field   string
	window       time.Duration
	logged       time.Duration
	end          time.Time
	streamLabels map[string]bool
}

// candidate infers one template's exact language from its samples and measures its volume in Loki.
// A template without enough samples is skipped, with the reason.
func (c *Config) candidate(ctx context.Context, m measure, tpl string, samples, levels []string) (analyze.Candidate, *Skipped, error) {
	if tpl == "" {
		return analyze.Candidate{}, &Skipped{Service: m.svc, Samples: len(samples), Reason: "no template (drain warm-up)"}, nil
	}
	var masks []rule.Mask
	for _, mr := range c.Drain.MaskingRules {
		masks = append(masks, rule.Mask{Name: mr.Name, Pattern: mr.Pattern})
	}
	opt := rule.DefaultOptions()
	opt.MinSamples = c.Discovery.MinSamples
	lang, err := rule.Infer(tpl, masks, samples, opt)
	if errors.Is(err, rule.ErrTooFewSamples) || errors.Is(err, rule.ErrTooLarge) {
		return analyze.Candidate{}, &Skipped{Service: m.svc, Template: tpl, Samples: len(samples), Reason: err.Error()}, nil
	}
	if err != nil {
		return analyze.Candidate{}, nil, fmt.Errorf("template %q: %w", tpl, err)
	}
	constant := !slices.ContainsFunc(lang.Positions, func(p rule.Position) bool { return p.Kind != "literal" })
	lines, err := c.countByLevel(ctx, m, lang.Regex)
	if err != nil {
		return c.unmeasured(ctx, m, tpl, lang, err)
	}
	bytes, err := c.scalar(ctx, m.lc, c.volumeQuery("bytes_over_time", m.svc, m.field, lang.Regex, m.window), m.end)
	if err != nil {
		return c.unmeasured(ctx, m, tpl, lang, err)
	}
	return analyze.Candidate{
		Service: m.svc, Scope: map[string]string{c.Scope.LokiLabel: m.svc}, Template: tpl, Language: lang.Regex,
		Structured: m.field != "", Field: m.field, Constant: constant, Samples: lang.Samples,
		Lines: lines.total, Bytes: bytes, Window: m.window, Logged: m.logged, Severities: levels, StreamLabels: m.streamLabels,
		StoredSevere: lines.severe, LevelsUncounted: lines.uncounted, Unlevelled: lines.unlevelled,
	}, nil, nil
}

// levelCount is how many of a rule's stored lines there are, and at which levels.
type levelCount struct {
	total      float64
	severe     map[string]float64 // lines per level of warning or above, by field and value
	unlevelled float64            // lines Loki holds without any level field
	uncounted  string             // why the lines could not be counted per level
}

// levelLabels are the labels and structured metadata names a stored line's level can be in. Loki
// itself writes detected_level, from the level fields and text it knows, unless discovery is off.
func (c *Config) levelLabels() []string {
	var out []string
	for _, k := range c.Scope.SeverityKeys {
		if n := lokiName(k); labelName.MatchString(n) && !slices.Contains(out, n) {
			out = append(out, n)
		}
	}
	return out
}

// countByLevel counts a service's stored lines in language, all of them, per level field. Sampled
// lines miss a rare error whose text is the same as an info line's; this count does not.
func (c *Config) countByLevel(ctx context.Context, m measure, language string) (levelCount, error) {
	labels := c.levelLabels()
	counted := c.volumeQuery("count_over_time", m.svc, m.field, language, m.window)
	if len(labels) == 0 {
		n, err := c.scalar(ctx, m.lc, counted, m.end)
		return levelCount{total: n}, err
	}
	series, err := m.lc.Instant(ctx, "sum by ("+strings.Join(labels, ", ")+") "+strings.TrimPrefix(counted, "sum"), m.end)
	if errors.Is(err, loki.ErrSeriesLimit) {
		out := levelCount{uncounted: fmt.Sprintf("Loki refused to count these lines by level, more than %s series: "+
			"one of the fields %s holds something else than levels", cmp.Or(loki.SeriesLimit(err), "the allowed"), strings.Join(labels, ", "))}
		out.total, err = c.scalar(ctx, m.lc, counted, m.end)
		return out, err
	}
	if err != nil {
		return levelCount{}, err
	}
	out := levelCount{severe: map[string]float64{}}
	for _, s := range series {
		out.total += s.Value
		if len(s.Labels) == 0 {
			out.unlevelled += s.Value
		}
		for _, l := range labels {
			if v := s.Labels[l]; v != "" && emit.SevereLevel(v) {
				out.severe[l+" "+v] += s.Value
				break
			}
		}
	}
	return out, nil
}

// unmeasured is a template whose volume could not be measured. A query Loki cannot parse skips only
// that template, with the reason: every check of a rule queries Loki with its language, so it could
// never be checked, and the other templates are measured with queries of their own. A query that timed
// out skips its template too, since a rule needs its volume; patience says when that is Loki's failure.
// Anything else stops the analysis.
func (c *Config) unmeasured(ctx context.Context, m measure, tpl string, lang rule.Language, err error) (analyze.Candidate, *Skipped, error) {
	if loki.Refused(err) {
		return analyze.Candidate{}, &Skipped{Service: m.svc, Template: tpl, Samples: lang.Samples,
			Reason: "Loki refused the query measuring its lines, so no rule over them can be checked: " + err.Error()}, nil
	}
	if loki.TimedOut(err) && ctx.Err() == nil {
		return analyze.Candidate{}, &Skipped{Service: m.svc, Template: tpl, Samples: lang.Samples, timeout: err,
			Reason: timedOutReason("the query measuring its lines", err) + ", so its volume is unknown and it gets no rule"}, nil
	}
	return analyze.Candidate{}, nil, fmt.Errorf("measuring %q: %w", tpl, err)
}

func (c *Config) scalar(ctx context.Context, lc *loki.Client, q string, at time.Time) (float64, error) {
	s, err := lc.Instant(ctx, q, at)
	if err != nil {
		return 0, err
	}
	switch len(s) {
	case 0:
		return 0, nil
	case 1:
		return s[0].Value, nil
	}
	return 0, fetch.Unexpected("expected one series from %s, got %d", q, len(s))
}

// removes reports whether an action leaves no record in Loki for some lines. Dedupe and rollup
// always leave a record where lines were; archive moves every line out of Loki.
func removes(action string) bool {
	return action == "drop" || action == "aggregate" || action == "sample" || action == "archive"
}

// keepStreams blocks rules whose removal would leave some stream with no line at all in the
// window: the stream would disappear from label, series and volume results, which nothing else in
// the analysis models. Counting is exact, per stream label set, from Loki itself.
func (c *Config) keepStreams(ctx context.Context, lc *loki.Client, recs []analyze.Recommendation, start, now time.Time) error {
	bySvc := map[string][]int{}
	var svcs []string
	for i, r := range recs {
		if !removes(r.Action) {
			continue
		}
		if _, ok := bySvc[r.Candidate.Service]; !ok {
			svcs = append(svcs, r.Candidate.Service)
		}
		bySvc[r.Candidate.Service] = append(bySvc[r.Candidate.Service], i)
	}
	var slow patience
	for _, svc := range svcs {
		sc := streamCount{c: c, lc: lc, recs: recs, svc: svc, rng: rangeOf(now.Sub(start)), at: now,
			labels: slices.Sorted(maps.Keys(recs[bySvc[svc][0]].Candidate.StreamLabels))}
		err := sc.keep(ctx, bySvc[svc])
		if errors.Is(err, loki.ErrSeriesLimit) {
			blockUncounted(recs, bySvc[svc], overSeriesLimit(svc, loki.SeriesLimit(err)))
			continue
		}
		if loki.TimedOut(err) && ctx.Err() == nil {
			blockUncounted(recs, bySvc[svc], timedOutReason("counting the streams of "+svc, err)+", "+unknownStreams)
			if err = slow.timeout(err); err == nil {
				continue
			}
		}
		if err != nil {
			return fmt.Errorf("counting streams of %s: %w", svc, err)
		}
		slow.answer()
	}
	return nil
}

// unknownStreams is why a rule is blocked when its service's streams could not be counted.
const unknownStreams = "so it is not known whether removing these lines would make some streams disappear"

// overSeriesLimit says that Loki refused to count a service's streams: one stream per label set is more
// series than one query may hold.
func overSeriesLimit(svc, limit string) string {
	return fmt.Sprintf("Loki refused to count the streams of %s: they are more than %s series its limits_config.max_query_series allows, "+
		unknownStreams+"; raise the limit above the number of streams", svc, cmp.Or(limit, "the"))
}

// blockUncounted blocks every removing rule of a service whose streams could not be counted.
func blockUncounted(recs []analyze.Recommendation, idx []int, why string) {
	for _, i := range idx {
		if removes(recs[i].Action) {
			blockRemoval(&recs[i], why)
		}
	}
}

// streamCount counts one service's streams with and without the lines of some rules.
type streamCount struct {
	c      *Config
	lc     *loki.Client
	recs   []analyze.Recommendation
	svc    string
	labels []string // the stream label names: one stream per distinct label set
	rng    string
	at     time.Time
}

// keep blocks each rule that alone empties a stream, then all the remaining rules together if
// together they would.
func (sc streamCount) keep(ctx context.Context, idx []int) error {
	before, err := sc.streams(ctx, nil)
	if err != nil {
		return err
	}
	for _, i := range idx {
		after, err := sc.streams(ctx, []int{i})
		if err != nil {
			return err
		}
		if after < before {
			blockRemoval(&sc.recs[i], fmt.Sprintf("%.0f of %.0f streams hold only these lines; removing them would make those streams disappear", before-after, before))
		}
	}
	var left []int
	for _, i := range idx {
		if removes(sc.recs[i].Action) {
			left = append(left, i)
		}
	}
	if len(left) < 2 {
		return nil
	}
	after, err := sc.streams(ctx, left)
	if err != nil {
		return err
	}
	if after < before {
		for _, i := range left {
			blockRemoval(&sc.recs[i], fmt.Sprintf("together with the other rules of %s, removing these lines would empty %.0f streams", sc.svc, before-after))
		}
	}
	return nil
}

// streams counts the service's streams that keep a line once the given rules' lines are gone.
func (sc streamCount) streams(ctx context.Context, rules []int) (float64, error) {
	var line, field []string
	for _, i := range rules {
		cd := sc.recs[i].Candidate
		if cd.Structured {
			field = append(field, fmt.Sprintf("| json zeroreads_f%d=%s | zeroreads_f%d!~%s", i, strconv.Quote(cd.Field), i, logql.Quote(cd.Language)))
		} else {
			line = append(line, "!~ "+logql.Quote(cd.Language))
		}
	}
	q := sc.c.selector(sc.svc)
	if len(line) > 0 {
		q += " " + strings.Join(line, " ")
	}
	if len(field) > 0 {
		// A line that is not JSON is dropped here, so it can only count as removed: the check errs
		// towards blocking.
		q += " " + strings.Join(field, " ") + ` | __error__=""`
	}
	return sc.c.scalar(ctx, sc.lc, fmt.Sprintf("count(sum by (%s) (count_over_time(%s %s)))", strings.Join(sc.labels, ", "), q, sc.rng), sc.at)
}

// blockRemoval takes a rule's action away, with the reason.
func blockRemoval(rec *analyze.Recommendation, why string) {
	rec.Action, rec.Keep, rec.RemovedBytesPerDay, rec.Rewrites = "none", 0, 0, nil
	rec.Blockers = append(rec.Blockers, why)
}

// evidence reads every usage source. Anything that cannot be read becomes a gap with a stable key. The
// query log is read beside the other sources, so a slow one takes no time from them.
func (c *Config) evidence(ctx context.Context, now time.Time, services []string, rep *Report) ([]analyze.UsageQuery, []analyze.ScopedReader, []analyze.Gap) {
	from := now.Add(-c.Evidence.Window.Duration)
	var logQueries []analyze.UsageQuery
	var logGaps []analyze.Gap
	logRep := &Report{}
	done := make(chan struct{})
	go func() {
		defer close(done)
		logQueries, logGaps = c.queryLogEvidence(ctx, from, now, logRep)
	}()
	rulerQueries, gaps := c.rulerEvidence(ctx, rep)
	stored := &Report{Evidence: rep.Evidence}
	grafanaQueries, grafanaGaps := c.grafanaEvidence(ctx, stored)
	scoped, og := c.openSearchEvidence(ctx, from, now, services, stored)
	<-done
	rep.Evidence = stored.Evidence
	rep.Evidence.QueryLogQueries, rep.Evidence.QueryLogLines = logRep.Evidence.QueryLogQueries, logRep.Evidence.QueryLogLines
	rep.Evidence.QueryLogOldest, rep.Evidence.QueryLogLive = logRep.Evidence.QueryLogOldest, logRep.Evidence.QueryLogLive
	rep.partRead = logRep.partRead
	rep.Notes = append(rep.Notes, logRep.Notes...)
	if c.Evidence.Ruler && len(gaps) == 0 {
		logQueries = withoutRulerExecutions(logQueries, rep)
	}
	rep.Notes = append(rep.Notes, stored.Notes...)
	qs := append(append(append(logQueries, rulerQueries...), grafanaQueries...), c.ownEvidenceReads()...)
	other := append(append(gaps, grafanaGaps...), og...)
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		for i, g := range other {
			if g.Outage {
				why := fmt.Sprintf("; evaluation.deadline of %s leaves %s to read the evidence", c.deadline(), c.readingTime())
				other[i].Reason, other[i].Quiet = g.Reason+why, cmp.Or(g.Quiet, g.Reason)+why
			}
		}
	}
	return qs, scoped, append(logGaps, other...)
}

// ownEvidenceReads are the reads zeroreads itself makes of logs: the query log. A rule removing
// those lines would remove the evidence of every read they record, and verify would stay green, so
// they are read like any user's lines.
func (c *Config) ownEvidenceReads() []analyze.UsageQuery {
	if !c.Evidence.QueryLog.Enabled {
		return nil
	}
	ql := loki.QueryLog{Selector: c.Evidence.QueryLog.Selector}
	return []analyze.UsageQuery{{Source: "zeroreads", Origin: "evidence.query_log", Expr: ql.EvidenceExpr()}}
}

// withoutRulerExecutions drops the ruler's own executions from the query log once the ruler's rules
// were read: each of them is either a current rule, already a reader as it is stored, or a rule
// rewritten or deleted since, which no longer runs. The ruler switches to new rules only on its next
// poll, so without this, one late evaluation of a rewritten rule would keep failing verify for the
// whole evidence window.
func withoutRulerExecutions(qs []analyze.UsageQuery, rep *Report) []analyze.UsageQuery {
	var out []analyze.UsageQuery
	dropped := 0
	for _, q := range qs {
		if q.Origin == queryLogOrigin("ruler") {
			dropped++
			continue
		}
		out = append(out, q)
	}
	if dropped > 0 {
		rep.Notes = append(rep.Notes, fmt.Sprintf("%d queries the ruler executed are covered by its rules, which are read directly", dropped))
	}
	return out
}

// decided says how deciding ended: an error when ctx was stopped, since a report of undecided readers
// would mean nothing, and a note when the evaluation deadline cut it short.
func (c *Config) decided(ctx, decisions context.Context, rep *Report) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if decisions.Err() != nil {
		rep.Notes = append(rep.Notes, fmt.Sprintf("evaluation.deadline of %s ran out: every query not decided by then counts as reading the rules it was not decided for", c.deadline()))
	}
	return nil
}

// queryLogSource is the source of the queries read from Loki's query log.
const queryLogSource = "loki-querylog"

// queryLogOrigin names where an executed query was logged.
func queryLogOrigin(component string) string { return "query-log (" + component + ")" }

func queryLogGap(key, reason string) analyze.Gap {
	return analyze.Gap{Source: "loki", Origin: "query-log", Key: key, Reason: reason}
}

// unreadGap is the gap for evidence a request did not bring back: an outage when nothing usable came,
// and missing evidence when an answer came and could not be read, since it may hold a reader.
func unreadGap(source, origin, key string, err error) analyze.Gap {
	return analyze.Gap{Source: source, Origin: origin, Key: key, Reason: err.Error(), Quiet: fetch.Quiet(err), Outage: fetch.Unanswered(err)}
}

// queryLogUnread is a query-log gap because Loki could not be read.
func queryLogUnread(key string, err error) analyze.Gap {
	return unreadGap("loki", "query-log", key, err)
}

// proofGap is a failed proof of the query log. It is an outage when the proof did not finish looking:
// a request of it brought nothing back, or the run was stopped or ran out of time while it waited. Only
// a proof that waited its full time without seeing its marker shows the log is not written.
func proofGap(key string, err error) analyze.Gap {
	g := queryLogGap(key, err.Error())
	stopped := errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)
	g.Quiet = fetch.Quiet(err)
	g.Outage = fetch.Unanswered(err) && (errors.Is(err, loki.ErrUnanswered) || stopped)
	return g
}

// markerTimeout is how long a marker query, tail or pattern request may take to reach the query
// log: Loki's own logs pass through the collection pipeline first.
const markerTimeout = 2 * time.Minute

// queryLogEvidence reads the queries Loki executed, after proving the query log records them.
func (c *Config) queryLogEvidence(ctx context.Context, from, now time.Time, rep *Report) ([]analyze.UsageQuery, []analyze.Gap) {
	if !c.Evidence.QueryLog.Enabled {
		return nil, []analyze.Gap{queryLogGap("querylog-disabled", "the Loki query log is not read, so executed queries are unknown")}
	}
	logs, err := c.queryLogClient()
	if err != nil {
		return nil, []analyze.Gap{queryLogUnread("querylog-unreadable", err)}
	}
	target, err := c.lokiClient()
	if err != nil {
		return nil, []analyze.Gap{queryLogUnread("querylog-unreadable", err)}
	}
	ql := &loki.QueryLog{Logs: logs, Selector: c.Evidence.QueryLog.Selector, Silence: min(c.maxSilence(), maxSilenceProbe)}
	start := time.Now()
	gaps := c.proveQueryLog(ctx, ql, target, rep)
	res, unread := ql.Read(ctx, from, now)
	if unread != nil {
		_ = errors.As(unread, &rep.partRead)
		gaps = append(gaps, c.queryLogUnfinished(ctx, unread, time.Since(start)))
	}
	rep.Evidence.QueryLogQueries = len(res.Queries)
	rep.Evidence.QueryLogLines = res.Lines
	rep.Evidence.QueryLogOldest = res.Oldest
	if res.Unparsed > 0 {
		gaps = append(gaps, queryLogGap("querylog-unparsed", fmt.Sprintf("%d query-log lines did not parse", res.Unparsed)))
	}
	if res.Foreign > 0 {
		gaps = append(gaps, queryLogGap("querylog-tag-reused", fmt.Sprintf("%d logged queries carry the tag zeroreads sends its own queries with, "+
			"but select streams zeroreads never queries: another client sends that tag, and its reads are left out of the evidence", res.Foreign)))
	}
	var qs []analyze.UsageQuery
	for _, q := range res.Queries {
		qs = append(qs, analyze.UsageQuery{Source: queryLogSource, Origin: queryLogOrigin(q.Component), Expr: q.Query, Count: q.Count, Last: q.Last})
	}
	if unread != nil {
		return qs, gaps // the queries read until then are readers; how far the log reaches is unknown
	}
	// Loki's own logs arrive in batches, so the oldest line trails the window start a little even
	// when the log covers it: allow 1% of the window, between a minute and an hour.
	tolerance := min(max(c.Evidence.Window.Duration/100, time.Minute), time.Hour)
	switch {
	case res.Oldest.IsZero():
		gaps = append(gaps, queryLogGap("querylog-window",
			fmt.Sprintf("the query log has no line in the evidence window from %s", from.UTC().Format(time.RFC3339))))
	case res.Oldest.After(from.Add(tolerance)):
		gaps = append(gaps, queryLogGap("querylog-window",
			fmt.Sprintf("the query log starts at %s, after the evidence window start %s", res.Oldest.UTC().Format(time.RFC3339), from.UTC().Format(time.RFC3339))))
	}
	if g, ok := silenceGap(res.Silences, c.maxSilence()); ok {
		gaps = append(gaps, g)
	}
	if res.SilenceUnknown {
		gaps = append(gaps, queryLogGap("querylog-silent", "the query log holds queries, but no line begins as Loki writes it, so whether the log was silent for longer than evidence.max_silence is unknown: "+
			"check what the shipper puts before each line"))
	}
	return qs, gaps
}

// queryLogUnfinished is the gap for a query log that was not read to its end. When the evaluation
// deadline ended the read, the gap says so and what to change, not which request was the last.
func (c *Config) queryLogUnfinished(ctx context.Context, err error, took time.Duration) analyze.Gap {
	g := queryLogUnread("querylog-unreadable", err)
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		g.Outage, g.Quiet = true, ""
		g.Reason = fmt.Sprintf("reading the query log was stopped after %s: evaluation.deadline of %s leaves %s to read the evidence, so queries in the rest of the log are unknown; set a longer deadline, "+
			"below the time limit of the job that runs this, give the Loki that holds the log more queriers, or shorten evidence.window, which then says less",
			took.Round(time.Millisecond), c.deadline(), c.readingTime())
	}
	return g
}

// maxSilenceProbe is the shortest silence the read looks for when evidence.max_silence is longer. Loki
// counts lines in steps of half of it, and refuses a range longer than its query length limit.
const maxSilenceProbe = 48 * time.Hour

// silenceGap is the gap for the query log's silent stretches longer than limit, evidence.max_silence.
// A silence does not say why: nobody queried, or the log was not written or not collected, and a
// reader that ran only then is unknown.
func silenceGap(silences []loki.Silence, limit time.Duration) (analyze.Gap, bool) {
	var long []loki.Silence
	for _, s := range silences {
		if s.End.Sub(s.Start) > limit {
			long = append(long, s)
		}
	}
	if len(long) == 0 {
		return analyze.Gap{}, false
	}
	longest := slices.MaxFunc(long, func(a, b loki.Silence) int { return cmp.Compare(a.End.Sub(a.Start), b.End.Sub(b.Start)) })
	why := fmt.Sprintf("the query log has no line from %s to %s (%s, longer than evidence.max_silence of %s)", longest.Start.Format(time.RFC3339), longest.End.Format(time.RFC3339),
		longest.End.Sub(longest.Start).Round(time.Minute), limit)
	if len(long) > 1 {
		why += fmt.Sprintf(", and %d more such stretches", len(long)-1)
	}
	return queryLogGap("querylog-silent", why+": queries run then are unknown. "+
		"A scheduled query, such as verify's own, keeps the log from looking silent"), true
}

// proveQueryLog sends a marker query, tail and pattern request and waits for each in the query log.
// Tails and pattern requests (Logs Drilldown) are logged by other lines under other settings, so
// each is proven on its own; an endpoint the target does not serve has no users.
func (c *Config) proveQueryLog(ctx context.Context, ql *loki.QueryLog, target *loki.Client, rep *Report) []analyze.Gap {
	rep.Evidence.QueryLogLive = "not checked"
	if !c.Evidence.QueryLog.ProveLive {
		return []analyze.Gap{queryLogGap("querylog-not-proven",
			"evidence.query_log.prove_live is off, so it is not proven that queries, live tails and pattern requests are logged")}
	}
	var gaps []analyze.Gap
	if err := ql.ProveLive(ctx, target, markerTimeout); err != nil {
		rep.Evidence.QueryLogLive = err.Error()
		gaps = append(gaps, proofGap("querylog-not-live", err))
	} else {
		rep.Evidence.QueryLogLive = "proven with a marker query"
	}
	for _, p := range []struct {
		key   string
		prove func(context.Context, *loki.Client, time.Duration) error
		what  string
	}{
		{"querylog-tail-not-visible", ql.ProveTail, "live tails"},
		{"querylog-patterns-not-visible", ql.ProvePatterns, "pattern requests"},
	} {
		switch err := p.prove(ctx, target, markerTimeout); {
		case errors.Is(err, loki.ErrNotServed):
			rep.Notes = append(rep.Notes, "Loki does not serve "+p.what+", so none can read the lines")
		case err != nil:
			gaps = append(gaps, proofGap(p.key, err))
		}
	}
	return gaps
}

// rulerEvidence reads the Loki ruler's alerting and recording rules.
func (c *Config) rulerEvidence(ctx context.Context, rep *Report) ([]analyze.UsageQuery, []analyze.Gap) {
	if !c.Evidence.Ruler {
		return nil, []analyze.Gap{{Source: "loki", Origin: "ruler", Key: "ruler-not-checked", Reason: "Loki ruler rules are not read"}}
	}
	unreadable := func(err error) []analyze.Gap {
		return []analyze.Gap{unreadGap("loki", "ruler", "ruler-unreadable", err)}
	}
	lc, err := c.lokiClient()
	if err != nil {
		return nil, unreadable(err)
	}
	rules, err := lc.Rules(ctx)
	if err != nil {
		return nil, unreadable(err)
	}
	rep.Evidence.RulerRules = len(rules)
	var qs []analyze.UsageQuery
	for _, r := range rules {
		qs = append(qs, analyze.UsageQuery{Source: "loki-ruler", Origin: fmt.Sprintf("%s/%s/%s (%s)", r.Namespace, r.Group, r.Name, r.Kind), Expr: r.Expr,
			Store: "loki-ruler", StoreURL: c.Loki.URL, Path: rulerPath(r.Namespace, r.Group, r.Name)})
	}
	return qs, nil
}

// grafanaEvidence reads every stored query from every configured Grafana.
func (c *Config) grafanaEvidence(ctx context.Context, rep *Report) ([]analyze.UsageQuery, []analyze.Gap) {
	if len(c.Evidence.Grafana) == 0 {
		return nil, []analyze.Gap{{Source: "grafana", Origin: "config", Key: "grafana-not-configured", Reason: "no Grafana is configured; dashboards, alerts and saved links elsewhere are unknown"}}
	}
	var qs []analyze.UsageQuery
	var gaps []analyze.Gap
	for _, g := range c.Evidence.Grafana {
		q, gp := c.readGrafana(ctx, g, rep)
		qs, gaps = append(qs, q...), append(gaps, gp...)
	}
	return qs, gaps
}

func (c *Config) readGrafana(ctx context.Context, g GrafanaConfig, rep *Report) ([]analyze.UsageQuery, []analyze.Gap) {
	unreadable := func(err error) []analyze.Gap {
		return []analyze.Gap{unreadGap("grafana", g.URL, "grafana-unreadable:"+grafanaHost(g.URL), err)}
	}
	gc, err := g.client()
	if err != nil {
		return nil, unreadable(err)
	}
	gc.ServiceLabel = c.Scope.LokiLabel
	res, err := gc.Read(ctx)
	if err != nil {
		return nil, unreadable(err)
	}
	want, gaps := c.analysedDatasources(g, res.LokiDatasources)
	var qs []analyze.UsageQuery
	for _, q := range res.Queries {
		if !slices.ContainsFunc(q.Datasources, func(d string) bool { return want.reads(q.Org, d) }) {
			continue // runs against a different Loki
		}
		rep.Evidence.GrafanaQueries++
		qs = append(qs, analyze.UsageQuery{Source: "grafana", Origin: fmt.Sprintf("%s org %d %s", g.URL, q.Org, q.Origin), Expr: q.Expr,
			Store: "grafana", StoreURL: g.URL, Org: q.Org, Path: q.Origin})
	}
	for _, n := range res.Notes {
		rep.Notes = append(rep.Notes, fmt.Sprintf("grafana %s org %d %s: %s", g.URL, n.Org, n.Origin, n.Reason))
	}
	for _, gp := range res.Gaps {
		if len(gp.Datasources) > 0 && !slices.ContainsFunc(gp.Datasources, func(d string) bool { return want.reads(gp.Org, d) }) {
			continue // about queries on a different Loki
		}
		gaps = append(gaps, analyze.Gap{Source: "grafana", Origin: fmt.Sprintf("org %d %s", gp.Org, gp.Origin), Key: grafanaGapKey(g.URL, gp), Reason: gp.Reason, Quiet: gp.Quiet, Outage: gp.Outage})
	}
	return qs, gaps
}

// grafanaGapKey names what a Grafana gap is about and where, so acknowledging it never accepts the same
// failure in another Grafana or org. A gap about one object (dashboard:uid/panel:3, shorturl:id) names
// that object, with its Grafana and org. A gap about a whole kind in one org (every alert rule, the
// dashboards) names the kind, the Grafana and the org. The two that are limits of the credentials or the
// API for a whole Grafana, organisations that cannot be listed and other users' query history, name the
// kind and the Grafana. A kind says one condition: what is acknowledged for good, such as other users'
// query history or a listed object that does not decode, never covers a request that failed.
func grafanaGapKey(grafanaURL string, g grafana.Gap) string {
	kind, _, object := strings.Cut(g.Origin, ":")
	kind, _, _ = strings.Cut(kind, "/")
	host := grafanaHost(grafanaURL)
	switch {
	case object:
		return fmt.Sprintf("grafana-%s:%s/org%d/%s", kind, host, g.Org, g.Origin)
	case kind == "orgs" || kind == "queryhistory":
		return "grafana-" + kind + ":" + host
	}
	return fmt.Sprintf("grafana-%s:%s/org%d", kind, host, g.Org)
}

// grafanaHost is a Grafana URL without its scheme and trailing slash, as gap keys name it.
func grafanaHost(url string) string {
	return strings.TrimRight(strings.TrimPrefix(strings.TrimPrefix(url, "https://"), "http://"), "/")
}

// analysedLoki is which Loki datasources read the analysed Loki. Datasource UIDs are unique only
// within a Grafana org, so a UID found in one org says nothing about the same UID in another.
type analysedLoki struct {
	listed map[string]bool           // datasources, and AnyLoki: in every org
	byOrg  map[int64]map[string]bool // found in an org's datasource list
}

// reads reports whether a query in org that runs against datasource uid reads the analysed Loki.
func (a analysedLoki) reads(org int64, uid string) bool { return a.listed[uid] || a.byOrg[org][uid] }

// analysedDatasources returns the Loki datasources whose queries read the analysed Loki: pointing at
// exactly loki.url, or listed in datasources. A Loki datasource that is neither, nor declared other,
// counts too, and is a gap until the config says which Loki it is: a forgotten entry must never hide
// readers. other_datasources names UIDs without an org, so it never outweighs a datasource whose URL
// is exactly loki.url, and a UID it names declares one datasource only: when the orgs that have it, at
// another URL than loki.url, have it at different URLs, which one is meant is unknown, and each counts.
func (c *Config) analysedDatasources(g GrafanaConfig, byOrg map[int64]map[string]string) (analysedLoki, []analyze.Gap) {
	a := analysedLoki{listed: map[string]bool{grafana.AnyLoki: true}, byOrg: map[int64]map[string]bool{}}
	for _, d := range g.Datasources {
		a.listed[d] = true
	}
	analysed := strings.TrimRight(c.Loki.URL, "/")
	otherURL, ambiguous := map[string]string{}, map[string]bool{}
	for _, dss := range byOrg {
		for uid, u := range dss {
			if u = strings.TrimRight(u, "/"); u == analysed || !slices.Contains(g.OtherDatasources, uid) {
				continue
			}
			if seen, ok := otherURL[uid]; ok && seen != u {
				ambiguous[uid] = true
			}
			otherURL[uid] = u
		}
	}
	var unmapped, unsure []string
	for org, dss := range byOrg {
		a.byOrg[org] = map[string]bool{}
		for uid, u := range dss {
			switch {
			case strings.TrimRight(u, "/") == analysed:
				a.byOrg[org][uid] = true
			case a.listed[uid]:
			case ambiguous[uid]:
				a.byOrg[org][uid] = true
				unsure = append(unsure, fmt.Sprintf("%s (org %d, %s)", uid, org, u))
			case slices.Contains(g.OtherDatasources, uid):
			default:
				a.byOrg[org][uid] = true
				unmapped = append(unmapped, fmt.Sprintf("%s (org %d, %s)", uid, org, u))
			}
		}
	}
	var why []string
	if len(unmapped) > 0 {
		sort.Strings(unmapped)
		why = append(why, "these Loki datasources are in neither datasources nor other_datasources, so their queries count as reading the analysed Loki: "+strings.Join(unmapped, ", "))
	}
	if len(unsure) > 0 {
		sort.Strings(unsure)
		why = append(why, "these other_datasources UIDs name datasources at different URLs in different orgs, so which one is meant is unknown and their queries count as reading the analysed Loki: "+strings.Join(unsure, ", "))
	}
	if len(why) == 0 {
		return a, nil
	}
	return a, []analyze.Gap{{Source: "grafana", Origin: g.URL, Key: "grafana-datasource-unmapped", Reason: strings.Join(why, "; ")}}
}

// topologyGaps checks every destination downstream of the enforcement point.
func (c *Config) topologyGaps(rep *Report) ([]analyze.Gap, error) {
	var d destinations
	var err error
	switch c.Runtime {
	case "vector":
		d, err = c.vectorDestinations()
	case "fluentbit":
		d, err = c.fluentBitDestinations()
	default:
		d, err = c.collectorDestinations()
	}
	if err != nil {
		return nil, err
	}
	return d.gaps(rep), nil
}

// destinations are what lines reach after the enforcement point, in one runtime.
type destinations struct {
	runtime    string            // the gap source
	sinks      map[string]string // sink ID -> how the lines get there
	configured map[string]Sink   // what the config says each sink is
	derived    []string          // components that turn the lines into another signal
	exempt     map[string]string // derived components the config accepts, with the reason
	derivedWhy string            // what a derived component does to the lines
	rewrites   []string          // components after the enforcement point that can change the lines
}

// gaps records every destination the evidence covers (the analysed Loki, a connected OpenSearch,
// an exemption) and returns a gap for every other one: removing lines there is unobserved.
func (d destinations) gaps(rep *Report) []analyze.Gap {
	var gaps []analyze.Gap
	for _, id := range slices.Sorted(maps.Keys(d.sinks)) {
		s, ok := d.configured[id]
		switch {
		case ok && s.Loki:
			rep.Evidence.Sinks = append(rep.Evidence.Sinks, id+": analysed Loki")
		case ok && s.OpenSearch != "":
			rep.Evidence.Sinks = append(rep.Evidence.Sinks, id+": opensearch "+s.OpenSearch)
		case ok:
			rep.Evidence.Sinks = append(rep.Evidence.Sinks, id+": exempt ("+s.Exempt+")")
		default:
			gaps = append(gaps, analyze.Gap{Source: d.runtime, Origin: d.sinks[id], Key: "sink:" + id,
				Reason: "removed lines would also vanish from " + id + ", which has no usage evidence"})
		}
	}
	for _, x := range d.derived {
		if why, ok := d.exempt[x]; ok {
			rep.Evidence.Sinks = append(rep.Evidence.Sinks, x+": derived signal exempt ("+why+")")
			continue
		}
		gaps = append(gaps, analyze.Gap{Source: d.runtime, Origin: x, Key: "derived:" + x, Reason: x + " " + d.derivedWhy})
	}
	for _, x := range d.rewrites {
		gaps = append(gaps, analyze.Gap{Source: d.runtime, Origin: x, Key: "rewrite:" + x,
			Reason: x + " runs after the enforcement point and can change the lines, so the stored lines the evidence describes may not be the lines the rules match; " +
				"move the enforcement point after it, or acknowledge if it never changes the text"})
	}
	return gaps
}

// readFiles reads the operator's pipeline configuration files, in order.
func readFiles(paths []string) ([][]byte, error) {
	var files [][]byte
	for _, p := range paths {
		b, err := os.ReadFile(p)
		if err != nil {
			return nil, err
		}
		files = append(files, b)
	}
	return files, nil
}

func (c *Config) collectorDestinations() (destinations, error) {
	files, err := readFiles(c.Collector.ConfigFiles)
	if err != nil {
		return destinations{}, err
	}
	tc, err := topology.Load(files...)
	if err != nil {
		return destinations{}, err
	}
	p, ok := tc.Pipelines[c.Collector.Pipeline]
	if !ok {
		return destinations{}, fmt.Errorf("collector pipeline %s not found", c.Collector.Pipeline)
	}
	after := -1
	if c.Collector.After != "" {
		if after = slices.Index(p.Processors, c.Collector.After); after < 0 {
			return destinations{}, fmt.Errorf("processor %s not in pipeline %s", c.Collector.After, c.Collector.Pipeline)
		}
	}
	reach, err := tc.Downstream(c.Collector.Pipeline, after)
	if err != nil {
		return destinations{}, err
	}
	rewrites, err := tc.Rewrites(c.Collector.Pipeline, after, c.Scope.OTelAttribute)
	if err != nil {
		return destinations{}, err
	}
	sinks := map[string]string{}
	for id, path := range reach.Exporters {
		sinks[id] = strings.Join(path, " > ")
	}
	return destinations{runtime: "collector", sinks: sinks, configured: c.Collector.Sinks, derived: reach.Derived, exempt: c.Collector.Derived,
		derivedWhy: "turns these logs into another signal; removing lines changes its output", rewrites: rewrites}, nil
}

func (c *Config) vectorDestinations() (destinations, error) {
	files, err := readFiles(c.Vector.ConfigFiles)
	if err != nil {
		return destinations{}, err
	}
	vc, err := topology.LoadVector(files...)
	if err != nil {
		return destinations{}, err
	}
	reach, derived, err := vc.VectorDownstream(c.Vector.After)
	if err != nil {
		return destinations{}, err
	}
	rewrites, err := vc.VectorRewrites(c.Vector.After)
	if err != nil {
		return destinations{}, err
	}
	sinks := map[string]string{}
	for id, path := range reach {
		sinks[id] = strings.Join(path, " > ")
	}
	return destinations{runtime: "vector", sinks: sinks, configured: c.Vector.Sinks, derived: derived, exempt: c.Vector.Derived,
		derivedWhy: "turns these logs into metrics; removing lines changes them", rewrites: rewrites}, nil
}

func (c *Config) fluentBitDestinations() (destinations, error) {
	files, err := readFiles(c.FluentBit.ConfigFiles)
	if err != nil {
		return destinations{}, err
	}
	fc, err := topology.LoadFluentBit(files...)
	if err != nil {
		return destinations{}, err
	}
	outs, derived, err := fc.FluentBitDownstream(c.FluentBit.Match, c.FluentBit.After)
	if err != nil {
		return destinations{}, err
	}
	rewrites, err := fc.FluentBitRewrites(c.FluentBit.Match, c.FluentBit.After)
	if err != nil {
		return destinations{}, err
	}
	sinks := map[string]string{}
	for id, plugin := range outs {
		sinks[id] = id + " (" + plugin + ")"
	}
	return destinations{runtime: "fluentbit", sinks: sinks, configured: c.FluentBit.Sinks, derived: derived, exempt: c.FluentBit.Derived,
		derivedWhy: "re-emits or counts these records after the enforcement point", rewrites: rewrites}, nil
}
