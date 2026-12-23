package app

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/Bisman-Singh/zeroreads/internal/analyze"
	"github.com/Bisman-Singh/zeroreads/internal/automaton"
	"github.com/Bisman-Singh/zeroreads/internal/emit"
	"github.com/Bisman-Singh/zeroreads/internal/logql"
	"github.com/Bisman-Singh/zeroreads/internal/rewrite"
	"github.com/Bisman-Singh/zeroreads/internal/source/loki"
	"github.com/Bisman-Singh/zeroreads/internal/templating"
	"github.com/Bisman-Singh/zeroreads/internal/usage"
)

// RulesFile is the set of rules an analysis decided to enforce.
type RulesFile struct {
	GeneratedAt  time.Time `json:"generated_at"`
	DrainVersion string    `json:"drain_version"`
	// DrainConfigHash covers the drain version, masking rules and seed templates the rules were made
	// under; verify invalidates every rule when it changes.
	DrainConfigHash string         `json:"drain_config_hash"`
	LokiLabel       string         `json:"loki_label"`
	Rules           []EnforcedRule `json:"rules"`
	// RewritesAppliedAt is when `zeroreads rewrite -apply` rewrote the stored queries. Executions of
	// an original query before it are history, not readers.
	RewritesAppliedAt time.Time `json:"rewrites_applied_at,omitzero"`
}

// EnforcedRule is one rule to enforce, with what it was decided on.
type EnforcedRule struct {
	emit.Rule
	Service            string  `json:"service"`
	Template           string  `json:"template"`
	RemovedBytesPerDay float64 `json:"removed_bytes_per_day"`
	// Rewrites are the stored queries that must be rewritten for a rollup to keep their numbers.
	Rewrites []analyze.Rewrite `json:"rewrites,omitempty"`
}

// WriteReport writes report.json, report.md and rules.json into dir.
func WriteReport(dir string, c *Config, rep *Report) error {
	if err := os.MkdirAll(dir, outputDir); err != nil {
		return err
	}
	if err := WriteJSON(filepath.Join(dir, "report.json"), rep, SharedFile); err != nil {
		return err
	}
	rf := RulesFile{GeneratedAt: rep.GeneratedAt, DrainVersion: rep.DrainVersion, DrainConfigHash: c.DrainConfigHash(), LokiLabel: c.Scope.LokiLabel}
	for _, r := range rep.Recommendations {
		if r.Action == "none" {
			continue
		}
		rf.Rules = append(rf.Rules, EnforcedRule{
			Rule: emit.Rule{ID: r.ID, ScopeAttr: c.Scope.OTelAttribute, ScopeValue: r.Candidate.Service, Language: r.Candidate.Language,
				Field: r.Candidate.Field, Action: r.Action, Keep: r.Keep},
			Service: r.Candidate.Service, Template: r.Candidate.Template, RemovedBytesPerDay: r.RemovedBytesPerDay, Rewrites: r.Rewrites,
		})
	}
	if err := WriteJSON(filepath.Join(dir, "rules.json"), rf, SharedFile); err != nil {
		return err
	}
	return WriteFile(filepath.Join(dir, "report.md"), []byte(Markdown(rep)), SharedFile)
}

// SaveRules writes rules.json.
func SaveRules(path string, rf *RulesFile) error { return WriteJSON(path, rf, SharedFile) }

// LoadRules reads rules.json and refuses anything analyze would not have written: unknown fields,
// trailing data, a rule no emitter can write safely, a rule whose ID does not match its service,
// field and language (a hand-edited rule would otherwise keep the verdict of another), or a rewrite
// that does not parse.
func LoadRules(path string) (*RulesFile, error) {
	if path == "" {
		return nil, errors.New("-rules is missing; give it the rules.json that analyze wrote")
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	var rf RulesFile
	if err := dec.Decode(&rf); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if dec.More() {
		return nil, fmt.Errorf("%s: data after the rules", path)
	}
	if err := rf.validate(); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return &rf, nil
}

func (rf *RulesFile) validate() error {
	if rf.DrainVersion == "" || rf.DrainConfigHash == "" {
		return fmt.Errorf("no drain version or configuration hash: not a rules file written by analyze")
	}
	if !labelName.MatchString(rf.LokiLabel) {
		return fmt.Errorf("loki_label %q is not a label name", rf.LokiLabel)
	}
	if err := emit.CheckRules(rf.emitRules()); err != nil {
		return err
	}
	for _, r := range rf.Rules {
		if r.Service != r.ScopeValue {
			return fmt.Errorf("rule %s: service %q and scope value %q differ", r.ID, r.Service, r.ScopeValue)
		}
		if id := (analyze.Candidate{Service: r.Service, Field: r.Field, Language: r.Language}).ID(); id != r.ID {
			return fmt.Errorf("rule %s: its service, field and language belong to rule %s; re-run analyze instead of editing rules", r.ID, id)
		}
		if len(r.Rewrites) > 0 && r.Action != "rollup" {
			return fmt.Errorf("rule %s: only a rollup carries rewrites", r.ID)
		}
		for _, rw := range r.Rewrites {
			switch rw.Store {
			case "", "grafana", "loki-ruler":
			default:
				return fmt.Errorf("rule %s: unknown rewrite store %q", r.ID, rw.Store)
			}
			if _, err := logql.Parse(rw.New); err != nil {
				return fmt.Errorf("rule %s: rewritten query does not parse: %w", r.ID, err)
			}
		}
	}
	return nil
}

// emitRules are the rules as the emitters take them.
func (rf *RulesFile) emitRules() []emit.Rule {
	out := make([]emit.Rule, len(rf.Rules))
	for i, r := range rf.Rules {
		out[i] = r.Rule
	}
	return out
}

func humanBytes(b float64) string {
	units := []string{"B", "KB", "MB", "GB", "TB"}
	i := 0
	for b >= 1000 && i < len(units)-1 {
		b /= 1000
		i++
	}
	return fmt.Sprintf("%.1f %s", b, units[i])
}

// Markdown renders the report for people.
func Markdown(rep *Report) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# zeroreads report\n\nGenerated %s. Discovery window %s, evidence window %s, drain %s.\n\n",
		rep.GeneratedAt.Format(time.RFC3339), windowText(rep.Window), windowText(rep.EvidenceWindow), rep.DrainVersion)
	b.WriteString(headline(rep))
	for _, n := range rep.NoLines {
		fmt.Fprintf(&b, "- %s\n", Code(n))
	}
	if rep.LabelHint != "" {
		fmt.Fprintf(&b, "- %s\n", Code(rep.LabelHint))
	}
	if len(rep.NoLines) > 0 || rep.LabelHint != "" {
		b.WriteString("\n")
	}
	b.WriteString("## Evidence\n\n")
	oldest := "none"
	if t := rep.Evidence.QueryLogOldest; !t.IsZero() {
		oldest = t.Format(time.RFC3339)
	}
	fmt.Fprintf(&b, "- Query log: %s; %d distinct queries from %d lines, oldest %s\n", Code(rep.Evidence.QueryLogLive), rep.Evidence.QueryLogQueries, rep.Evidence.QueryLogLines, oldest)
	fmt.Fprintf(&b, "- Loki ruler: %d rules\n- Grafana: %d stored queries against this Loki\n", rep.Evidence.RulerRules, rep.Evidence.GrafanaQueries)
	if rep.Evidence.OpenSearchAuditLines > 0 || rep.Evidence.OpenSearchUses > 0 {
		fmt.Fprintf(&b, "- OpenSearch: %d audit entries read, %d requests and stored queries that may read documents\n", rep.Evidence.OpenSearchAuditLines, rep.Evidence.OpenSearchUses)
	}
	for _, s := range rep.Evidence.Sinks {
		fmt.Fprintf(&b, "- Sink %s\n", Code(s))
	}
	if len(rep.Gaps) > 0 {
		b.WriteString("\n## Evidence gaps\n\n")
		if slices.ContainsFunc(rep.Gaps, func(g analyze.Gap) bool { return !g.Acknowledged }) {
			b.WriteString("Each blocks every rule until fixed or acknowledged in `policy.acknowledge`.\n\n")
		} else {
			b.WriteString("All are acknowledged in `policy.acknowledge`, so they block no rule.\n\n")
		}
		for _, g := range rep.Gaps {
			mark := ""
			if g.Acknowledged {
				mark = ", acknowledged"
			}
			fmt.Fprintf(&b, "- %s%s (%s %s): %s\n", Code(g.Key), mark, g.Source, Code(g.Origin), Code(g.Reason))
		}
	}
	markdownReaders(&b, rep.Readers)
	b.WriteString("\n## Rules\n\n")
	for _, r := range rep.Recommendations {
		markdownRule(&b, r)
	}
	if len(rep.Skipped) > 0 {
		b.WriteString("## Templates without a rule\n\n")
		for _, s := range rep.Skipped {
			fmt.Fprintf(&b, "- %s %s: %s\n", Code(s.Service), Code(s.Template), Code(s.Reason))
		}
	}
	for _, n := range rep.Notes {
		fmt.Fprintf(&b, "\nNote: %s\n", Code(n))
	}
	return b.String()
}

// markdownReaders is the report's count of exact and assumed readers.
func markdownReaders(b *strings.Builder, s ReaderSummary) {
	if s.Readers == 0 {
		return
	}
	fmt.Fprintf(b, "\n## Readers\n\n%d readers across all rules. %d read the rule's lines exactly (each shows a line it reads). %d are assumed to read more than they may, because part of the query is not modelled; each of those can block a rule that is in fact safe:\n\n",
		s.Readers, s.Exact, s.Readers-s.Exact)
	for _, a := range s.Assumptions {
		fmt.Fprintf(b, "- %s: %d\n", a.Kind, a.Readers)
	}
}

// markdownRule is one rule's section of the report.
func markdownRule(b *strings.Builder, r analyze.Recommendation) {
	fmt.Fprintf(b, "### %s %s (%s)\n\n", r.ID, Code(r.Candidate.Template), Code(r.Candidate.Service))
	fmt.Fprintf(b, "- Action: **%s**", r.Action)
	if r.Action == "sample" {
		fmt.Fprintf(b, " (keep %d%%)", r.Keep)
	}
	fmt.Fprintf(b, "\n- Language: %s\n- Volume: %.0f lines, %s over %s\n", Code(r.Candidate.Language), r.Candidate.Lines, humanBytes(r.Candidate.Bytes), shortDuration(r.Candidate.Window))
	if r.RemovedBytesPerDay > 0 {
		bound := ""
		if r.UpperBound {
			bound = " at most, since one line per interval is kept"
		}
		fmt.Fprintf(b, "- Removes %s/day%s\n", humanBytes(r.RemovedBytesPerDay), bound)
	}
	if r.Action != "none" && r.Dated != "" {
		fmt.Fprintf(b, "- Fixed date: %s. %s\n", Code(r.Dated), datedConsequence(len(r.Rewrites) > 0))
	}
	for _, bl := range r.Blockers {
		fmt.Fprintf(b, "- Blocked: %s\n", Code(bl))
	}
	if len(r.Rewrites) > 0 {
		b.WriteString("- Rewrites (apply with `zeroreads rewrite -apply` before or with enforcing; each returns the same numbers before, during and after the switch):\n")
		for _, rw := range r.Rewrites {
			fmt.Fprintf(b, "  - %s %s\n    - from %s\n    - to %s\n", rw.Source, Code(rw.Origin), Code(rw.Old), Code(rw.New))
		}
	}
	for _, rd := range r.Readers {
		kind := "reads"
		if rd.Counting {
			kind = "counts"
		}
		fmt.Fprintf(b, "  - %s %s: %s", rd.Source, Code(rd.Origin), Code(rd.Expr))
		if rd.Witness != "" {
			fmt.Fprintf(b, " %s e.g. %s", kind, Code(rd.Witness))
		}
		if len(rd.Widened) > 0 {
			fmt.Fprintf(b, " (assumed: %s)", Code(strings.Join(rd.Widened, "; ")))
		}
		b.WriteString("\n")
	}
	b.WriteString("\n")
}

// EmitCollector writes the collector configuration for the rules in the given mode.
func EmitCollector(c *Config, rf *RulesFile, mode emit.Mode) ([]byte, error) {
	files, err := readFiles(c.Collector.ConfigFiles)
	if err != nil {
		return nil, err
	}
	rules := rf.emitRules()
	return emit.Collector(files, emit.Target{Pipeline: c.Collector.Pipeline, After: c.Collector.After,
		MeasureExporters: c.Collector.MeasureExporters, AggregateExporters: c.Collector.AggregateExporters, ArchiveExporters: c.Collector.ArchiveExporters,
		DedupeInterval: c.Collector.DedupeInterval, SeverityKeys: c.Collector.SeverityKeys}, rules, mode)
}

// Violation is why an enforced rule is no longer safe.
type Violation struct {
	RuleID  string   `json:"rule_id"`
	Reasons []string `json:"reasons"`
}

// VerifyResult is the outcome of re-checking enforced rules against fresh evidence.
type VerifyResult struct {
	CheckedAt  time.Time   `json:"checked_at"`
	Violations []Violation `json:"violations"`
	// GapsOnly means that evidence gaps alone fail every rule: no reader was found.
	GapsOnly bool `json:"gaps_only,omitempty"`
	// Keep is the rules file with every violating rule removed: enforce it to revert.
	Keep *RulesFile `json:"keep"`
	// KeepIDs names Keep's rules in a result shown without log lines and query text, which leaves
	// Keep out.
	KeepIDs []string `json:"keep_ids,omitempty"`
	// Drift is, per rule, the template traffic the rule no longer covers. It never fails verify.
	Drift []RuleDrift `json:"drift,omitempty"`
	// DeployedMode and DeployedDiffs compare the deployed pipeline config with the emitted one. A
	// difference fails the check and is no violation: it proves no rule unsafe, and emitting again
	// settles it. DeployedMode is empty when the config is equally far from both modes.
	DeployedMode  string   `json:"deployed_mode,omitempty"`
	DeployedDiffs []string `json:"deployed_diffs,omitempty"`
	// Unchecked is why some evidence could not be looked at: a source, or a part of one, that did not
	// answer. It proves no rule unsafe, so it fails the check without adding a violation; reverting on
	// it would send every removed line back.
	Unchecked []string `json:"unchecked,omitempty"`
	// DriftUnmeasured is why drift was asked for and could not be measured. Every rule's readers were
	// still checked, so it fails the check without adding a violation or naming any rule unchecked.
	DriftUnmeasured string `json:"drift_unmeasured,omitempty"`
	// Dated names the checked rules that hold a fixed date and that emit leaves out by default, so they
	// may not be deployed.
	Dated []string `json:"dated,omitempty"`
	// TextHidden says that log lines and query text were left out of the reasons and drift.
	TextHidden bool `json:"text_hidden,omitempty"`
}

// Shown is the result as verify prints it and writes it with -json. Unless show is set, Keep is left
// out and KeepIDs names its rules, and drift names no template: a rule's template, language and
// rewrites are log lines and query text. -o FILE still writes Keep whole, as the file to deploy.
func (res *VerifyResult) Shown(show bool) *VerifyResult {
	if show {
		return res
	}
	shown := *res
	if res.Keep != nil {
		shown.Keep, shown.KeepIDs = nil, make([]string, 0, len(res.Keep.Rules))
		for _, r := range res.Keep.Rules {
			shown.KeepIDs = append(shown.KeepIDs, r.ID)
		}
		shown.TextHidden = shown.TextHidden || len(res.Keep.Rules) > 0
	}
	shown.Drift = slices.Clone(res.Drift)
	for i := range shown.Drift {
		if shown.Drift[i].Template != "" {
			shown.Drift[i].Template, shown.TextHidden = "", true
		}
	}
	return &shown
}

// VerifyOptions adds optional checks to Verify.
type VerifyOptions struct {
	Drift    bool   // measure per-rule template drift
	Deployed []byte // the pipeline config actually deployed; nil skips the comparison
}

// Verify re-reads every evidence source, the topology and the drain version, and reports enforced
// rules that are no longer safe.
func Verify(ctx context.Context, c *Config, rf *RulesFile, now time.Time, opt VerifyOptions) (*VerifyResult, error) {
	if err := c.checkScope(rf, c.Runtime); err != nil {
		return nil, err
	}
	start := time.Now()
	decisions, cancel := c.decisions(ctx, start)
	defer cancel()
	reading, stop := context.WithDeadline(ctx, start.Add(c.readingTime()))
	defer stop()
	ev := &evaluation{ctx: decisions}
	rep := &Report{}
	queries, scoped, gaps := c.evidence(reading, now, rf.services(), rep)
	cutShort := reading.Err() != nil
	topoGaps, err := c.topologyGaps(rep)
	if err != nil {
		return nil, err
	}
	res := &VerifyResult{CheckedAt: now.UTC(), Dated: rf.leftOut(),
		Keep: &RulesFile{GeneratedAt: rf.GeneratedAt, DrainVersion: rf.DrainVersion, DrainConfigHash: rf.DrainConfigHash, LokiLabel: rf.LokiLabel,
			RewritesAppliedAt: rf.RewritesAppliedAt}}
	var outages, missing []analyze.Gap
	for _, g := range append(gaps, topoGaps...) {
		if g.Outage {
			outages = append(outages, g)
		} else {
			missing = append(missing, g)
		}
	}
	text := &disclosure{show: c.Output.ShowText}
	res.Unchecked = c.unread(cutShort, rep.partRead, c.unacknowledged(outages, text))
	forEveryRule := c.unacknowledged(missing, text)
	gapCount, gapsOnly := len(forEveryRule), true
	forEveryRule = append(forEveryRule, c.drainChanges(rf)...)
	forEveryRule = append(forEveryRule, c.scopeChanges(rf, c.Runtime)...)
	if opt.Deployed != nil {
		if res.DeployedMode, res.DeployedDiffs, err = DeployedDiff(c, rf, opt.Deployed); err != nil {
			return nil, err
		}
	}
	languages := make(map[string]string, len(rf.Rules))
	for _, r := range rf.Rules {
		languages[r.ID] = r.Language
	}
	errorLike, err := c.errorLike()
	if err != nil {
		return nil, err
	}
	readers, err := rf.readersOfRules(queries, scoped, languages, text, ev)
	if err != nil {
		return nil, err
	}
	for i, r := range rf.Rules {
		reasons := readers[i]
		// The error pattern in force now decides, whatever pattern the rule was analysed under.
		why, err := errorLikeRule(r, errorLike, text)
		if err != nil {
			return nil, err
		}
		if why != "" {
			reasons = append(reasons, why)
		}
		gapsOnly = gapsOnly && len(reasons) == 0
		reasons = append(append([]string(nil), forEveryRule...), reasons...)
		if len(reasons) > 0 {
			sort.Strings(reasons)
			res.Violations = append(res.Violations, Violation{RuleID: r.ID, Reasons: reasons})
			continue
		}
		res.Keep.Rules = append(res.Keep.Rules, r)
	}
	if opt.Drift {
		// Drift never fails a rule, so it only gets the time the decisions leave: a slow or unreachable
		// Loki must not hide the readers found, nor keep the run past its deadline.
		if res.Drift, err = c.Drift(decisions, rf, now); err != nil {
			res.DriftUnmeasured = text.err(err)
			if decisions.Err() != nil {
				res.DriftUnmeasured = fmt.Sprintf("evaluation.deadline of %s ran out before the drift of all %d rules was measured; set a longer deadline, or run verify with -drift=false", c.deadline(), len(rf.Rules))
			}
		}
		text.drift(res.Drift)
	}
	if err := ctx.Err(); err != nil {
		return nil, err // stopped: what was not decided proves nothing either way
	}
	if len(ev.undecided) > 0 {
		res.Unchecked = append(res.Unchecked, ev.report(c.deadline(), text))
	}
	res.GapsOnly = gapsOnly && gapCount > 0 && len(forEveryRule) == gapCount && len(rf.Rules) > 0 && len(res.Unchecked) == 0
	res.TextHidden = text.hidden
	return res, nil
}

// unread is what could not be checked, never nothing when the deadline cut the reading short or Loki left
// lines out: what was left can hold a reader, whatever policy.acknowledge accepts.
func (c *Config) unread(cutShort bool, part *loki.LeftOutError, unchecked []string) []string {
	switch {
	case len(unchecked) > 0:
	case cutShort:
		return []string{fmt.Sprintf("evaluation.deadline of %s ended the reading of the evidence before it was complete, and policy.acknowledge does not cover a read that was cut short: "+
			"set a longer deadline, below the time limit of the job that runs this, or shorten evidence.window, which then says less", c.deadline())}
	case part != nil:
		return []string{"the query log was read in part, and policy.acknowledge does not cover that: " + part.Error()}
	}
	return unchecked
}

// errorPattern is policy.error_pattern, or the default when it is unset.
func (c *Config) errorPattern() string {
	return cmp.Or(c.Policy.ErrorPattern, analyze.DefaultErrorPattern)
}

// errorLike is the error pattern in force, compiled.
func (c *Config) errorLike() (*automaton.Pattern, error) {
	p, err := automaton.Compile(c.errorPattern())
	if err != nil {
		return nil, fmt.Errorf("policy.error_pattern: %w", err)
	}
	return p, nil
}

// evaluation decides verify's queries against its rules until the evaluation deadline.
type evaluation struct {
	ctx       context.Context
	verdicts  usage.Memo
	undecided []parsedQuery // queries not decided against every rule, in the order first met
}

// miss records that p was not decided against some rule.
func (ev *evaluation) miss(p parsedQuery) {
	if !slices.ContainsFunc(ev.undecided, func(u parsedQuery) bool {
		return u.Source == p.Source && u.Origin == p.Origin && u.Expr == p.Expr
	}) {
		ev.undecided = append(ev.undecided, p)
	}
}

// listedUndecided is how many undecided queries verify names; the rest are counted.
const listedUndecided = 10

// report names the queries the deadline left undecided. None of them is proven to read a rule, so
// they fail the check without failing a rule.
func (ev *evaluation) report(deadline time.Duration, text *disclosure) string {
	var names []string
	for _, p := range ev.undecided[:min(len(ev.undecided), listedUndecided)] {
		names = append(names, text.query(p.Source, p.Origin, p.Expr))
	}
	if more := len(ev.undecided) - len(names); more > 0 {
		names = append(names, fmt.Sprintf("and %d more", more))
	}
	return fmt.Sprintf("evaluation.deadline of %s ran out before %d queries were decided against every rule, so whether they read them is unknown: %s",
		deadline, len(ev.undecided), strings.Join(names, "; "))
}

// errorLikeRule is why rule r's lines can be error-like, or "" when none can.
func errorLikeRule(r EnforcedRule, errorLike *automaton.Pattern, text *disclosure) (string, error) {
	lang, err := automaton.Compile(r.Language)
	if err != nil {
		return "", fmt.Errorf("rule %s: %w", r.ID, err)
	}
	return text.errorLike(analyze.ErrorLikeExample(lang, errorLike)), nil
}

// services are the rules' services, in first-seen order.
func (rf *RulesFile) services() []string {
	var out []string
	for _, r := range rf.Rules {
		if !slices.Contains(out, r.Service) {
			out = append(out, r.Service)
		}
	}
	return out
}

// unacknowledged is every gap the policy does not accept, as a reason that fails every rule.
func (c *Config) unacknowledged(gaps []analyze.Gap, text *disclosure) []string {
	var out []string
	for _, g := range gaps {
		if !slices.Contains(c.Policy.Acknowledge, g.Key) {
			out = append(out, fmt.Sprintf("evidence gap %q: %s", g.Key, text.gap(g)))
		}
	}
	return out
}

// drainChanges are the reasons templates made for the rules may no longer match: another drain
// version, or other masking rules or seed templates.
func (c *Config) drainChanges(rf *RulesFile) []string {
	var out []string
	switch v, err := templating.DrainVersion(); {
	case err != nil:
		out = append(out, "this binary cannot tell which drain it embeds ("+err.Error()+"), so the rules' templates cannot be trusted")
	case v != rf.DrainVersion:
		out = append(out, fmt.Sprintf("rules were made with drain %s, this binary embeds %s", rf.DrainVersion, v))
	}
	if c.DrainConfigHash() != rf.DrainConfigHash {
		out = append(out, "the drain version, masking rules or seed templates changed since the rules were made; re-analyse")
	}
	return out
}

// parsedQuery is a usage query parsed once; err is set when it does not parse.
type parsedQuery struct {
	analyze.UsageQuery
	query *logql.Query
	err   error
}

func parseQueries(queries []analyze.UsageQuery) []parsedQuery {
	out := make([]parsedQuery, len(queries))
	for i, q := range queries {
		out[i].UsageQuery = q
		out[i].query, out[i].err = logql.Parse(q.Expr)
	}
	return out
}

// readersOfRules is why each rule is no longer safe, in the order of the rules. The query log can hold
// thousands of queries, so the stored ones are decided for every rule first: a deadline must not hide the
// reader a dashboard shows.
func (rf *RulesFile) readersOfRules(queries []analyze.UsageQuery, scoped []analyze.ScopedReader, languages map[string]string, text *disclosure, ev *evaluation) ([][]string, error) {
	var stored, logged []analyze.UsageQuery
	for _, q := range queries {
		if q.Source == queryLogSource {
			logged = append(logged, q)
		} else {
			stored = append(stored, q)
		}
	}
	readers := make([][]string, len(rf.Rules))
	for _, parsed := range [][]parsedQuery{parseQueries(stored), parseQueries(logged)} {
		for i, r := range rf.Rules {
			found, err := rf.readersOf(r, parsed, scoped, languages, text, ev)
			if err != nil {
				return nil, err
			}
			readers[i] = append(readers[i], found...)
		}
		scoped = nil // counted once
	}
	return readers, nil
}

// readersOf is why rule r is no longer safe to enforce: every query that reads its lines (a query
// that does not parse reads everything), every query that would count or show its rollup records,
// and every other store's reader of its service.
func (rf *RulesFile) readersOf(r EnforcedRule, queries []parsedQuery, scoped []analyze.ScopedReader, languages map[string]string, text *disclosure, ev *evaluation) ([]string, error) {
	lang, err := automaton.Compile(r.Language)
	if err != nil {
		return nil, fmt.Errorf("rule %s: %w", r.ID, err)
	}
	ur := usage.Rule{ID: r.ID, Scope: map[string]string{rf.LokiLabel: r.Service}, Language: lang, Structured: r.Field != ""}
	replaced := map[string]bool{} // original queries this rule's rewrites replaced
	for _, rw := range r.Rewrites {
		replaced[logql.Canonical(rw.Old)] = true
	}
	var reasons []string
	for _, p := range queries {
		if p.err != nil {
			reasons = append(reasons, fmt.Sprintf("%s %s does not parse; treated as reading every line", p.Source, p.Origin))
			continue
		}
		// An original query executed only before its rewrite was applied is history.
		if p.Source == queryLogSource && replaced[logql.Canonical(p.Expr)] && !rf.RewritesAppliedAt.IsZero() && p.Last.Before(rf.RewritesAppliedAt) {
			continue
		}
		if why, ok := readsRule(p, r, ur, languages, text, ev); ok {
			reasons = append(reasons, why)
		}
	}
	for _, sr := range scoped {
		if sr.Service == r.Service {
			reasons = append(reasons, fmt.Sprintf("%s %s may read these lines: %s", sr.Source, sr.Origin, sr.Reason))
		}
	}
	return reasons, nil
}

// readsRule reports whether a parsed query reads rule r's lines or, for a rollup, its records; a
// rollup's own compensated raw-line term is not a reader. A query the deadline leaves undecided is
// recorded in ev and is not a reader: nothing shows it reads the lines.
func readsRule(p parsedQuery, r EnforcedRule, ur usage.Rule, languages map[string]string, text *disclosure, ev *evaluation) (string, bool) {
	for _, sel := range p.query.Selections {
		if ev.ctx.Err() != nil {
			ev.miss(p)
			return "", false
		}
		if r.Action == "rollup" && rewrite.Compensated(p.query, sel, r.ID, languages) {
			continue
		}
		if r.Action == "rollup" && rewrite.ReadsRollups(sel, r.ID, ur.Scope) {
			return text.rollupReason(p.Source, p.Origin, p.Expr), true
		}
		v := ev.verdicts.Evaluate(ev.ctx, sel, ur)
		if v.Stopped {
			ev.miss(p)
			return "", false
		}
		if v.Used {
			return text.readerReason(p.Source, p.Origin, p.Expr, v.Witness, v.Widened), true
		}
	}
	return "", false
}

// EmitPolicies writes the rules as Telemetry Policies, each verified against policy-go; rules the
// format cannot express, or that the engine would apply differently, are returned with reasons.
func EmitPolicies(rf *RulesFile, scratch string) ([]byte, []emit.PolicySkip, error) {
	rules := rf.emitRules()
	return emit.Policies(rules, scratch)
}

// EmitVector writes the Vector configuration for the rules in the given mode.
func EmitVector(c *Config, rf *RulesFile, mode emit.Mode) ([]byte, error) {
	files, err := readFiles(c.Vector.ConfigFiles)
	if err != nil {
		return nil, err
	}
	rules := rf.emitRules()
	v := c.Vector
	return emit.Vector(files, emit.VectorTarget{After: v.After, ScopePath: v.ScopePath, TextPath: v.TextPath, FieldPaths: v.FieldPaths,
		GroupBy: v.GroupBy, MeasureSink: v.MeasureSink, DedupeMS: v.DedupeMS, SeverityPaths: v.SeverityPaths, ArchiveSinks: v.ArchiveSinks}, rules, mode)
}

// EmitFluentBit writes the Fluent Bit YAML configuration for the rules in the given mode.
func EmitFluentBit(c *Config, rf *RulesFile, mode emit.Mode) ([]byte, error) {
	files, err := readFiles(c.FluentBit.ConfigFiles)
	if err != nil {
		return nil, err
	}
	rules := rf.emitRules()
	f := c.FluentBit
	return emit.FluentBit(files, emit.FluentBitTarget{Match: f.Match, After: f.After, ScopeKey: f.ScopeKey, TextKey: f.TextKey,
		FieldKeys: f.FieldKeys, MetricsTag: f.MetricsTag, SeverityKeys: f.SeverityKeys, ArchiveOutputs: f.ArchiveOutputs}, rules, mode)
}

// StepSummary is the verify result as Markdown for a GitHub job's step summary; every reason is a code
// span, so a query or origin cannot add headings, links, comments or HTML to the page.
func StepSummary(res *VerifyResult, total int) string {
	var b strings.Builder
	b.WriteString("### zeroreads verify\n\n")
	rules := res.RulesChecked(total)
	switch {
	case len(res.Violations) > 0:
		fmt.Fprintf(&b, "%d of %s are no longer safe.\n\n", len(res.Violations), rules)
	case len(res.Unchecked) > 0:
		fmt.Fprintf(&b, "Could not check the %s. Nothing is reverted, since none is proven unsafe, but a reader in the evidence that could not be read stays unknown until it can be.\n\n", rules)
	case res.DriftUnmeasured != "":
		fmt.Fprintf(&b, "The readers of all %s were checked and none is unsafe, but drift could not be measured.\n\n", rules)
	case len(res.DeployedDiffs) > 0:
		fmt.Fprintf(&b, "None of the %s is unsafe, so none has to be reverted.\n", rules)
	default:
		fmt.Fprintf(&b, "All %s are still safe.\n", rules)
	}
	if note := res.DatedNote(); note != "" {
		fmt.Fprintf(&b, "\nNote: %s.\n\n", note)
	}
	for _, v := range res.Violations {
		fmt.Fprintf(&b, "- %s\n", Code(v.RuleID))
		for _, r := range v.Reasons {
			fmt.Fprintf(&b, "  - %s\n", Code(r))
		}
	}
	if len(res.DeployedDiffs) > 0 {
		fmt.Fprintf(&b, "\nThe %s:\n\n", res.DeployedNote())
		for _, d := range res.DeployedDiffs {
			fmt.Fprintf(&b, "- %s\n", Code(d))
		}
		fmt.Fprintf(&b, "\n%s.\n", strings.ToUpper(res.DeployedRemedy()[:1])+res.DeployedRemedy()[1:])
	}
	if len(res.Violations) > 0 {
		b.WriteString(revertSummary(res.Keep))
	}
	if len(res.Unchecked) > 0 {
		switch {
		case len(res.Violations) > 0:
			b.WriteString("\nThe other rules could not be fully checked:\n\n")
		case len(res.DeployedDiffs) > 0:
			b.WriteString("\nWhat could not be checked:\n\n")
		}
		for _, u := range res.Unchecked {
			fmt.Fprintf(&b, "- %s\n", Code(u))
		}
	}
	if res.DriftUnmeasured != "" {
		if len(res.Violations)+len(res.Unchecked)+len(res.DeployedDiffs) > 0 {
			b.WriteString("\nDrift could not be measured:\n\n")
		}
		fmt.Fprintf(&b, "- %s\n", Code(res.DriftUnmeasured))
	}
	if res.TextHidden {
		fmt.Fprintf(&b, "\nNote: %s.\n", HiddenTextNote)
	}
	return b.String()
}
