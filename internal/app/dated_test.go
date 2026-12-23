package app

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Bisman-Singh/zeroreads/internal/analyze"
	"github.com/Bisman-Singh/zeroreads/internal/emit"
	"github.com/Bisman-Singh/zeroreads/internal/pricing"
)

var madeAt = time.Date(2026, 12, 22, 8, 30, 0, 0, time.UTC)

const (
	datedLanguage   = `\Alevel=info ts=2026-12-22T08:14:[0-9]{2}\.[0-9]{4,6}Z caller=engine\.go:274 msg=done\z`
	undatedLanguage = `\Aorder placed id=\d+\z`
)

func acting(service, language string, perDay float64) analyze.Recommendation {
	c := analyze.Candidate{Service: service, Template: "t", Language: language, Lines: 1000, Window: 24 * time.Hour}
	return analyze.Recommendation{ID: c.ID(), Candidate: c, Action: "drop", RemovedBytesPerDay: perDay}
}

// A rule whose language holds the sampled date stops matching once that date has passed, so the
// report marks it and its volume is left out of the daily and monthly figures.
func TestDatedRulesAreLeftOutOfTheTotals(t *testing.T) {
	rep := &Report{GeneratedAt: madeAt, Pricing: pricing.Price{PerGB: 1, Currency: "USD"},
		Recommendations: []analyze.Recommendation{acting("loki", datedLanguage, 4e9), acting("a", undatedLanguage, 1e9)}}
	rep.total(madeAt)
	if rep.RemovedPerDay != 1e9 || rep.DatedPerDay != 4e9 {
		t.Fatalf("removed %g/day, dated %g/day", rep.RemovedPerDay, rep.DatedPerDay)
	}
	if want := rep.Pricing.Monthly(1e9, 1000); rep.MonthlyCost != want {
		t.Fatalf("monthly %g, want %g for the undated rule alone", rep.MonthlyCost, want)
	}
	if rep.Recommendations[0].Dated != "2026-12-22" || rep.Recommendations[1].Dated != "" {
		t.Fatalf("dated %q and %q", rep.Recommendations[0].Dated, rep.Recommendations[1].Dated)
	}
	md := Markdown(rep)
	for _, w := range []string{
		"2 rules decided, 2 act. Removes 1.0 GB/day, about 30.",
		"Left out of these figures: 4.0 GB/day removed by 1 acting rule with a fixed date. Such a rule matches only lines of that date and stops matching once it has passed.",
		"- Fixed date: `2026-12-22`. The rule matches only lines of that date",
		"emit leaves it out unless run with -include-dated",
	} {
		if !strings.Contains(md, w) {
			t.Errorf("report.md lacks %q:\n%s", w, md)
		}
	}
	b, err := json.Marshal(rep)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `"Dated":"2026-12-22"`) || !strings.Contains(string(b), `"dated_bytes_per_day":4000000000`) {
		t.Fatalf("report.json does not mark the dated rule: %s", b)
	}
}

// emit leaves dated rules out unless asked, except a rule with rewrites, whose rewritten queries count
// its rollup records; verify accepts a deployed configuration emitted either way.
func TestEmitLeavesOutDatedRules(t *testing.T) {
	rf := oneRule()
	rf.GeneratedAt = madeAt
	dated := func(service, action string) EnforcedRule {
		id := analyze.Candidate{Service: service, Language: datedLanguage}.ID()
		return EnforcedRule{Rule: emit.Rule{ID: id, ScopeAttr: "service.name", ScopeValue: service, Language: datedLanguage, Action: action},
			Service: service, Template: "level=info ts=<*> caller=engine.go:274 msg=done"}
	}
	rollup := dated("b", "rollup")
	rollup.Rewrites = []analyze.Rewrite{{Store: "grafana", Old: `count_over_time({service_name="b"}[5m])`, New: `count_over_time({service_name="b"}[5m])`}}
	rf.Rules = append(rf.Rules, dated("loki", "dedupe"), rollup)
	undated, notes := rf.WithoutDated()
	if len(undated.Rules) != 2 || undated.Rules[0].ID != rf.Rules[0].ID || undated.Rules[1].ID != rollup.ID || len(rf.Rules) != 3 {
		t.Fatalf("kept %+v", undated.Rules)
	}
	if len(notes) != 2 || !strings.Contains(notes[0], rf.Rules[1].ID+" is left out: its language holds the fixed date 2026-12-22") ||
		!strings.Contains(notes[0], "-include-dated") || !strings.Contains(notes[1], "emitted anyway") {
		t.Fatalf("notes %q", notes)
	}

	d := t.TempDir()
	col := filepath.Join(d, "collector.yaml")
	if err := os.WriteFile(col, []byte("receivers: {otlp: {}}\nexporters: {otlp_http/loki: {}, debug/metrics: {}}\n"+
		"service: {pipelines: {logs: {receivers: [otlp], exporters: [otlp_http/loki]}}}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	c := &Config{Runtime: "collector", Collector: CollectorConfig{ConfigFiles: []string{col}, Pipeline: "logs", MeasureExporters: []string{"debug/metrics"},
		DedupeInterval: "10s", Sinks: map[string]Sink{"otlp_http/loki": {Loki: true}}}}
	without, _ := rf.WithoutDated()
	without.Rules = without.Rules[:1] // a plain dedupe pipeline; the rollup needs its own exporters
	all := &RulesFile{GeneratedAt: madeAt, Rules: rf.Rules[:2]}
	for name, set := range map[string]*RulesFile{"without the dated rule": without, "with it": all} {
		deployed, err := EmitCollector(c, set, emit.Shadow)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(deployed), rf.Rules[1].ID) != (name == "with it") {
			t.Fatalf("%s: emitted config\n%s", name, deployed)
		}
		if _, diffs, err := DeployedDiff(c, all, deployed); err != nil || len(diffs) > 0 {
			t.Errorf("verify -deployed, emitted %s: %v %v", name, diffs, err)
		}
	}
}
