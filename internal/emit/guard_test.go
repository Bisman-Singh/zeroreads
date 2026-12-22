package emit

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/open-telemetry/opentelemetry-collector-contrib/processor/filterprocessor"
	"go.opentelemetry.io/collector/component/componenttest"
	"go.opentelemetry.io/collector/consumer/consumertest"
	"go.opentelemetry.io/collector/pdata/plog"
	"go.opentelemetry.io/collector/processor/processortest"
	"go.yaml.in/yaml/v3"
)

// guardCase is one plain-text record of service checkout in a drop rule's language, with level
// fields beside it; removed says whether the severity guard lets the rule remove it.
type guardCase struct {
	text    string
	levels  map[string]string
	removed bool
}

// guardRule is a drop rule whose language matches every case's text: a rule a custom error_pattern
// let through, which only the runtime guard stands in front of.
func guardRule(language string) []Rule {
	return []Rule{{ID: "r-guard", ScopeAttr: "service.name", ScopeValue: "checkout", Language: language, Action: "drop"}}
}

// collectorGuard runs the emitted filter processor and signal_to_metrics connector, the real
// components, over the cases: each record must be removed and counted exactly when its case says.
func collectorGuard(t *testing.T, language string, cases []guardCase) {
	t.Helper()
	out, err := Collector([][]byte{[]byte(userConfig)}, Target{Pipeline: "logs", After: "transform/prep",
		MeasureExporters: []string{"file/metrics"}}, guardRule(language), Enforce)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := yaml.Unmarshal(out, &m); err != nil {
		t.Fatal(err)
	}
	ld := plog.NewLogs()
	for i, c := range cases {
		rl := ld.ResourceLogs().AppendEmpty()
		rl.Resource().Attributes().PutStr("service.name", "checkout")
		lr := rl.ScopeLogs().AppendEmpty().LogRecords().AppendEmpty()
		lr.Body().SetStr(c.text)
		lr.Attributes().PutInt("case", int64(i))
		for k, v := range c.levels {
			lr.Attributes().PutStr(k, v)
		}
	}
	f := filterprocessor.NewFactory()
	cfg := f.CreateDefaultConfig()
	componentConfig(t, m, "processors", "filter/zeroreads", cfg)
	sink := new(consumertest.LogsSink)
	proc, err := f.CreateLogs(context.Background(), processortest.NewNopSettings(f.Type()), cfg, sink)
	if err != nil {
		t.Fatal(err)
	}
	if err := proc.Start(context.Background(), componenttest.NewNopHost()); err != nil {
		t.Fatal(err)
	}
	defer proc.Shutdown(context.Background())
	in := plog.NewLogs()
	ld.CopyTo(in)
	if err := proc.ConsumeLogs(context.Background(), in); err != nil {
		t.Fatal(err)
	}
	kept := map[int64]bool{}
	for _, l := range sink.AllLogs() {
		for i := 0; i < l.ResourceLogs().Len(); i++ {
			lrs := l.ResourceLogs().At(i).ScopeLogs().At(0).LogRecords()
			for j := 0; j < lrs.Len(); j++ {
				v, _ := lrs.At(j).Attributes().Get("case")
				kept[v.Int()] = true
			}
		}
	}
	want := 0
	for i, c := range cases {
		if kept[int64(i)] == c.removed {
			t.Errorf("%q %v: kept=%v, want removed=%v", c.text, c.levels, kept[int64(i)], c.removed)
		}
		if c.removed {
			want++
		}
	}
	if got := measureRules(t, m, ld)["r-guard"]; got != want {
		t.Errorf("measured %d, want %d: a guarded record is never counted as removable", got, want)
	}
}

// heartbeats are records of one plain rule, each with one level field.
func heartbeats(levels []map[string]string, removed []bool) []guardCase {
	out := make([]guardCase, len(levels))
	for i := range levels {
		out[i] = guardCase{text: fmt.Sprintf("INFO heartbeat %d", i), levels: levels[i], removed: removed[i]}
	}
	return out
}

// shortLevels are level fields in the short forms loggers write, and klog's single letter.
var shortLevels = heartbeats([]map[string]string{
	{"level": "WRN"}, {"severity": "W"}, {"level": "EROR"}, {"lvl": "FATA"}, {"loglevel": "dpanic"}, {"level": "fail"},
	{"severity": "[warn]"}, {"level": "PNC"}, {"level": "INF"}, {"severity": "I"}, {"level": "fine"}, {},
}, []bool{false, false, false, false, false, false, false, false, true, true, true, true})

func TestCollectorGuardsShortLevels(t *testing.T) {
	collectorGuard(t, `\AINFO heartbeat [0-9]+\z`, shortLevels)
}

// textLevelLanguage matches plain-text lines of several formats at every level, as a rule over
// them would if a custom error_pattern had let the level through.
const textLevelLanguage = `\A(?:[IWEF]1221 10:02:11\.123456 +1 sync\.go:12\] synced [0-9]+` +
	`|\[10:02:11 (?:INF|WRN|FTL)\] tick [0-9]+` +
	`|(?:INFO|SEVERE|WARNING): tick [0-9]+` +
	`|2026-12-21T10:02:11Z [IWE]! \[agent\] tick [0-9]+` +
	`|time=2026-12-21T10:02:11Z level=(?:info|warn) msg=tick [0-9]+` +
	`|INFO tick [0-9]+ x+ WARN)\z`

// textLevels are plain-text lines with their level only in the text. A level more than 64
// characters in is no header, and does not stop the rule.
var textLevels = []guardCase{
	{text: "I1221 10:02:11.123456       1 sync.go:12] synced 1", removed: true},
	{text: "W1221 10:02:11.123456       1 sync.go:12] synced 2"},
	{text: "E1221 10:02:11.123456       1 sync.go:12] synced 3"},
	{text: "F1221 10:02:11.123456       1 sync.go:12] synced 4"},
	{text: "[10:02:11 INF] tick 5", removed: true},
	{text: "[10:02:11 WRN] tick 6"},
	{text: "[10:02:11 FTL] tick 7"},
	{text: "INFO: tick 8", removed: true},
	{text: "SEVERE: tick 9"},
	{text: "WARNING: tick 10"},
	{text: "2026-12-21T10:02:11Z I! [agent] tick 11", removed: true},
	{text: "2026-12-21T10:02:11Z W! [agent] tick 12"},
	{text: "2026-12-21T10:02:11Z E! [agent] tick 13"},
	{text: "time=2026-12-21T10:02:11Z level=info msg=tick 14", removed: true},
	{text: "time=2026-12-21T10:02:11Z level=warn msg=tick 15"},
	{text: "INFO tick 16 " + strings.Repeat("x", 60) + " WARN", removed: true},
}

func TestCollectorGuardsPlainTextLevels(t *testing.T) {
	collectorGuard(t, textLevelLanguage, textLevels)
}
