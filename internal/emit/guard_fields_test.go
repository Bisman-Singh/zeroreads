package emit

import (
	"testing"

	"go.opentelemetry.io/collector/pdata/plog"
	"go.yaml.in/yaml/v3"
)

// bodyCase is a structured record of service orders: its fields beside msg, and whether the guard
// lets a drop rule on msg remove it.
type bodyCase struct {
	fields  map[string]any
	removed bool
}

// bodyLevels have the level inside the structured body, beside the text.
var bodyLevels = []bodyCase{
	{map[string]any{"levelname": "ERROR"}, false},
	{map[string]any{"levelname": "INFO"}, true},
	{map[string]any{"PRIORITY": "3"}, false},
	{map[string]any{"PRIORITY": "6"}, true},
	{map[string]any{"s": "E", "c": "NETWORK"}, false},
	{map[string]any{"s": "I", "c": "NETWORK"}, true},
	{map[string]any{"level": "info", "@level": "error"}, false},
	{map[string]any{"level": 200, "level_name": "INFO"}, true}, // Monolog
	{map[string]any{"level": 250, "level_name": "NOTICE"}, true},
	{map[string]any{"level": 300, "level_name": "WARNING"}, false},
	{map[string]any{"level": 550, "level_name": "ALERT"}, false},
	{map[string]any{}, true},
}

// bodyRule is a drop rule on the msg field of service orders.
var bodyRule = []Rule{{ID: "r-guard", ScopeAttr: "service.name", ScopeValue: "orders", Field: "msg", Language: `\Apeer [0-9]+ left\z`, Action: "drop"}}

func collectorBodyGuard(t *testing.T, cases []bodyCase) {
	t.Helper()
	out, err := Collector([][]byte{[]byte(userConfig)}, Target{Pipeline: "logs", After: "transform/prep",
		MeasureExporters: []string{"file/metrics"}}, bodyRule, Enforce)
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
		rl.Resource().Attributes().PutStr("service.name", "orders")
		lr := rl.ScopeLogs().AppendEmpty().LogRecords().AppendEmpty()
		body := map[string]any{"msg": "peer 7 left"}
		for k, v := range c.fields {
			body[k] = v
		}
		if err := lr.Body().SetEmptyMap().FromRaw(body); err != nil {
			t.Fatal(err)
		}
		lr.Attributes().PutInt("case", int64(i))
	}
	kept := filterKept(t, m, ld)
	for i, c := range cases {
		if kept[int64(i)] == c.removed {
			t.Errorf("%v: kept=%v, want removed=%v", c.fields, kept[int64(i)], c.removed)
		}
	}
}

func TestCollectorGuardsBodyLevels(t *testing.T) { collectorBodyGuard(t, bodyLevels) }
