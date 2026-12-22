//go:build docker

package emit

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// vectorGuard runs the emitted configuration in real Vector over the cases: each event must be
// removed and counted exactly when its case says.
func vectorGuard(t *testing.T, language string, cases []guardCase) {
	t.Helper()
	cfg, err := Vector([][]byte{[]byte(vectorUserConfig)}, vectorTarget(), guardRule(language), Enforce)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "vector.yaml"), cfg, 0o644); err != nil {
		t.Fatal(err)
	}
	// One event no rule matches, so the output file exists even when every case is removed.
	in := strings.Builder{}
	in.WriteString(`{"service":"web","tsn":1790000000000000000,"case":-1,"message":"unrelated"}` + "\n")
	for i, c := range cases {
		ev := map[string]any{"service": "checkout", "tsn": 1790000000000000000 + i, "case": i, "message": c.text}
		for k, v := range c.levels {
			ev[k] = v
		}
		b, _ := json.Marshal(ev)
		in.Write(b)
		in.WriteByte('\n')
	}
	events, metrics := runVectorInput(t, dir, in.String())
	kept := map[int]bool{}
	for _, ev := range events {
		if n, ok := ev["case"].(float64); ok {
			kept[int(n)] = true
		}
	}
	want := 0.0
	for i, c := range cases {
		if kept[i] == c.removed {
			t.Errorf("%q %v: kept=%v, want removed=%v", c.text, c.levels, kept[i], c.removed)
		}
		if c.removed {
			want++
		}
	}
	if got := metrics["zeroreads_rule_lines|r-guard"]; got != want {
		t.Errorf("counted %v, want %v: a guarded event is never counted as removable", got, want)
	}
}

// fluentBitGuard runs the emitted configuration in real Fluent Bit over the cases: each record must
// be removed and counted exactly when its case says.
func fluentBitGuard(t *testing.T, language string, cases []guardCase) {
	t.Helper()
	cfg, err := FluentBit([][]byte{[]byte(fluentBitUserConfig)}, fluentBitTarget(), guardRule(language), Enforce)
	if err != nil {
		t.Fatal(err)
	}
	recs := make([]record, len(cases))
	for i, c := range cases {
		extra := map[string]any{}
		for k, v := range c.levels {
			extra[k] = v
		}
		recs[i] = record{service: "checkout", text: c.text, extra: extra}
	}
	got, metrics := runFluentBit(t, cfg, recs)
	delivered := map[string]bool{}
	for _, r := range got {
		if r.stream == "app" {
			delivered[r.text] = true
		}
	}
	want := 0
	for _, c := range cases {
		if delivered[c.text] == c.removed {
			t.Errorf("%q %v: delivered=%v, want removed=%v", c.text, c.levels, delivered[c.text], c.removed)
		}
		if c.removed {
			want++
		}
	}
	re := regexp.MustCompile(regexp.QuoteMeta(metricName("zeroreads_rule_lines", "r-guard")) + `\S* = (\d+)`)
	m := re.FindAllStringSubmatch(metrics, -1)
	if len(m) == 0 || m[len(m)-1][1] != strconv.Itoa(want) {
		t.Errorf("counted %v, want %d: a guarded record is never counted as removable", m, want)
	}
}

func TestVectorGuardsShortLevels(t *testing.T) {
	vectorGuard(t, `\AINFO heartbeat [0-9]+\z`, shortLevels)
}

func TestFluentBitGuardsShortLevels(t *testing.T) {
	fluentBitGuard(t, `\AINFO heartbeat [0-9]+\z`, shortLevels)
}
