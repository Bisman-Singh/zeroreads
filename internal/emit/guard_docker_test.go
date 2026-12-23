//go:build docker

package emit

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"go.opentelemetry.io/collector/pdata/plog"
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
		for k, v := range c.values {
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
			t.Errorf("%q %v %v: kept=%v, want removed=%v", c.text, c.levels, c.values, kept[i], c.removed)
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
		for k, v := range c.values {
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
			t.Errorf("%q %v %v: delivered=%v, want removed=%v", c.text, c.levels, c.values, delivered[c.text], c.removed)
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

func TestVectorGuardsPlainTextLevels(t *testing.T) {
	vectorGuard(t, textLevelLanguage, textLevels)
}

func TestFluentBitGuardsPlainTextLevels(t *testing.T) {
	fluentBitGuard(t, textLevelLanguage, textLevels)
}

func TestCollectorDockerGuardsPlainTextLevels(t *testing.T) {
	collectorDockerGuard(t, textLevelLanguage, textLevels)
}

func TestCollectorDockerGuardsShortLevels(t *testing.T) {
	collectorDockerGuard(t, `\AINFO heartbeat [0-9]+\z`, shortLevels)
}

// collectorDockerGuard runs the emitted configuration in the real Collector over the cases: each
// record must be removed and counted exactly when its case says.
func collectorDockerGuard(t *testing.T, language string, cases []guardCase) {
	t.Helper()
	user := `
receivers:
  otlp_json_file:
    include: [/w/in.json]
    start_at: beginning
    poll_interval: 200ms
processors:
  transform/prep:
    log_statements:
      - context: log
        statements: ['set(log.attributes["prep"], "1")']
exporters:
  file/main: {path: /w/main.json}
  file/metrics: {path: /w/metrics.json}
service:
  pipelines:
    logs:
      receivers: [otlp_json_file]
      processors: [transform/prep]
      exporters: [file/main]
`
	cfg, err := Collector([][]byte{[]byte(user)}, Target{Pipeline: "logs", After: "transform/prep", MeasureExporters: []string{"file/metrics"}}, guardRule(language), Enforce)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	os.Chmod(dir, 0o777) // the Collector image runs as a non-root user
	if err := os.WriteFile(filepath.Join(dir, "c.yaml"), cfg, 0o644); err != nil {
		t.Fatal(err)
	}
	ld := plog.NewLogs()
	for i, c := range append([]guardCase{{text: "unrelated"}}, cases...) {
		rl := ld.ResourceLogs().AppendEmpty()
		rl.Resource().Attributes().PutStr("service.name", map[bool]string{true: "web", false: "checkout"}[i == 0])
		lr := rl.ScopeLogs().AppendEmpty().LogRecords().AppendEmpty()
		lr.Body().SetStr(c.text)
		lr.Attributes().PutInt("case", int64(i-1)) // -1 is the record no rule matches
		for k, v := range c.levels {
			lr.Attributes().PutStr(k, v)
		}
		for k, v := range c.values {
			putValue(lr.Attributes(), k, v)
		}
	}
	in, err := (&plog.JSONMarshaler{}).MarshalLogs(ld)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "in.json"), append(in, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
	name := fmt.Sprintf("zeroreads-guard-%d", time.Now().UnixNano())
	if b, err := exec.Command("docker", "run", "-d", "--name", name, "-v", dir+":/w", "otel/opentelemetry-collector-contrib:0.161.0", "--config", "/w/c.yaml").CombinedOutput(); err != nil {
		t.Fatalf("collector: %v %s", err, b)
	}
	defer exec.Command("docker", "rm", "-f", name).Run()
	want := 0
	for _, c := range cases {
		if c.removed {
			want++
		}
	}
	kept := map[int64]bool{}
	for deadline := time.Now().Add(60 * time.Second); time.Now().Before(deadline) && !kept[-1]; time.Sleep(time.Second) {
		kept = collectorKept(t, filepath.Join(dir, "main.json"))
	}
	exec.Command("docker", "stop", "-t", "20", name).Run()
	kept = collectorKept(t, filepath.Join(dir, "main.json"))
	if !kept[-1] {
		t.Fatalf("the Collector delivered nothing")
	}
	for i, c := range cases {
		if kept[int64(i)] == c.removed {
			t.Errorf("%q %v %v: kept=%v, want removed=%v", c.text, c.levels, c.values, kept[int64(i)], c.removed)
		}
	}
	if got := deltaTotals(t, filepath.Join(dir, "metrics.json"), "zeroreads.rule.lines.")["r-guard"]; got != float64(want) {
		t.Errorf("measured %v, want %d: a guarded record is never counted as removable", got, want)
	}
}

// collectorKept reads the "case" attribute of every record a file exporter wrote.
func collectorKept(t *testing.T, path string) map[int64]bool {
	t.Helper()
	kept := map[int64]bool{}
	b, err := os.ReadFile(path)
	if err != nil {
		return kept // not written yet
	}
	for _, l := range strings.Split(string(b), "\n") {
		ld, err := (&plog.JSONUnmarshaler{}).UnmarshalLogs([]byte(l))
		if err != nil {
			continue // an empty or partly written line
		}
		for i := 0; i < ld.ResourceLogs().Len(); i++ {
			sls := ld.ResourceLogs().At(i).ScopeLogs()
			for j := 0; j < sls.Len(); j++ {
				lrs := sls.At(j).LogRecords()
				for k := 0; k < lrs.Len(); k++ {
					if v, ok := lrs.At(k).Attributes().Get("case"); ok {
						kept[v.Int()] = true
					}
				}
			}
		}
	}
	return kept
}

func TestVectorGuardsShortLevels(t *testing.T) {
	vectorGuard(t, `\AINFO heartbeat [0-9]+\z`, shortLevels)
}

func TestFluentBitGuardsShortLevels(t *testing.T) {
	fluentBitGuard(t, `\AINFO heartbeat [0-9]+\z`, shortLevels)
}

func TestVectorGuardsNumericLevels(t *testing.T) {
	vectorGuard(t, `\AINFO heartbeat [0-9]+\z`, numericLevels)
}

func TestFluentBitGuardsNumericLevels(t *testing.T) {
	fluentBitGuard(t, `\AINFO heartbeat [0-9]+\z`, numericLevels)
}

func TestCollectorDockerGuardsNumericLevels(t *testing.T) {
	collectorDockerGuard(t, `\AINFO heartbeat [0-9]+\z`, numericLevels)
}

func TestVectorGuardsJSONBodyLevels(t *testing.T) {
	vectorGuard(t, jsonLevelLanguage, jsonLevels)
}

func TestFluentBitGuardsJSONBodyLevels(t *testing.T) {
	fluentBitGuard(t, jsonLevelLanguage, jsonLevels)
}

func TestCollectorDockerGuardsJSONBodyLevels(t *testing.T) {
	collectorDockerGuard(t, jsonLevelLanguage, jsonLevels)
}
