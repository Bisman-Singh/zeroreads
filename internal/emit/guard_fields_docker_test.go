//go:build docker

package emit

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// vectorBodyGuard is collectorBodyGuard for real Vector.
func vectorBodyGuard(t *testing.T, cases []bodyCase) {
	t.Helper()
	cfg, err := Vector([][]byte{[]byte(vectorUserConfig)}, vectorTarget(), bodyRule, Enforce)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "vector.yaml"), cfg, 0o644); err != nil {
		t.Fatal(err)
	}
	var in strings.Builder
	in.WriteString(`{"service":"web","tsn":1790000000000000000,"case":-1,"message":"unrelated"}` + "\n")
	for i, c := range cases {
		body := map[string]any{"msg": "peer 7 left"}
		for k, v := range c.fields {
			body[k] = v
		}
		b, _ := json.Marshal(body)
		ev, _ := json.Marshal(map[string]any{"service": "orders", "tsn": 1790000000000000000 + i, "case": i, "message": string(b), "structured": true})
		in.Write(append(ev, '\n'))
	}
	events, _ := runVectorInput(t, dir, in.String())
	kept := map[int]bool{}
	for _, ev := range events {
		if n, ok := ev["case"].(float64); ok {
			kept[int(n)] = true
		}
	}
	for i, c := range cases {
		if kept[i] == c.removed {
			t.Errorf("%v: kept=%v, want removed=%v", c.fields, kept[i], c.removed)
		}
	}
}

// fluentBitBodyGuard is collectorBodyGuard for real Fluent Bit.
func fluentBitBodyGuard(t *testing.T, cases []bodyCase) {
	t.Helper()
	cfg, err := FluentBit([][]byte{[]byte(fluentBitUserConfig)}, fluentBitTarget(), bodyRule, Enforce)
	if err != nil {
		t.Fatal(err)
	}
	var recs []record
	for i, c := range cases {
		r := record{service: "orders", text: fmt.Sprintf("peer %d left", i), mapBody: true, extra: map[string]any{}}
		for k, v := range c.fields {
			r.extra["body."+k] = v
		}
		recs = append(recs, r)
	}
	got, _ := runFluentBit(t, cfg, recs)
	delivered := map[string]bool{}
	for _, r := range got {
		if r.stream == "app" {
			delivered[r.text] = true
		}
	}
	for i, c := range cases {
		if delivered[recs[i].text] == c.removed {
			t.Errorf("%v: delivered=%v, want removed=%v", c.fields, delivered[recs[i].text], c.removed)
		}
	}
}

func TestVectorGuardsBodyLevels(t *testing.T)    { vectorBodyGuard(t, bodyLevels) }
func TestFluentBitGuardsBodyLevels(t *testing.T) { fluentBitBodyGuard(t, bodyLevels) }
