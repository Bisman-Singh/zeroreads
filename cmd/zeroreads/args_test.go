package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Bisman-Singh/zeroreads/internal/analyze"
	"github.com/Bisman-Singh/zeroreads/internal/app"
	"github.com/Bisman-Singh/zeroreads/internal/emit"
)

// "-apply false" reads as "do not apply", but Go's flag package takes -apply as true and stops at
// "false". Such a command is refused, and the dashboard is not written.
func TestApplyFalseIsRefused(t *testing.T) {
	writes := 0
	old, nw := `sum(count_over_time({service_name="a"}[1m]))`, `sum(count_over_time({service_name="a"} |= "x" [1m]))`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			writes++
			fmt.Fprint(w, `{}`)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"dashboard": map[string]any{"version": 1, "panels": []any{map[string]any{"expr": old}}}, "meta": map[string]any{}})
	}))
	defer srv.Close()
	d := t.TempDir()
	col, cfg, rules := filepath.Join(d, "col.yaml"), filepath.Join(d, "z.yaml"), filepath.Join(d, "rules.json")
	writeFile(t, col, "receivers: {otlp: {}}\nexporters: {x: {}}\nservice: {pipelines: {logs: {receivers: [otlp], exporters: [x]}}}\n")
	writeFile(t, cfg, fmt.Sprintf("loki: {url: %s}\nevidence: {grafana: [{url: %s, datasources: [loki]}]}\ncollector: {config_files: [%s], pipeline: logs}\n", srv.URL, srv.URL, col))
	lang := `\Ax\z`
	id := analyze.Candidate{Service: "a", Language: lang}.ID()
	rf := &app.RulesFile{DrainVersion: "v", DrainConfigHash: "h", LokiLabel: "service_name", Rules: []app.EnforcedRule{{
		Rule:    emit.Rule{ID: id, ScopeAttr: "service.name", ScopeValue: "a", Language: lang, Action: "rollup"},
		Service: "a", Rewrites: []analyze.Rewrite{{Store: "grafana", StoreURL: srv.URL, Org: 1, Path: "dashboard:d/panel:1/A", Old: old, New: nw}}}}}
	if err := app.SaveRules(rules, rf); err != nil {
		t.Fatal(err)
	}
	_, err := runRewrite(context.Background(), []string{"-c", cfg, "-rules", rules, "-o", filepath.Join(d, "out"), "-apply", "false"})
	if writes > 0 || err == nil || !strings.Contains(err.Error(), `"false"`) {
		t.Fatalf("%d writes to Grafana, error %v", writes, err)
	}
}

// Every subcommand refuses arguments left over after its flags: they are a flag written the wrong way,
// and ignoring one silently skips what it asked for, such as the deployed check behind -drift false.
func TestLeftoverArgumentsAreRefused(t *testing.T) {
	ctx := context.Background()
	deployed := filepath.Join(t.TempDir(), "deployed.yaml") // does not exist: verify must stop before reading anything
	two := func(_ int, err error) error { return err }
	for name, err := range map[string]error{
		"analyze":   runAnalyze(ctx, []string{"-c", "missing.yaml", "extra"}, io.Discard),
		"emit":      runEmit([]string{"-c", "missing.yaml", "-rules", "r.json", "extra"}, io.Discard),
		"verify":    two(runVerify(ctx, []string{"-c", "missing.yaml", "-rules", "r.json", "-drift", "false", "-deployed", deployed})),
		"rewrite":   two(runRewrite(ctx, []string{"-c", "missing.yaml", "-rules", "r.json", "-apply", "false"})),
		"reconcile": two(runReconcile(ctx, []string{"-c", "missing.yaml", "-rules", "r.json", "-before", "a,b", "-after", "c,d", "extra"})),
	} {
		if err == nil || !strings.Contains(err.Error(), "unexpected argument") {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}
