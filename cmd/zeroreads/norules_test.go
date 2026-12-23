package main

import (
	"bytes"
	"context"
	"strings"
	"testing"
)

// A command run without -rules names the flag.
func TestMissingRulesFlagIsNamed(t *testing.T) {
	t.Chdir(t.TempDir())
	writeFile(t, "zeroreads.yaml", "loki: {url: http://127.0.0.1:1}\nevidence: {query_log: {enabled: false}, ruler: false}\n"+
		"collector: {config_files: [collector.yaml], pipeline: logs, sinks: {otlp_http/loki: {loki: true}}}\n")
	for _, args := range [][]string{{"emit"}, {"verify"}, {"rewrite"},
		{"reconcile", "-before", "2026-12-21T00:00:00Z,2026-12-21T01:00:00Z", "-after", "2026-12-22T00:00:00Z,2026-12-22T01:00:00Z"}} {
		var stderr bytes.Buffer
		if code := run(context.Background(), args, &stderr); code != 1 || !strings.Contains(stderr.String(), "zeroreads: -rules is missing; give it the rules.json that analyze wrote\n") {
			t.Errorf("%s: exit %d: %s", args[0], code, &stderr)
		}
	}
}
