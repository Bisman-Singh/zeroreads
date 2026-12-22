package topology

import (
	"strings"
	"testing"
)

// Fluent Bit's YAML includes pull in other files, and an output or filter there gets the records too.
// zeroreads does not follow includes, so a configuration with any is refused. Found by the bug hunt:
// includes were ignored.
func TestFluentBitIncludesAreRefused(t *testing.T) {
	_, err := LoadFluentBit([]byte(`
pipeline:
  outputs: [{name: loki, alias: loki, match: "kube.*"}]
`), []byte(`
includes: [audit-output.yaml]
`))
	if err == nil || !strings.Contains(err.Error(), "includes") {
		t.Fatalf("%v", err)
	}
}

// A pipeline the collector reads from a ${file:...} or another provider is not expanded here, so a
// connector that feeds it seems to lead nowhere. The collector refuses a connector nothing receives
// from, so one here means part of the configuration is unseen: refused. Found by the bug hunt: such a
// connector was dropped silently, and with it every exporter behind it.
func TestHiddenCollectorPipelinesAreRefused(t *testing.T) {
	for name, conf := range map[string]string{
		"pipeline from a provider": `
receivers: {otlp: {}}
connectors: {forward/audit: {}}
exporters: {otlp_http/loki: {}}
service:
  pipelines:
    logs: {receivers: [otlp], exporters: [otlp_http/loki, forward/audit]}
    logs/audit: ${file:audit-pipeline.yaml}
`,
		"connector nothing receives from": `
receivers: {otlp: {}}
connectors: {forward/audit: {}}
exporters: {otlp_http/loki: {}}
service:
  pipelines:
    logs: {receivers: [otlp], exporters: [otlp_http/loki, forward/audit]}
`,
	} {
		if _, err := Load([]byte(conf)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
