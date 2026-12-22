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

// Vector and Fluent Bit replace ${VAR} in their configuration before reading it, so a reference
// written with a variable can name any component or tag. Taken literally it names none, and a sink
// or output behind it seemed to receive nothing.
func TestEnvironmentVariablesAreNotTakenLiterally(t *testing.T) {
	if _, err := LoadVector([]byte(`
sources: {in: {type: stdin}}
transforms: {prep: {type: remap, inputs: [in], source: ""}}
sinks: {loki: {type: loki, inputs: [prep]}, s3: {type: aws_s3, inputs: ["${UPSTREAM}"]}}
`)); err == nil || !strings.Contains(err.Error(), "s3") {
		t.Errorf("vector: %v", err)
	}
	f, err := LoadFluentBit([]byte(`
pipeline:
  filters: [{name: modify, alias: prep, match: "kube.*"}]
  outputs:
    - {name: loki, alias: loki, match: "kube.*"}
    - {name: s3, alias: archive, match: "${ARCHIVE_TAGS}"}
`))
	if err != nil {
		t.Fatal(err)
	}
	if outs, _, _ := f.FluentBitDownstream("kube.*", "prep"); outs["archive"] == "" {
		t.Errorf("fluent bit: an output matching ${ARCHIVE_TAGS} may receive the records: %v", outs)
	}
}
