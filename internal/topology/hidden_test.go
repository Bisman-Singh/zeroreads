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
