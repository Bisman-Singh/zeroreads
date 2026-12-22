//go:build docker

package emit

import "testing"

// errorObject is an error as pino writes it; the guard keeps the record in every runtime.
var errorObject = guardCase{text: "INFO heartbeat 1000", values: map[string]any{"err": map[string]any{"type": "Error", "message": "db gone"}}}

func TestVectorGuardsErrorFields(t *testing.T) {
	vectorGuard(t, `\AINFO heartbeat [0-9]+\z`, append(errorFields(), errorObject))
}

func TestFluentBitGuardsErrorFields(t *testing.T) {
	fluentBitGuard(t, `\AINFO heartbeat [0-9]+\z`, append(errorFields(), errorObject))
}

func TestCollectorDockerGuardsErrorFields(t *testing.T) {
	collectorDockerGuard(t, `\AINFO heartbeat [0-9]+\z`, errorFields())
}

func TestVectorGuardsBodyErrors(t *testing.T)    { vectorBodyGuard(t, bodyErrors) }
func TestFluentBitGuardsBodyErrors(t *testing.T) { fluentBitBodyGuard(t, bodyErrors) }
