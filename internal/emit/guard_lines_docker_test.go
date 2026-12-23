//go:build docker

package emit

import "testing"

func TestVectorGuardsConsoleLines(t *testing.T)    { vectorGuard(t, anyLine, consoleLines) }
func TestFluentBitGuardsConsoleLines(t *testing.T) { fluentBitGuard(t, anyLine, consoleLines) }
func TestCollectorDockerGuardsConsoleLines(t *testing.T) {
	collectorDockerGuard(t, anyLine, consoleLines)
}

// severityNumbers are OpenTelemetry's severity numbers as a field of the record, as Vector's
// opentelemetry source writes them: 13 is WARN, 17 ERROR.
var severityNumbers = []guardCase{
	{text: "INFO heartbeat 1000", values: map[string]any{"severity_number": 17}},
	{text: "INFO heartbeat 1001", values: map[string]any{"severity_number": 13}},
	{text: "INFO heartbeat 1002", values: map[string]any{"severity_number": 9}, removed: true},
	{text: "INFO heartbeat 1003", values: map[string]any{"severity_number": 0}, removed: true},
}

func TestVectorGuardsEveryLevelField(t *testing.T) {
	vectorGuard(t, `\AINFO heartbeat [0-9]+\z`, append(levelFields(), severityNumbers...))
}

func TestFluentBitGuardsEveryLevelField(t *testing.T) {
	fluentBitGuard(t, `\AINFO heartbeat [0-9]+\z`, append(levelFields(), severityNumbers...))
}

func TestCollectorDockerGuardsEveryLevelField(t *testing.T) {
	collectorDockerGuard(t, `\AINFO heartbeat [0-9]+\z`, levelFields())
}
