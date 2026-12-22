//go:build docker

package emit

import "testing"

func TestVectorGuardsConsoleLines(t *testing.T)    { vectorGuard(t, anyLine, consoleLines) }
func TestFluentBitGuardsConsoleLines(t *testing.T) { fluentBitGuard(t, anyLine, consoleLines) }
func TestCollectorDockerGuardsConsoleLines(t *testing.T) {
	collectorDockerGuard(t, anyLine, consoleLines)
}
