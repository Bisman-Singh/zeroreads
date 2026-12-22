package main

import (
	"io"
	"path/filepath"
	"strings"
	"testing"
)

// -mode's help names every format whose emit takes it.
func TestModeHelpNamesEveryFormatThatTakesIt(t *testing.T) {
	d := t.TempDir()
	for _, format := range []string{"collector", "vector", "fluentbit"} {
		err := runEmit([]string{"-c", filepath.Join(d, "none.yaml"), "-format", format, "-mode", "neither"}, io.Discard)
		if err == nil || !strings.Contains(err.Error(), "-mode must be shadow or enforce") {
			t.Fatalf("%s does not check -mode: %v", format, err)
		}
		if !strings.Contains(modeUsage, format) {
			t.Errorf("-mode help %q leaves out %s", modeUsage, format)
		}
	}
}
