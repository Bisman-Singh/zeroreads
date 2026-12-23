package main

import (
	"bytes"
	"context"
	"strings"
	"testing"
)

// A usage error exits 2 and prints the usage, as a flag that does not parse does.
func TestUsageErrorsExitTwo(t *testing.T) {
	var stderr bytes.Buffer
	if code := run(context.Background(), []string{"verify", "-c", "missing.yaml", "-drift", "false"}, &stderr); code != 2 ||
		!strings.Contains(stderr.String(), "unexpected argument") || !strings.Contains(stderr.String(), "usage:") {
		t.Fatalf("exit %d, stderr %q", code, stderr.String())
	}
	stderr.Reset()
	if code := run(context.Background(), []string{"verify", "-c", "missing.yaml"}, &stderr); code != 1 {
		t.Fatalf("a missing config exits %d, want 1; stderr %q", code, stderr.String())
	}
}
