package app

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/Bisman-Singh/zeroreads/internal/source/loki"
)

// errNoLines is a service without a log line in the discovery window.
var errNoLines = errors.New("no log lines")

// noLines says that a service has no line in the window. A listed service came from Loki, so its name
// and label are right.
func (c *Config) noLines(service string, listed bool) string {
	check := "scope.services, scope.loki_label and discovery.window"
	if listed {
		check = "discovery.window"
	}
	return fmt.Sprintf("No log lines with %s=%q in the last %s. Check %s.", c.Scope.LokiLabel, service, shortDuration(c.Discovery.Window.Duration), check)
}

// shownValues is how many values of the scope label the report lists.
const shownValues = 10

// labelHint names some values of the scope label, or says that no stream has it. It looks at a day or
// more, since a short window can be what is wrong. The list only helps, so without an answer it is "".
func (c *Config) labelHint(ctx context.Context, lc *loki.Client, now time.Time) string {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	window := max(c.Discovery.Window.Duration, 24*time.Hour)
	values, err := lc.LabelValues(ctx, c.Scope.LokiLabel, now.Add(-window), now)
	switch {
	case err != nil:
		return ""
	case len(values) == 0:
		return fmt.Sprintf("No stream has the label %s in the last %s. Check scope.loki_label and discovery.window.", c.Scope.LokiLabel, shortDuration(window))
	}
	more := ""
	if n := len(values); n > shownValues {
		values, more = values[:shownValues], fmt.Sprintf(" and %d more", n-shownValues)
	}
	return fmt.Sprintf("Values of %s in the last %s: %s%s.", c.Scope.LokiLabel, shortDuration(window), strings.Join(values, ", "), more)
}
