package emit

import (
	"fmt"
	"testing"
)

// errorFields has a record for each default error field that holds an error, and one for each way a
// logger writes that there was none.
func errorFields() []guardCase {
	var out []guardCase
	add := func(field string, v any, removed bool) {
		out = append(out, guardCase{text: fmt.Sprintf("INFO heartbeat %d", len(out)), values: map[string]any{field: v}, removed: removed})
	}
	for _, k := range DefaultErrorKeys() {
		add(k, "dial tcp 10.0.0.1:5432: connection refused", false)
		add(k, "", true)
	}
	for _, none := range []any{"null", "nil", "<nil>", "None", "false", "0", "-", " ", "{}", "[]", 0, false} {
		add("error", none, true)
	}
	return out
}

func TestCollectorGuardsErrorFields(t *testing.T) {
	collectorGuard(t, `\AINFO heartbeat [0-9]+\z`, errorFields())
}

// bodyErrors have an error field inside the structured body, beside an info level.
var bodyErrors = []bodyCase{
	{map[string]any{"level": "info", "error": "dial tcp 10.0.0.1:5432: connection refused"}, false},
	{map[string]any{"level": "info", "err": map[string]any{"type": "Error", "message": "db gone"}}, false},
	{map[string]any{"level": "info", "exception.message": "db gone"}, false},
	{map[string]any{"level": "info", "error": nil}, true},
	{map[string]any{"level": "info", "error": ""}, true},
	{map[string]any{"level": "info", "error": false, "err": 0}, true},
}

func TestCollectorGuardsBodyErrors(t *testing.T) { collectorBodyGuard(t, bodyErrors) }
