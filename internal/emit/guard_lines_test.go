package emit

import (
	"fmt"
	"slices"
	"testing"
)

// anyLine matches every text, as a rule that a custom error_pattern let through could.
const anyLine = `(?s)\A.*\z`

// consoleLines are error and warning lines as console loggers and language runtimes print them, and
// ordinary lines that look like them.
var consoleLines = []guardCase{
	{text: "\x1b[31mERROR\x1b[0m payment gateway returned 502"},
	{text: "\x1b[31mERR\x1b[0m payment gateway returned 502"},
	{text: "\x1b[31mERRO\x1b[0m[0000] payment gateway returned 502"},
	{text: "\x1b[33mWARN\x1b[0m pool nearly full"},
	{text: "\x1b[31merror\x1b[39m: db gone"},
	{text: "\x1b[90m10:02AM\x1b[0m \x1b[33mWRN\x1b[0m pool nearly full"},
	{text: "\x1b[1m\x1b[31mERROR\x1b[0m db gone"},
	{text: "\x1b[31m[ERROR]\x1b[0m db gone"},
	{text: "\x1b[31m\x1b[KERROR\x1b[m\x1b[K db gone"},
	{text: `\u001b[31mERROR\u001b[0m db gone`},
	{text: `\x1b[31mERROR\x1b[0m db gone`},
	{text: "2026-12-22 10:02:11.123 \x1b[32m[http-nio-8080-exec-1]\x1b[0;39m \x1b[31mERROR\x1b[0;39m db gone"},
	{text: "java.lang.OutOfMemoryError: Java heap space"},
	{text: "java.lang.NullPointerException: null"},
	{text: "Caused by: java.net.SocketException: Connection reset"},
	{text: "Traceback (most recent call last):"},
	{text: "ConnectionResetError: [Errno 104] Connection reset by peer"},
	{text: "TypeError: Cannot read properties of undefined (reading 'id')"},
	{text: "app.py:12: DeprecationWarning: utcnow() is deprecated"},
	{text: "Segmentation fault (core dumped)"},
	{text: "worker 12 killed by signal 9"},
	{text: "[E] disk sda1 lost sector 12"},
	{text: "<3>sda1: I/O fault at sector 12"},
	{text: "level=50 disk sda1 lost sector 12"},
	{text: "thread 'tokio-runtime-worker' panicked at src/pay.rs:42:17:"},
	{text: "called `Option::unwrap()` on a `None` value"},
	{text: "[signal SIGSEGV: segmentation violation code=0x1 addr=0x0 pc=0x4a]"},
	{text: "uncaughtException: connection lost"},
	{text: "unhandledRejection at: Promise { <rejected> undefined }"},
	{text: "=CRASH REPORT==== 22-Dec-2026::03:00:01.123456 ==="},
	{text: "*** stack smashing detected ***: terminated"},
	{text: "double free or corruption (out)"},
	{text: "watchdog: BUG: soft lockup - CPU#2 stuck for 23s!"},
	{text: `{"PRIORITY":"3","MESSAGE":"disk sda1 lost sector 7"}`},
	{text: `{"level":"E","msg":"ledger write lost"}`},
	{text: `{"s":"E","c":"STORAGE","msg":"journal lost"}`},
	{text: "\x1b[32mINFO\x1b[0m started in 12 ms", removed: true},
	{text: "\x1b[90m10:02AM\x1b[0m \x1b[32mINF\x1b[0m cache warm", removed: true},
	{text: `10.0.0.1:41234 "A IN web.default.svc." NOERROR qr,aa 106`, removed: true},
	{text: "sync done isError=false stderr=0", removed: true},
	{text: "[I] listening on :8080", removed: true},
	{text: "<6>sda1: mounted", removed: true},
	{text: "level=30 request done", removed: true},
	{text: "crash report upload is off", removed: true},
	{text: `{"msg":"job queued","priority":1}`, removed: true},
	{text: `{"PRIORITY":"6","MESSAGE":"disk sda1 mounted"}`, removed: true},
	{text: `{"level":"I","msg":"tick"}`, removed: true},
	{text: `{"s":3,"msg":"tick"}`, removed: true},
}

func TestCollectorGuardsConsoleLines(t *testing.T) { collectorGuard(t, anyLine, consoleLines) }

// levelFields has a record at error and one at info for every default level field.
func levelFields() []guardCase {
	var out []guardCase
	add := func(field string, v any, removed bool) {
		out = append(out, guardCase{text: fmt.Sprintf("INFO heartbeat %d", len(out)), values: map[string]any{field: v}, removed: removed})
	}
	for _, k := range DefaultSeverityKeys() {
		add(k, "ERROR", false)
		add(k, "INFO", true)
		add(k, "3", false)
		add(k, "6", true)
		if !slices.Contains(wordSeverityKeys(), k) {
			add(k, 3, false)
			add(k, 6, true)
		}
	}
	add("level", "\x1b[31merror\x1b[39m", false) // winston's colorize over a JSON format
	add("level", "\x1b[32minfo\x1b[39m", true)
	add("s", "E", false)
	add("s", "W", false)
	add("s", "I", true)
	add("s", 3, true) // three seconds
	add("s", "3", true)
	return out
}

func TestCollectorGuardsEveryLevelField(t *testing.T) {
	collectorGuard(t, `\AINFO heartbeat [0-9]+\z`, levelFields())
}
