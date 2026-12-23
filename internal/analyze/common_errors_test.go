package analyze

import (
	"regexp"
	"strings"
	"testing"

	"github.com/Bisman-Singh/zeroreads/internal/emit"
)

// decideLine is the default policy's decision for a rule over exactly one line.
func decideLine(t *testing.T, line string) Recommendation {
	t.Helper()
	recs, err := Decide([]Candidate{cand("checkout", line, `\A`+regexp.QuoteMeta(line)+`\z`, true)}, nil, nil, nil, DefaultPolicy())
	if err != nil {
		t.Fatal(err)
	}
	return recs[0]
}

// Error and warning lines as common loggers and runtimes print them. No rule over one of them acts,
// and the runtime guard knows each of them too.
var commonErrorLines = []string{
	"\x1b[31mERROR\x1b[0m payment gateway returned 502",                                        // logback, zap
	"\x1b[31mERR\x1b[0m payment gateway returned 502",                                          // zerolog
	"\x1b[31mERRO\x1b[0m[0000] payment gateway returned 502",                                   // logrus
	"\x1b[33mWARN\x1b[0m pool nearly full",                                                     // zap
	"\x1b[31merror\x1b[39m: db gone",                                                           // winston
	"\x1b[90m10:02AM\x1b[0m \x1b[33mWRN\x1b[0m pool nearly full",                               // zerolog
	"\x1b[1m\x1b[31mERROR\x1b[0m db gone",                                                      // two codes in a row
	"\x1b[31;1mERROR\x1b[0m db gone",                                                           // two attributes in one code
	"\x1b[38;5;196mERROR\x1b[0m db gone",                                                       // 256 colours
	"\x1b[31m[ERROR]\x1b[0m db gone",                                                           // colour before a bracket
	"[\x1b[31mERROR\x1b[0m] db gone",                                                           // bracket before a colour
	"\x1b[31m\x1b[KERROR\x1b[m\x1b[K db gone",                                                  // grep --color
	`{"log":"\u001b[31mERROR\u001b[0m db gone\n"}`,                                             // JSON escape as text
	`\x1b[31mERROR\x1b[0m db gone`,                                                             // backslash escape as text
	"#033[31mERROR#033[0m db gone",                                                             // rsyslog
	"[31mERROR[0m db gone",                                                                     // escape character dropped
	"2026-12-22 10:02:11.123 \x1b[32m[http-nio-8080-exec-1]\x1b[0;39m \x1b[31mERROR\x1b[0;39m", // the level past 64 characters
	"java.lang.OutOfMemoryError: Java heap space",
	"java.lang.NullPointerException: null",
	"Caused by: java.net.SocketException: Connection reset",
	"Traceback (most recent call last):",
	"ConnectionResetError: [Errno 104] Connection reset by peer",
	"TypeError: Cannot read properties of undefined (reading 'id')",
	"app.py:12: DeprecationWarning: utcnow() is deprecated",
	"Segmentation fault (core dumped)",
	"worker 12 killed by signal 9",
	"[E] disk sda1 lost sector 12",
	"<3>sda1: I/O fault at sector 12",
	"level=50 disk sda1 lost sector 12",
	"thread 'tokio-runtime-worker' panicked at src/pay.rs:42:17:",
	"called `Option::unwrap()` on a `None` value",
	"[signal SIGSEGV: segmentation violation code=0x1 addr=0x0 pc=0x4a]",
	"uncaughtException: connection lost",
	"PHP message: Uncaught Exception: db gone in /srv/pay.php:3",
	"unhandledRejection at: Promise { <rejected> undefined }",
	"=CRASH REPORT==== 22-Dec-2026::03:00:01.123456 ===",
	"*** stack smashing detected ***: terminated",
	"double free or corruption (out)",
	"watchdog: BUG: soft lockup - CPU#2 stuck for 23s!",
	"The application panicked (crashed).",
	"worker panicked: ledger gone",
	"thread 'main' has overflowed its stack",
	"Unhandled promise rejection: gateway gone",
	"UnhandledPromiseRejection: gateway gone",
	"unhandled_rejection: gateway gone",
	"uncaught_exception: gateway gone",
	"NMI watchdog: Watchdog detected hard LOCKUP on cpu 3",
	`{"log":"{\"PRIORITY\":\"3\",\"MESSAGE\":\"disk sda1 lost sector 7\"}\n"}`,
	`{"log":"{\"level\":\"E\",\"msg\":\"ledger write lost\"}\n"}`,
	`{"log":"{\"level\":50,\"msg\":\"ledger write lost\"}\n"}`,
	`{"PRIORITY":"3","MESSAGE":"disk sda1 lost sector 7","_COMM":"kernel"}`,
	`{"PRIORITY":4,"MESSAGE":"disk sda1 slow"}`,
	`{"level":"E","msg":"ledger write lost"}`,
	`{"message":"Deprecated call","level":300}`, // Monolog and Google Cloud
	`{"message":"Route lost","level":400}`,
	`{"message":"Route lost","level":"500"}`,
	`{"message":"Route lost","level":550}`,
	`{"message":"Route lost","level":600}`,
	`{"message":"Uncaught PHP Exception RuntimeException","level":200,"level_name":"INFO"}`, // an error word at an info level
	`{"t":{"$date":"2026-12-22T03:00:01.123+00:00"},"s":"E","c":"STORAGE","msg":"journal lost"}`,
}

func TestCommonErrorLinesAreErrorLike(t *testing.T) {
	guard := regexp.MustCompile(emit.SevereLinePattern)
	for _, line := range commonErrorLines {
		if r := decideLine(t, line); r.Action != "none" || !strings.Contains(strings.Join(r.Blockers, ";"), "error-like") {
			t.Errorf("%q: action %s, blockers %v", line, r.Action, r.Blockers)
		}
		if !guard.MatchString(line) {
			t.Errorf("%q: the runtime guard misses it", line)
		}
	}
	// A failure without a level or a crash: the analysis blocks it, as it blocks timeout and refused.
	if r := decideLine(t, "charge 12 gave up: context deadline exceeded"); r.Action != "none" {
		t.Errorf("deadline exceeded: action %s", r.Action)
	}
}

// Ordinary lines that hold a piece of an error word stay removable.
func TestOrdinaryLinesStayRemovable(t *testing.T) {
	for _, line := range []string{
		`[INFO] 10.0.0.1:41234 - 7 "A IN web.default.svc. udp 38" NOERROR qr,aa,rd 106 0.0001s`,
		"\x1b[32mINFO\x1b[0m started in 12 ms",
		"\x1b[90m10:02AM\x1b[0m \x1b[32mINF\x1b[0m cache warm",
		"sync done isError=false stderr=0",
		"[I] listening on :8080",
		"<6>sda1: mounted",
		"level=30 request done",
		"level=info msg=ok",
		"0 terrors, 12 mirrored",
		"onerror handler registered",
		"input value buf[e] set to 12",
		"traceback sampling at 10 percent",
		"crash report upload is off",
		`{"log":"{\"level\":30,\"msg\":\"tick\"}\n"}`,
		`{"log":"{\"PRIORITY\":\"6\",\"MESSAGE\":\"disk sda1 mounted\"}\n"}`,
		`{"log":"{\"level\":\"I\",\"msg\":\"tick\"}\n"}`,
		"unhandled promise count 0",
		"lockup period ends in 12 days",
		`{"msg":"job queued","priority":1}`,
		`{"PRIORITY":"6","MESSAGE":"disk sda1 mounted"}`,
		`{"level":"I","msg":"tick"}`,
		`{"s":3,"msg":"tick"}`,
		`{"severityNumber":9,"body":"tick"}`,
		`{"message":"Notified event","level":100,"level_name":"DEBUG"}`,
		`{"message":"Matched route","level":200,"level_name":"INFO"}`,
		`{"message":"Cache cold","level":250,"level_name":"NOTICE"}`,
		`{"severity":200,"message":"tick"}`,
	} {
		if r := decideLine(t, line); r.Action != "aggregate" {
			t.Errorf("%q: action %s, blockers %v", line, r.Action, r.Blockers)
		}
	}
}
