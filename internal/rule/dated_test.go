package rule

import (
	"fmt"
	"regexp"
	"strings"
	"testing"
	"time"
)

// at is when the rules in these tests were made.
var at = time.Date(2026, 12, 22, 8, 30, 0, 0, time.UTC)

func TestDatedFindsFixedDates(t *testing.T) {
	cases := []struct{ language, want string }{
		{`\Alevel=info ts=2026-12-22T08:14:[0-9]{2}\.[0-9]{4,6}Z caller=engine\.go:274 msg=done\z`, "2026-12-22"},
		{`\Ats=2026-12-22T[0-9]{2}:[0-9]{2}:[0-9]{2}Z msg=ok\z`, "2026-12-22"},
		{`\A2026-12-22 08:14:[0-9]{2},[0-9]{3} INFO worker done\z`, "2026-12-22"},
		{`\A2026/12/22 08:[0-9]{2}:[0-9]{2} \[error\] upstream timed out\z`, "2026/12/22"},
		{`\A2026-12-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\+05:30 sync ok\z`, "2026-12-##"},
		{`\A[0-9]{4}-12-22 job ran\z`, "####-12-22"},
		{`\Ats=2026-12-2[12]T[0-9]{2}:[0-9]{2}Z\z`, "2026-12-2#"},
		{`\A(?:ts=2026-12-22T08:14:03Z|ts=2026-12-22T08:14:04Z) done\z`, "2026-12-22"},
		{`\Aat 20261222T0814[0-9]{2}Z done\z`, "20261222"},
		{`\A10\.0\.0\.[0-9]{1,3} - - \[22/Dec/2026:08:[0-9]{2}:[0-9]{2} \+0000\] "GET / HTTP/1\.1" 200\z`, "22/Dec/2026"},
		{`\ATue, 22 Dec 2026 08:14:[0-9]{2} GMT sent\z`, "22 Dec 2026"},
		{`\ADec [0-9]{1,2}, 2026 [0-9]{1,2}:[0-9]{2}:[0-9]{2} AM org\.example\.Main run\z`, "Dec ##, 2026"},
		{`\ADec 22 08:[0-9]{2}:[0-9]{2} host sshd\[[0-9]{3,5}\]: session opened\z`, "Dec 22 08:##"},
		{`\A[IE]1222 08:[0-9]{2}:[0-9]{2}\.[0-9]{6} +1 controller\.go:42\] synced\z`, "1222"},
		{`\A22\.12\.2026 08:14 Auftrag erledigt\z`, "22.12.2026"},
		{`\A12/22/2026 [0-9]{1,2}:[0-9]{2}:[0-9]{2} AM service started\z`, "12/22/2026"},
		{`\Ats=1797928[0-9]{3} msg=tick\z`, "1797928###"},
		{`\Ats=1797928445\.250 msg=tick\z`, "1797928445"},
		{`\A\{"ts":1797928[0-9]{6},"msg":"tick"\}\z`, "1797928######"},
		{`\Ats=17979[0-9]{5}\.[0-9]{3} msg=tick\z`, "17979#####"},
	}
	for _, c := range cases {
		if got := Dated(c.language, at); got != c.want {
			t.Errorf("Dated(%s) = %q, want %q", c.language, got, c.want)
		}
	}
}

// Forms a version or a number shares count as a date when they are recent and stand where a date does.
func TestDatedFindsDatesThatLookLikeVersions(t *testing.T) {
	cases := []struct{ language, want string }{
		{`\A2026\.12\.22 08:14:[0-9]{2} INFO worker done\z`, "2026.12.22"},
		{`\A2026\.12\.22 worker done\z`, "2026.12.22"},
		{`\Adate=2026\.12\.22 worker done\z`, "2026.12.22"},
		{`\Awrote index logs-2026\.12\.22 ok\z`, "2026.12.22"},
		{`\Awrote index "logs-app1-2026\.12\.21"\z`, "2026.12.21"},
		{`\Awrote index logs-2026\.12\.2[0-9]\z`, "2026.12.2#"},
		{`\Awrote index logs-[a-z]{3,9}-2026\.12\.22\.\z`, "2026.12.22"},
		{`\Arolled over to logs-2026\.12\.22-000001\z`, "2026.12.22"},
		{`\Arotated app-20261222\.log\z`, "20261222"},
		{`\Arotated app-20261222\.log\.gz now\z`, "20261222"},
		{`\Arotated app\.log\.20261222 now\z`, "20261222"},
		{`\Arotated app_20261222-0814[0-9]{2}\.\z`, "20261222"},
		{`\Awrote (?:logs-20261221|logs-20261222) ok\z`, "2026122#"},
		{`\A20261222 08:14:[0-9]{2}\.[0-9]{3} worker done\z`, "20261222"},
		{`\Abackup 2026_12_22 done\z`, "2026_12_22"},
		{`\Apartition events_2026_12_22 ready\z`, "2026_12_22"},
		{`\Ats=2026-356T08:[0-9]{2}:[0-9]{2}Z done\z`, "2026-356"},
		{`\Ats=2026-35[0-9]T08:14Z done\z`, "2026-35#"},
	}
	for _, c := range cases {
		if got := Dated(c.language, at); got != c.want {
			t.Errorf("Dated(%s) = %q, want %q", c.language, got, c.want)
		}
	}
}

// Near misses: versions, builds, IDs and dates of another time, any of which recurs.
func TestDatedLeavesVersionsAndNumbersAlone(t *testing.T) {
	for _, language := range []string{
		`\Aapp 2026\.12\.1 started\z`,
		`\Aapp-2026\.12\.1 started\z`,
		`\Aapp 2026\.12\.22 started\z`,
		`\Aapp v2026\.12\.22 started\z`,
		`\Aapp version=2026\.12\.22 started\z`,
		`\Arelease-2026\.12\.22 deployed\z`,
		`\Arelease 2026\.12\.22 08:14:[0-9]{2}\z`,
		`\Apulled registry/app:2026\.12\.22\z`,
		`\Aapp-2026\.12\.22-rc1 started\z`,
		`\Aapp-2026\.12\.22\.1 started\z`,
		`\Aapp-2026\.12\.22\+build started\z`,
		`\Ainstalled app-2026\.12\.22\.tar\.gz\z`,
		`\Ainstalled app-2026\.12\.22-py3\.whl\z`,
		`\Aapp-2026\.06\.01 started\z`,
		`\Aapp-2026\.13\.22 started\z`,
		`\Aapp-2026\.12\.[0-9]{1,3} started\z`,
		`\Aapp-[0-9]{4}\.12\.22 started\z`,
		`\Aaddress 10\.2026\.12\.22\z`,
		`\Aorder 20261222 placed\z`,
		`\Aorder id=20261222 placed\z`,
		`\Aorder-20269999 placed\z`,
		`\Aorder-20251222 placed\z`,
		`\Aorder-[0-9]{8} placed\z`,
		`\Aorder-202612[0-9]{2} placed\z`,
		`\Aorder-120261222 placed\z`,
		`\Aorder-202612220 placed\z`,
		`\Aorder-20261222a placed\z`,
		`\Abuild-20261222 started\z`,
		`\Areq 9f2e-20261222abcd done\z`,
		`\Amigration 2026_12_22_081422_create_users ran\z`,
		`\Asize 1_2026_12_22 bytes\z`,
		`\Asize 2026_12_225 bytes\z`,
		`\Ainvoice 2026-356 paid\z`,
		`\ACVE-2026-356 fixed\z`,
		`\Ats=2026-399T08:14Z done\z`,
		`\Ats=2026-[0-9]{3}T08:14Z done\z`,
	} {
		if got := Dated(language, at); got != "" {
			t.Errorf("Dated(%s) = %q, want no fixed date", language, got)
		}
	}
}

func TestDatedLeavesNumbersAlone(t *testing.T) {
	for _, language := range []string{
		`\Astarting zeroreads v0\.1\.3 go1\.27\.5 drain v0\.161\.0\z`,
		`\Aloki, version 3\.7\.8 \(branch: release-3\.7\.x, revision: 09e6ce2f\)\z`,
		`\Alistening on 127\.0\.0\.1:3100 and :8080, port=2026\z`,
		`\Aconnected to 10\.12\.22\.1:5432\z`,
		`\Aorder id=12345 user_id=982341 status=200 took=1222ms\z`,
		`\Aorder=1000012[0-9]{3} placed\z`,
		`\Areq=a1797928445b ok\z`,
		`\Ajob id-1797928445 and v1797928445 and build_1797928445 done\z`,
		`\Atrace_id=4bf92f3577b34da6a3ce929d0e0e4736 span_id=00f067aa0ba902b7\z`,
		`\Arequest 123e4567-e89b-12d3-a456-426614174000 done\z`,
		`\Abuild 2026 of 20261222 done\z`,
		`\Ats=2026-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z msg=ok\z`,
		`\A[0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2} INFO ok\z`,
		`\A08:14:[0-9]{2} daily backup started\z`,
		`\Acron 08:14 ran\z`,
		`\Ayou may retry in 10 1000 times\z`,
		`\Amay 10 1000 requests\z`,
		`\Aversion 1\.12\.2026 and 2026\.12\.22 released\z`,
		`\Aphone 2026-12-2234 called\z`,
		`\Aid=1797928445123456789 snowflake\z`,
		`\Aepoch 0000000000 is not now\z`,
		`\AI1222 started\z`,
		`\A[0-9]{10} anything\z`,
		`\Ats=[0-9]{13} msg=tick\z`,
		`\A(?:GET|POST) /api/v1/orders/[0-9]+ 200\z`,
	} {
		if got := Dated(language, at); got != "" {
			t.Errorf("Dated(%s) = %q, want no fixed date", language, got)
		}
	}
}

// Languages inferred the way analyze infers them: a template's lines from one sampled day hold that
// day as literal text, and from a span of months only the year.
func TestDatedOnInferredLanguages(t *testing.T) {
	formats := map[string]func(time.Time, int) string{
		"logfmt": func(ts time.Time, i int) string {
			return fmt.Sprintf("level=info ts=%s caller=engine.go:274 msg=done n=%d", ts.Format("2006-01-02T15:04:05.000000Z"), i)
		},
		"python": func(ts time.Time, i int) string {
			return fmt.Sprintf("%s,%03d INFO worker done n=%d", ts.Format("2006-01-02 15:04:05"), i%1000, i)
		},
		"klog": func(ts time.Time, i int) string {
			return fmt.Sprintf("I%s 1 controller.go:42] synced n=%d", ts.Format("0102 15:04:05.000000"), i)
		},
		"clf": func(ts time.Time, i int) string {
			return fmt.Sprintf(`10.0.0.%d - - [%s] "GET / HTTP/1.1" 200`, i%200, ts.Format("02/Jan/2006:15:04:05 -0700"))
		},
		"epoch": func(ts time.Time, i int) string {
			return fmt.Sprintf("ts=%d msg=tick n=%d", ts.Unix(), i)
		},
	}
	templates := map[string]string{
		"logfmt": "level=info ts=<*> caller=engine.go:274 msg=done n=<*>",
		"python": "<*> <*> INFO worker done n=<*>",
		"klog":   "<*> <*> <*> controller.go:42] synced n=<*>",
		"clf":    `<*> - - [<*> <*> "GET / HTTP/1.1" 200`,
		"epoch":  "ts=<*> msg=tick n=<*>",
	}
	lines := func(format string, from time.Time, step time.Duration) []string {
		var out []string
		for i := range 60 {
			out = append(out, formats[format](from.Add(time.Duration(i)*step), i))
		}
		return out
	}
	for format := range formats {
		oneDay := mustInfer(t, templates[format], lines(format, at.Add(-8*time.Hour), 7*time.Minute))
		if format == "epoch" {
			// A digit run that differs between lines is generalised whole, so only a burst within
			// seconds leaves an epoch time literal.
			if d := Dated(oneDay, at); d != "" {
				t.Errorf("epoch over one day: %s fixes %q", oneDay, d)
			}
			burst := mustInfer(t, templates[format], lines(format, at.Add(-time.Hour), 250*time.Millisecond))
			if d := Dated(burst, at); d == "" {
				t.Errorf("epoch over seconds: %s holds no fixed date", burst)
			}
			continue
		}
		if Dated(oneDay, at) == "" {
			t.Errorf("%s over one day: %s holds no fixed date", format, oneDay)
		}
		if format == "klog" || format == "clf" {
			continue // a month name or a month without a year recurs every year: fixed whatever the span
		}
		months := mustInfer(t, templates[format], lines(format, at.Add(-200*24*time.Hour), 79*time.Hour))
		if d := Dated(months, at); d != "" {
			t.Errorf("%s over months: %s fixes %q", format, months, d)
		}
	}
}

func mustInfer(t *testing.T, template string, samples []string) string {
	t.Helper()
	lang, err := Infer(template, nil, samples, DefaultOptions())
	if err != nil {
		t.Fatal(err)
	}
	re := regexp.MustCompile(lang.Regex)
	for _, s := range samples {
		if !re.MatchString(s) && len(strings.Split(s, " ")) == len(strings.Split(template, " ")) {
			t.Fatalf("%s rejects %q", lang.Regex, s)
		}
	}
	return lang.Regex
}
