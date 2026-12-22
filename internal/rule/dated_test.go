package rule

import (
	"fmt"
	"regexp"
	"regexp/syntax"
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

// dateForms are lines with a date in every form that counts, as time layouts.
var dateForms = map[string]string{
	"iso":           "2006-01-02 15:04:05 INFO job done",
	"iso slashes":   "2006/01/02 15:04:05 INFO job done",
	"basic":         "20060102T1504 job done",
	"compact":       "20060102 15:04:05 job done",
	"klog":          "I0102 15:04:05.000000 job.go] job done",
	"syslog":        "Jan 02 15:04:05 host job done",
	"clf date":      "02/Jan/2006 job done",
	"dashed name":   "02-Jan-2006 job done",
	"rfc1123":       "Mon, 02 Jan 2006 15:04:05 GMT job done",
	"month first":   "Jan 2, 2006 job done",
	"day dots":      "02.01.2006 15:04 job done",
	"us":            "1/2/2006 15:04 job done",
	"dots":          "2006.01.02 15:04:05 job done",
	"index":         "wrote index logs-2006.01.02 ok",
	"index compact": "wrote index logs-20060102 ok",
	"file":          "rotated app-20060102.log ok",
	"rotated":       "rotated app.log.20060102 ok",
	"underscores":   "partition events_2006_01_02 ready",
}

// A window of a day holds two dates, and on the first of a month they differ in every digit that
// matters. The rule matches only those two, so it is dated on every day of the year.
func TestDatedOverMidnight(t *testing.T) {
	var days []time.Time
	for m := range 26 {
		days = append(days, time.Date(2026, time.Month(1+m), 1, 10, 0, 0, 0, time.UTC))
	}
	for _, d := range [][3]int{{2028, 2, 29}, {2028, 3, 1}, {2026, 12, 22}, {2026, 12, 10}, {2026, 12, 20}, {2026, 10, 10}, {2026, 7, 2}, {2026, 12, 31}} {
		days = append(days, time.Date(d[0], time.Month(d[1]), d[2], 10, 0, 0, 0, time.UTC))
	}
	for name, layout := range dateForms {
		for _, now := range days {
			var lines []string
			for k := range 480 {
				lines = append(lines, now.Add(-time.Duration(k)*3*time.Minute).Format(layout))
			}
			language := mustInfer(t, lines[0], lines)
			if name == "basic" {
				// A date joined to its time varies too much to be listed, and digits stand for it.
				language = `\A(?:` + now.AddDate(0, 0, -1).Format("20060102") + `|` + now.Format("20060102") + `)T[0-9]{4} job done\z`
			}
			if Dated(language, now) == "" {
				t.Errorf("%s on %s: %s holds no fixed date", name, now.Format("2006-01-02"), language)
			}
		}
	}
}

// The names of what is listed, and what is listed with something that has no date.
func TestDatedListsOfAlternatives(t *testing.T) {
	first := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	year := `(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)`
	for _, c := range []struct{ language, want string }{
		{`\A(?:2026-11-30|2026-12-01) [0-9]{2}:[0-9]{2} job done\z`, "2026-11-30 or 2026-12-01"},
		{`\A(?:GET|POST|PUT) (?:2026-11-30|2026-12-01) (?:ok|done)\z`, "2026-11-30 or 2026-12-01"},
		{`\A(?:Dec|Nov) (?:01|30) [0-9]{2}:[0-9]{2}:[0-9]{2} host job\z`, "Dec ## ##:## or Nov ## ##:##"},
		{`\A(?:Jul|Jun) (?:01|30) [0-9]{2}:[0-9]{2}:[0-9]{2} host job\z`, "Jul ## ##:## or Jun ## ##:##"},
		{`\A(?:2026-11-28|2026-11-29|2026-11-30|2026-12-01) job\z`, "2026-11-2# or 2026-11-30 or 2026-12-01"},
		{`\A(?:logs-2026\.11\.30|logs-2026\.12\.01) ok\z`, "2026.11.30 or 2026.12.01"},
		{`\A(?:Mon,|Tue,) (?:01|30) (?:Dec|Nov) 2026 job\z`, "## Dec 2026 or ## Nov 2026"},

		// One alternative without a date matches lines of any day.
		{`\A(?:2026-11-30|2026-12-01|today) job done\z`, ""},
		{`\A(?:2026-11-30|2026-12-01|1999-1) job done\z`, ""},
		{`\A(?:2026-11-30|2026-12-01)? job done\z`, ""},
		{`\A(?:logs-2026\.12\.01|logs-current) ok\z`, ""},
		// Versions and numbers stay what they are when listed.
		{`\A(?:v2026\.11\.30|v2026\.12\.01) started\z`, ""},
		{`\Aapp (?:2026\.11\.30|2026\.12\.01) started\z`, ""},
		{`\Aapp-(?:2026\.12\.1|2026\.11\.9) started\z`, ""},
		{`\Aorder (?:20261130|20261201) placed\z`, ""},
		{`\A(?:order-20261130|order-20269999) placed\z`, ""},
		{`\Ainvoice (?:2026-334|2026-335) paid\z`, ""},
		{`\A(?:1\.27\.5|3\.7\.8) started\z`, ""},
		{`\A(?:10\.12\.22\.1|10\.11\.30\.2):5432 up\z`, ""},
		{`\A(?:Jan|Feb) report sent\z`, ""},
		{`\A(?:Mon|Tue) (?:08|09):[0-9]{2} job\z`, ""},
		{`\A(?:GET|POST|PUT) /(?:a|b|c) (?:200|201|204)\z`, ""},
		// Every month of an open year comes round again.
		{`\A` + year + ` [0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2} host job\z`, ""},
		{`\A[0-9]{4}-(?:01|02|03|04|05|06|07|08|09|10|11|12)-[0-9]{2} job\z`, ""},
		{`\A[0-9]{2} ` + year + ` 2026 job\z`, "## Jan 2026 or ## Feb 2026 or 10 more"},
	} {
		if got := Dated(c.language, first); got != c.want {
			t.Errorf("Dated(%s) = %q, want %q", c.language, got, c.want)
		}
	}
}

// A window of a week over the first of a month lists up to eight dates.
func TestDatedOverAWeek(t *testing.T) {
	for name, layout := range dateForms {
		if name == "basic" {
			continue // joined to its time, it is not listed
		}
		for m := range 13 {
			for _, day := range []int{1, 4, 7} {
				now := time.Date(2026, time.Month(1+m), day, 10, 0, 0, 0, time.UTC)
				var lines []string
				for k := range 7 * 96 {
					lines = append(lines, now.Add(-time.Duration(k)*15*time.Minute).Format(layout))
				}
				if language := mustInfer(t, lines[0], lines); Dated(language, now) == "" {
					t.Errorf("%s on %s: %s holds no fixed date", name, now.Format("2006-01-02"), language)
				}
			}
		}
	}
}

// Many lists of many values are given up on, not multiplied out.
func TestDatedIsBounded(t *testing.T) {
	var values []string
	for i := range 16 {
		values = append(values, fmt.Sprintf("2026-%02d-%02d", 1+i%12, 1+i))
	}
	list := `(?:` + strings.Join(values, "|") + `)`
	start := time.Now()
	Dated(`\A`+strings.Repeat(`(?:x|y|z)-?`+strings.ReplaceAll(list, "2026-", "n")+" ", 60)+`\z`, at)
	Dated(`\A`+strings.Repeat("(?:"+strings.Repeat("(?:a|b)", 30)+"|c) ", 60)+`\z`, at)
	if took := time.Since(start); took > 20*time.Second {
		t.Fatalf("took %s", took)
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

// The text looked at for listed dates grows with the number of lists, and none is looked at when there
// is no digit near them. A list beside a long text still finds its date.
func TestListedDatesLookNearTheLists(t *testing.T) {
	read := func(unit string, n int) int {
		re, err := syntax.Parse(`\A`+strings.Repeat(unit, n)+`\z`, syntax.Perl)
		if err != nil {
			t.Fatal(err)
		}
		d := dateLists{at: at}
		if got := d.find(partsOf(re)); got != "" {
			t.Fatalf("%s: a date %q", unit, got)
		}
		return d.tried
	}
	if n := read("(?:ok|no) ", 800); n != 0 {
		t.Errorf("words: %d bytes looked at", n)
	}
	if few, many := read("(?:ok|no) 7 ", 200), read("(?:ok|no) 7 ", 800); few == 0 || many > 5*few {
		t.Errorf("numbers: %d bytes looked at for 200 lists, %d for 800", few, many)
	}
	filler := strings.Repeat("(?:ok|no) some text ", 100)
	if got := Dated(`\A`+filler+`(?:Nov|Dec) (?:30|01) 2026 `+filler+`\z`, at); !strings.Contains(got, "Nov ## 2026") {
		t.Errorf("a date among long text: %q", got)
	}
}
