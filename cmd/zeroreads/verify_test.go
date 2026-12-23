package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/Bisman-Singh/zeroreads/internal/analyze"
	"github.com/Bisman-Singh/zeroreads/internal/app"
	"github.com/Bisman-Singh/zeroreads/internal/emit"
	"github.com/Bisman-Singh/zeroreads/internal/templating"
)

// verifyExit runs verify against one Grafana and the analysed Loki at lokiURL, with the query log and
// ruler off, on one enforced rule, and returns its exit code.
func verifyExit(t *testing.T, grafanaURL, lokiURL string, drift bool, ack ...string) int {
	t.Helper()
	dir := t.TempDir()
	collector := "receivers: {otlp: {protocols: {grpc: {}}}}\nprocessors: {batch: {}}\nexporters:\n  otlp_http/loki: {endpoint: http://loki:3100/otlp}\n" +
		"  otlp_http/metrics: {endpoint: http://prom:9090/api/v1/otlp}\nservice:\n  pipelines:\n    logs: {receivers: [otlp], processors: [batch], exporters: [otlp_http/loki]}\n"
	cfg := "loki: {url: " + lokiURL + "}\nscope: {services: [checkout]}\nevidence:\n  window: 1h\n  query_log: {enabled: false}\n  ruler: false\n" +
		"  grafana: [{url: " + grafanaURL + ", datasources: [loki]}]\n" +
		"collector: {config_files: [" + filepath.Join(dir, "collector.yaml") + "], pipeline: logs, after: batch, measure_exporters: [otlp_http/metrics],\n" +
		"  aggregate_exporters: [otlp_http/metrics], sinks: {otlp_http/loki: {loki: true}}}\npolicy: {acknowledge: [" + strings.Join(append([]string{"querylog-disabled", "ruler-not-checked"}, ack...), ", ") + "]}\n"
	for name, body := range map[string]string{"collector.yaml": collector, "zeroreads.yaml": cfg} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	c, err := app.LoadConfig(filepath.Join(dir, "zeroreads.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	drain, err := templating.DrainVersion()
	if err != nil {
		t.Fatal(err)
	}
	lang := `\Aheartbeat ok\z`
	id := analyze.Candidate{Service: "checkout", Language: lang}.ID()
	rf := &app.RulesFile{DrainVersion: drain, DrainConfigHash: c.DrainConfigHash(), LokiLabel: "service_name", Rules: []app.EnforcedRule{{
		Rule: emit.Rule{ID: id, ScopeAttr: "service.name", ScopeValue: "checkout", Language: lang, Action: "drop"}, Service: "checkout"}}}
	rules := filepath.Join(dir, "rules.json")
	if err := app.SaveRules(rules, rf); err != nil {
		t.Fatal(err)
	}
	var stderr bytes.Buffer
	args := []string{"verify", "-c", filepath.Join(dir, "zeroreads.yaml"), "-rules", rules, "-drift=" + strconv.FormatBool(drift)}
	code := run(context.Background(), args, &stderr)
	if stderr.Len() != 0 {
		t.Fatalf("exit %d with an error, not from the check itself: %q", code, stderr.String())
	}
	return code
}

// An evidence source that cannot be read is "could not check": verify exits 1 and reverts nothing,
// never 0, so a scheduled check cannot pass while Grafana is down.
func TestVerifyExitsOneWhenEvidenceIsUnreadable(t *testing.T) {
	down := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "upstream connect error", http.StatusInternalServerError)
	}))
	defer down.Close()
	if code := verifyExit(t, down.URL, "http://loki.invalid", false); code != 1 {
		t.Fatalf("exit %d, want 1", code)
	}
}

// Drift that was asked for and could not be measured also exits 1, with every reader checked and
// nothing reverted; without drift the same evidence passes.
func TestVerifyExitsOneWhenOnlyDriftIsUnmeasured(t *testing.T) {
	loki := httptest.NewServer(http.NotFoundHandler())
	defer loki.Close()
	grafana := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch p := r.URL.Path; {
		case p == "/api/orgs":
			_, _ = io.WriteString(w, `[{"id":1}]`)
		case p == "/api/datasources":
			_, _ = io.WriteString(w, `[{"uid":"loki","type":"loki","url":"`+loki.URL+`"}]`)
		case p == "/api/search", p == "/api/v1/provisioning/alert-rules":
			_, _ = io.WriteString(w, `[]`)
		case strings.HasPrefix(p, "/apis/"):
			_, _ = io.WriteString(w, `{"items":[]}`)
		case p == "/api/library-elements":
			_, _ = io.WriteString(w, `{"result":{"totalCount":0,"elements":[]}}`)
		case p == "/api/query-history":
			_, _ = io.WriteString(w, `{"result":{"totalCount":0,"queryHistory":[]}}`)
		case p == "/api/datasources/correlations":
			_, _ = io.WriteString(w, `{"correlations":[],"totalCount":0}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer grafana.Close()
	ack := "grafana-queryhistory:" + strings.TrimPrefix(grafana.URL, "http://")
	if code := verifyExit(t, grafana.URL, loki.URL, false, ack); code != 0 {
		t.Fatalf("without drift: exit %d, want 0", code)
	}
	if code := verifyExit(t, grafana.URL, loki.URL, true, ack); code != 1 {
		t.Fatalf("drift unmeasured: exit %d, want 1", code)
	}
}

// verify -o - prints the rules to deploy into a log the chart keeps. With text hidden it names them by
// ID, since their templates and languages are log lines.
func TestPrintKeepLeavesOutRuleText(t *testing.T) {
	printed := func(show bool, keep ...app.EnforcedRule) string {
		var b bytes.Buffer
		res := &app.VerifyResult{Violations: []app.Violation{{RuleID: "r-bad", Reasons: []string{"why"}}}, Keep: &app.RulesFile{Rules: keep}}
		if code, err := printVerdict(&b, res, len(keep)+1, "-", show); err != nil || code != 3 {
			t.Fatalf("exit %d, %v", code, err)
		}
		return b.String()
	}
	a := app.EnforcedRule{Rule: emit.Rule{ID: "r-a", Language: `\Acard 4111 declined\z`, Action: "drop"}, Template: "card 4111 declined"}
	c := app.EnforcedRule{Rule: emit.Rule{ID: "r-b", Language: `\Aok\z`, Action: "drop"}, Template: "ok"}
	if s := printed(false, a, c); strings.Contains(s, "4111") || !strings.Contains(s, "r-a, r-b") {
		t.Fatalf("text hidden: %q", s)
	}
	if s := printed(true, a, c); !strings.Contains(s, "card 4111 declined") || !strings.Contains(s, `"ID": "r-b"`) {
		t.Fatalf("text shown: %q", s)
	}
	if s := printed(false); !strings.Contains(s, "no other rule is left") {
		t.Fatalf("no rule kept: %q", s)
	}
}

// Whatever -o is and whether text is shown, verify prints one revert instruction, and names the rules
// to deploy or says that none is left. A deployed config that differs is said on its own, and without an
// unsafe rule there is no revert instruction.
func TestVerifyPrintsOneRevertInstruction(t *testing.T) {
	kept := app.EnforcedRule{Rule: emit.Rule{ID: "r-ok", Language: `\Aok\z`, Action: "drop"}, Template: "ok"}
	file := func(rules ...app.EnforcedRule) *app.RulesFile {
		return &app.RulesFile{LokiLabel: "service_name", Rules: rules}
	}
	whole, err := json.MarshalIndent(file(kept), "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	const (
		bad  = "verify: rule r-bad is no longer safe:\n  - why\n"
		some = bad + "verify: 1 of 2 rules must be reverted; 1 remain safe\nverify: to revert, stop enforcing r-bad"
		last = bad + "verify: 1 of 1 rules must be reverted; 0 remain safe\n" +
			"verify: to revert, stop enforcing r-bad; no other rule is left, so deploy the pipeline config without zeroreads rules\n"
		byID = ": emit and deploy the other rules, r-ok; -o FILE writes them as a rules file\n"
		diff = "verify: the deployed pipeline config is not what emit produces for these rules with this version, compared in enforce mode:\n  - a.b: differs\n"
		both = bad + "verify: 1 of 2 rules must be reverted; 1 remain safe\n" + diff +
			"verify: the revert settles that too, unless someone changed the config by hand; such a change is lost\nverify: to revert, stop enforcing r-bad"
		only = "verify: none of the 2 enforced rules is unsafe, so none has to be reverted\n" + diff +
			"verify: emitting and deploying again settles it, unless someone changed the config by hand; such a change is lost\n"
		note = "verify: log lines and query text are left out; set output.show_text: true in the config to print them\n"
	)
	type result struct {
		out        string
		show, none bool
		want       string
	}
	check := func(c result, res *app.VerifyResult, total int) {
		t.Helper()
		var b bytes.Buffer
		code, err := printVerdict(&b, res, total, c.out, c.show)
		if err != nil || code != 3 || b.String() != c.want {
			t.Errorf("-o %q, show %v, none left %v: exit %d, %v:\n%s\nwant:\n%s", c.out, c.show, c.none, code, err, b.String(), c.want)
		}
	}
	violations := []app.Violation{{RuleID: "r-bad", Reasons: []string{"why"}}}
	for _, c := range []result{
		{"-", true, false, some + ": emit and deploy the other rules, printed below as a rules file\n" + string(whole) + "\n"},
		{"-", false, false, some + byID + note},
		{"", true, false, some + byID},
		{"", false, false, some + byID},
		{"keep.json", true, false, some + ": emit and deploy the other rules, written to keep.json\n"},
		{"keep.json", false, false, some + ": emit and deploy the other rules, written to keep.json\n"},
		{"-", true, true, last},
		{"-", false, true, last},
		{"", true, true, last},
		{"", false, true, last},
		{"keep.json", true, true, last},
		{"keep.json", false, true, last},
	} {
		keep, total := file(kept), 2
		if c.none {
			keep, total = file(), 1
		}
		check(c, &app.VerifyResult{Violations: violations, Keep: keep}, total)
	}
	differs := []string{"a.b: differs"}
	for _, c := range []result{
		{"-", true, false, both + ": emit and deploy the other rules, printed below as a rules file\n" + string(whole) + "\n"},
		{"-", false, false, both + byID + note},
		{"", false, false, both + byID},
		{"keep.json", false, false, both + ": emit and deploy the other rules, written to keep.json\n"},
	} {
		check(c, &app.VerifyResult{Violations: violations, Keep: file(kept), DeployedMode: "enforce", DeployedDiffs: differs}, 2)
	}
	for _, out := range []string{"-", "", "keep.json"} {
		for _, show := range []bool{true, false} {
			check(result{out, show, false, only}, &app.VerifyResult{Keep: file(kept, kept), DeployedMode: "enforce", DeployedDiffs: differs}, 2)
		}
	}
}

// A deployed config that is not the emitted one fails verify without naming a rule unsafe: the output,
// the step summary and the JSON say to emit and deploy again. A rule with a reason of its own is the
// only one to revert, and an outage beside the difference is still named.
func TestVerifyTellsADeployedDifferenceFromAnUnsafeRule(t *testing.T) {
	down := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Retry-After", "0")
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer down.Close()
	for _, c := range []struct {
		name, grafana string
		unsafe        bool
	}{
		{name: "difference only"},
		{name: "with an unsafe rule", unsafe: true},
		{name: "with an outage", grafana: ", grafana: [{url: " + down.URL + ", datasources: [loki]}]"},
	} {
		cfg, rules, bad, ok := verifySetup(t, c.grafana)
		d := t.TempDir()
		deployed, summary, out := filepath.Join(d, "deployed.yaml"), filepath.Join(d, "summary.md"), filepath.Join(d, "verify.json")
		writeFile(t, deployed, "receivers: {otlp: {}}\n")
		t.Setenv("GITHUB_STEP_SUMMARY", summary)
		if !c.unsafe {
			rf, err := app.LoadRules(rules)
			if err != nil {
				t.Fatal(err)
			}
			rf.Rules = rf.Rules[1:]
			if err := app.SaveRules(rules, rf); err != nil {
				t.Fatal(err)
			}
		}
		var code int
		var err error
		printed := stdout(t, func() {
			code, err = runVerify(context.Background(), []string{"-c", cfg, "-rules", rules, "-drift=false", "-deployed", deployed, "-json", out})
		})
		if err != nil || code != 3 {
			t.Fatalf("%s: exit %d, %v:\n%s", c.name, code, err, printed)
		}
		md, err := os.ReadFile(summary)
		if err != nil {
			t.Fatal(err)
		}
		for _, text := range []string{printed, string(md)} {
			if strings.Count(text, "is not what emit produces for these rules with this version") != 1 || !strings.Contains(text, "unless someone changed the config by hand") {
				t.Errorf("%s: the difference is not said once with what settles it:\n%s", c.name, text)
			}
			if strings.Contains(text, "without zeroreads rules") || strings.Contains(strings.ToLower(text), "to revert") != c.unsafe || strings.Contains(text, "still safe") {
				t.Errorf("%s: revert instruction:\n%s", c.name, text)
			}
			if strings.Contains(strings.ToLower(text), "could not check") != (c.grafana != "") {
				t.Errorf("%s: what could not be checked:\n%s", c.name, text)
			}
		}
		b, err := os.ReadFile(out)
		if err != nil {
			t.Fatal(err)
		}
		var res app.VerifyResult
		if err := json.Unmarshal(b, &res); err != nil {
			t.Fatal(err)
		}
		var unsafe []string
		for _, v := range res.Violations {
			unsafe = append(unsafe, v.RuleID)
		}
		if want := map[bool]string{true: bad}[c.unsafe]; strings.Join(unsafe, ",") != want || strings.Join(res.KeepIDs, ",") != ok || len(res.DeployedDiffs) == 0 {
			t.Errorf("%s: json has violations %v, keep_ids %v, deployed_diffs %v", c.name, unsafe, res.KeepIDs, res.DeployedDiffs)
		}
	}
}

// Without a violation verify says what was checked. Drift alone unmeasured does not say the rules could
// not be checked, and rules emit leaves out are not called enforced.
func TestVerifySaysWhatWasChecked(t *testing.T) {
	dated := "verify: rule r-day holds a fixed date; emit leaves it out unless run with -include-dated, so it may not be deployed\n"
	for _, c := range []struct {
		res          app.VerifyResult
		code         int
		out, summary string
	}{
		{app.VerifyResult{}, 0, "verify: all 3 enforced rules are still safe\n", "All 3 enforced rules are still safe.\n"},
		{app.VerifyResult{Dated: []string{"r-day"}}, 0, "verify: all 3 rules in the rules file are still safe\n" + dated,
			"All 3 rules in the rules file are still safe.\n\nNote: rule r-day holds a fixed date; emit leaves it out unless run with -include-dated, so it may not be deployed.\n"},
		{app.VerifyResult{DriftUnmeasured: "loki: HTTP 404"}, 1, "verify: the readers of all 3 enforced rules were checked and none is unsafe, but drift could not be measured\n",
			"The readers of all 3 enforced rules were checked and none is unsafe, but drift could not be measured.\n\n- `loki: HTTP 404`\n"},
		{app.VerifyResult{Unchecked: []string{"loki: HTTP 500"}, DriftUnmeasured: "loki: HTTP 500"}, 1, "verify: could not check the 3 enforced rules; nothing is reverted,", "Could not check the 3 enforced rules. "},
	} {
		c.res.Keep = &app.RulesFile{}
		var b bytes.Buffer
		if code, err := printVerdict(&b, &c.res, 3, "", false); err != nil || code != c.code || !strings.HasPrefix(b.String(), c.out) {
			t.Errorf("exit %d, %v: %q, want exit %d: %q", code, err, b.String(), c.code, c.out)
		}
		if s := app.StepSummary(&c.res, 3); !strings.HasPrefix(s, "### zeroreads verify\n\n"+c.summary) {
			t.Errorf("summary %q, want %q", s, c.summary)
		}
	}
}
