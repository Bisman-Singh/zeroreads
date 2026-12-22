package app

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Bisman-Singh/zeroreads/internal/analyze"
	"github.com/Bisman-Singh/zeroreads/internal/emit"
	"github.com/Bisman-Singh/zeroreads/internal/templating"
)

// verify re-checks a rule with the same reading of each query as analyze: a query without a stream
// selector reads no line; one that does not parse still reads everything.
func TestVerifyQueryWithoutSelectorReadsNothing(t *testing.T) {
	rf := &RulesFile{LokiLabel: "service_name"}
	r := EnforcedRule{Rule: emit.Rule{ID: "r-x", Language: `\AINFO heartbeat ok\z`, Action: "aggregate"}, Service: "checkout"}
	queries := parseQueries([]analyze.UsageQuery{{Source: "loki-querylog", Origin: "query-log (frontend)", Expr: `vector(1)+vector(1)`}})
	reasons, err := rf.readersOf(r, queries, nil, nil)
	if err != nil || len(reasons) != 0 {
		t.Fatalf("reasons %v, err %v", reasons, err)
	}
	queries = parseQueries([]analyze.UsageQuery{{Source: "grafana", Origin: "p", Expr: `vector($x)`}})
	if reasons, err = rf.readersOf(r, queries, nil, nil); err != nil || len(reasons) != 1 {
		t.Fatalf("reasons %v, err %v", reasons, err)
	}
}

// logLine is one line of Loki's own logs in a fake Loki.
type logLine struct {
	ts   time.Time
	line string
}

// fakeOwnLogs answers query_range as Loki does for its own logs: the lines with start <= ts < end,
// oldest first, at most limit. Every line stands for a line the query-log selector matches.
func fakeOwnLogs(t *testing.T, lines []logLine) *httptest.Server {
	t.Helper()
	sort.Slice(lines, func(i, j int) bool { return lines[i].ts.Before(lines[j].ts) })
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/loki/api/v1/query_range" {
			t.Errorf("unexpected request %s", r.URL)
			http.NotFound(w, r)
			return
		}
		q := r.URL.Query()
		start, _ := strconv.ParseInt(q.Get("start"), 10, 64)
		end, _ := strconv.ParseInt(q.Get("end"), 10, 64)
		limit, _ := strconv.Atoi(q.Get("limit"))
		var values [][2]string
		for _, l := range lines {
			if ns := l.ts.UnixNano(); ns >= start && ns < end && len(values) < limit {
				values = append(values, [2]string{strconv.FormatInt(ns, 10), l.line})
			}
		}
		result := []any{}
		if len(values) > 0 {
			result = append(result, map[string]any{"stream": map[string]string{"service_name": "loki"}, "values": values})
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"status": "success", "data": map[string]any{"resultType": "streams", "result": result}})
	}))
	t.Cleanup(srv.Close)
	return srv
}

// queriesEvery is a query-log line for an unrelated query every step from from until to: a query
// log with no silent stretch.
func queriesEvery(from, to time.Time, step time.Duration) []logLine {
	var out []logLine
	for ts := from; ts.Before(to); ts = ts.Add(step) {
		out = append(out, logLine{ts, `level=info ts=` + ts.UTC().Format(time.RFC3339Nano) + ` caller=metrics.go:285 component=frontend org_id=fake latency=fast query="{service_name=\"auth\"}" query_type=limited range_type=range length=1h status=200`})
	}
	return out
}

// verifyConfig is a config for the Loki at url whose query log is read from {service_name="loki"}
// over 24h, with the gaps no test can close acknowledged.
func verifyConfig(t *testing.T, url string) *Config {
	t.Helper()
	dir := t.TempDir()
	collector := "receivers: {otlp: {protocols: {grpc: {}}}}\nexporters: {otlp_http/loki: {endpoint: http://loki/otlp}}\n" +
		"service: {pipelines: {logs: {receivers: [otlp], exporters: [otlp_http/loki]}}}\n"
	cfg := fmt.Sprintf(`loki: {url: %s}
evidence:
  window: 24h
  query_log: {enabled: true, selector: '{service_name="loki"}', prove_live: false}
  ruler: false
collector: {config_files: [%s], pipeline: logs, sinks: {otlp_http/loki: {loki: true}}}
policy: {acknowledge: [ruler-not-checked, grafana-not-configured, querylog-not-proven, querylog-window]}
`, url, filepath.Join(dir, "collector.yaml"))
	for name, body := range map[string]string{"collector.yaml": collector, "zeroreads.yaml": cfg} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	c, err := LoadConfig(filepath.Join(dir, "zeroreads.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// rulesFor is a rules file analyze could have written under c with these rules.
func rulesFor(t *testing.T, c *Config, rules ...EnforcedRule) *RulesFile {
	t.Helper()
	v, err := templating.DrainVersion()
	if err != nil {
		t.Fatal(err)
	}
	return &RulesFile{DrainVersion: v, DrainConfigHash: c.DrainConfigHash(), LokiLabel: c.Scope.LokiLabel, Rules: rules}
}

func enforced(id, service, language string) EnforcedRule {
	return EnforcedRule{Rule: emit.Rule{ID: id, ScopeAttr: "service.name", ScopeValue: service, Language: language, Action: "aggregate"}, Service: service}
}

// violations maps each failing rule to its reasons, joined.
func violations(res *VerifyResult) map[string]string {
	out := map[string]string{}
	for _, v := range res.Violations {
		out[v.RuleID] = strings.Join(v.Reasons, "; ")
	}
	return out
}

// A rule over klog warning lines fails verify: the error-like check runs on every enforced rule,
// whatever pattern it was analysed under.
func TestVerifyFailsErrorLikeRules(t *testing.T) {
	now := time.Now()
	srv := fakeOwnLogs(t, queriesEvery(now.Add(-24*time.Hour), now, 30*time.Minute))
	c := verifyConfig(t, srv.URL)
	rf := rulesFor(t, c,
		enforced("r-klog", "kubelet", `\AW1221 10:02:11\.123456 +1 controller\.go:123\] Retrying sync of default/web\z`),
		enforced("r-beat", "checkout", `\AINFO heartbeat ok\z`))
	res, err := Verify(context.Background(), c, rf, now, VerifyOptions{})
	if err != nil {
		t.Fatal(err)
	}
	v := violations(res)
	if !strings.Contains(v["r-klog"], "error-like") || len(v) != 1 || len(res.Keep.Rules) != 1 || res.Keep.Rules[0].ID != "r-beat" {
		t.Fatalf("violations %v, keep %+v", v, res.Keep.Rules)
	}
}

// Lines of Loki's own logs, shaped as Loki 3.7.8 writes them. The tail line is query-log evidence;
// the flush line is not.
const (
	tailLine  = `level=info ts=2026-12-21T10:02:11.123456Z caller=tail.go:110 org_id=fake msg="starting to tail logs" selectors="{service_name=\"checkout\"}"`
	tailLang  = `\Alevel=info ts=2026-12-2[0-9]T[0-9:.]+Z caller=tail\.go:110 org_id=fake msg="starting to tail logs" selectors="\{service_name=\\"checkout\\"\}"\z`
	flushLang = `\Alevel=info ts=2026-12-2[0-9]T[0-9:.]+Z caller=flush\.go:285 component=ingester msg="flushing stream" total_comp=[0-9]+ avg_comp=[0-9]+\z`
)

// The query-log lines zeroreads reads its evidence from are read: a rule over them would remove the
// evidence of every read they record. Other lines of the same streams are not.
func TestQueryLogLinesAreRead(t *testing.T) {
	now := time.Now()
	srv := fakeOwnLogs(t, queriesEvery(now.Add(-24*time.Hour), now, 30*time.Minute))
	c := verifyConfig(t, srv.URL)
	queries, scoped, gaps := c.evidence(context.Background(), now, []string{"loki"}, &Report{})
	tail := analyze.Candidate{Service: "loki", Scope: map[string]string{"service_name": "loki"}, Template: "tail", Language: tailLang,
		Lines: 100, Bytes: 9000, Window: 24 * time.Hour}
	flush := tail
	flush.Template, flush.Language = "flush", flushLang
	pol := analyze.DefaultPolicy()
	pol.Acknowledged = c.Policy.Acknowledge
	recs, err := analyze.Decide([]analyze.Candidate{tail, flush}, queries, scoped, gaps, pol)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range recs {
		read := len(r.Readers) == 1 && r.Readers[0].Source == "zeroreads"
		if want := r.Candidate.Template == "tail"; read != want || (r.Action == "none") != want {
			t.Errorf("%s: action %s, readers %+v, blockers %v", r.Candidate.Template, r.Action, r.Readers, r.Blockers)
		}
	}
}

// verify fails a rule over the query-log lines, so enforcing one is reverted.
func TestVerifyFailsRuleOverQueryLogLines(t *testing.T) {
	now := time.Now()
	srv := fakeOwnLogs(t, append(queriesEvery(now.Add(-24*time.Hour), now, 30*time.Minute), logLine{now.Add(-time.Hour), strings.ReplaceAll(tailLine, "checkout", "auth")}))
	c := verifyConfig(t, srv.URL)
	rf := rulesFor(t, c, enforced("r-tail", "loki", tailLang), enforced("r-flush", "loki", flushLang), enforced("r-beat", "checkout", `\AINFO heartbeat ok\z`))
	res, err := Verify(context.Background(), c, rf, now, VerifyOptions{})
	if err != nil {
		t.Fatal(err)
	}
	v := violations(res)
	if !strings.Contains(v["r-tail"], "zeroreads evidence.query_log reads these lines") || len(v) != 1 || len(res.Keep.Rules) != 2 {
		t.Fatalf("violations %v, keep %+v", v, res.Keep.Rules)
	}
}

// A hole in the query log is a gap, wherever it is in the window: the log cannot say who read
// the lines then. A quiet night is not.
func TestQueryLogHoleIsAGap(t *testing.T) {
	now := time.Now()
	from := now.Add(-24 * time.Hour)
	for _, c := range []struct {
		hole time.Duration
		gap  bool
	}{{20 * time.Hour, true}, {7 * time.Hour, true}, {5 * time.Hour, false}} {
		lines := append(queriesEvery(from, from.Add(time.Hour), 10*time.Minute), queriesEvery(from.Add(time.Hour+c.hole), now, 10*time.Minute)...)
		srv := fakeOwnLogs(t, lines)
		cfg := verifyConfig(t, srv.URL)
		_, _, gaps := cfg.evidence(context.Background(), now, []string{"checkout"}, &Report{})
		var silent []string
		for _, g := range gaps {
			if g.Key == "querylog-silent" {
				silent = append(silent, g.Reason)
			}
		}
		if (len(silent) == 1) != c.gap || len(silent) > 1 {
			t.Fatalf("hole %s: querylog-silent gaps %v", c.hole, silent)
		}
		res, err := Verify(context.Background(), cfg, rulesFor(t, cfg, enforced("r-beat", "checkout", `\AINFO heartbeat ok\z`)), now, VerifyOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if failed := strings.Contains(violations(res)["r-beat"], "querylog-silent"); failed != c.gap {
			t.Fatalf("hole %s: violations %v", c.hole, violations(res))
		}
	}
}

// verifySetup is a config reading the query log and ruler from lokiURL and the stored queries
// from grafanaURL, and two enforced checkout rules made under it.
func verifySetup(t *testing.T, lokiURL, grafanaURL string, proveLive bool) (*Config, *RulesFile) {
	t.Helper()
	dir := t.TempDir()
	collector := "receivers: {otlp: {protocols: {grpc: {}}}}\nprocessors: {batch: {}}\nexporters:\n  otlp_http/loki: {endpoint: http://loki:3100/otlp}\n" +
		"  otlp_http/metrics: {endpoint: http://prom:9090/api/v1/otlp}\nservice:\n  pipelines:\n    logs: {receivers: [otlp], processors: [batch], exporters: [otlp_http/loki]}\n"
	cfg := "loki: {url: " + lokiURL + "}\nscope: {services: [checkout]}\nevidence:\n  window: 1h\n" +
		"  query_log: {enabled: true, selector: '{service_name=\"loki\"}', prove_live: " + strconv.FormatBool(proveLive) + "}\n  ruler: true\n" +
		"  grafana: [{url: " + grafanaURL + ", datasources: [loki]}]\n" +
		"collector: {config_files: [" + filepath.Join(dir, "collector.yaml") + "], pipeline: logs, after: batch, measure_exporters: [otlp_http/metrics],\n" +
		"  aggregate_exporters: [otlp_http/metrics], sinks: {otlp_http/loki: {loki: true}}}\npolicy: {acknowledge: [querylog-not-proven, querylog-window]}\n"
	for name, body := range map[string]string{"collector.yaml": collector, "zeroreads.yaml": cfg} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	c, err := LoadConfig(filepath.Join(dir, "zeroreads.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	drain, err := templating.DrainVersion()
	if err != nil {
		t.Fatal(err)
	}
	rule := func(id, lang string) EnforcedRule {
		return EnforcedRule{Rule: emit.Rule{ID: id, ScopeAttr: "service.name", ScopeValue: "checkout", Language: lang, Action: "drop"}, Service: "checkout"}
	}
	return c, &RulesFile{DrainVersion: drain, DrainConfigHash: c.DrainConfigHash(), LokiLabel: "service_name",
		Rules: []EnforcedRule{rule("hb", `\Aheartbeat ok\z`), rule("cache", `\Acache refresh done\z`)}}
}

// queryLogLoki is a Loki with no ruler rules whose query log holds the given user queries.
func queryLogLoki(t *testing.T, queries ...string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/loki/api/v1/rules":
			http.Error(w, "no rule groups found", http.StatusNotFound)
		case "/loki/api/v1/query_range":
			var values [][]string
			ts := time.Now().Add(-time.Minute)
			start, _ := strconv.ParseInt(r.URL.Query().Get("start"), 10, 64)
			end, _ := strconv.ParseInt(r.URL.Query().Get("end"), 10, 64)
			for i, q := range queries {
				if at := ts.Add(time.Duration(i)).UnixNano(); at >= start && at < end && strings.Contains(r.URL.Query().Get("query"), "!~") {
					values = append(values, []string{strconv.FormatInt(at, 10), `level=info caller=metrics.go:285 component=frontend org_id=fake query_type=filter query=` + strconv.Quote(q)})
				}
			}
			json.NewEncoder(w).Encode(map[string]any{"status": "success", "data": map[string]any{"resultType": "streams", "result": []any{
				map[string]any{"stream": map[string]string{"service_name": "loki"}, "values": values}}}})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func down(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "upstream connect error", http.StatusInternalServerError)
	}))
	t.Cleanup(srv.Close)
	return srv
}

// Found by the 0.1.2 reviews: with Grafana unreachable, verify said "8 of 8 rules must be reverted";
// following it mid-incident sends every removed line back. An outage is a check that failed.
func TestVerifyGrafanaOutageRevertsNothing(t *testing.T) {
	c, rf := verifySetup(t, queryLogLoki(t).URL, down(t).URL, false)
	res, err := Verify(context.Background(), c, rf, time.Now(), VerifyOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Violations) != 0 || len(res.Keep.Rules) != 2 {
		t.Fatalf("an outage is not a reason to revert: %+v", res.Violations)
	}
	if len(res.Unchecked) != 1 || !strings.Contains(res.Unchecked[0], "grafana-unreadable") || !strings.Contains(res.Unchecked[0], "HTTP 500") {
		t.Fatalf("the cause must be named: %q", res.Unchecked)
	}
	if s := StepSummary(res, 2); !strings.Contains(s, "Could not check the 2 enforced rules") || strings.Contains(s, "no longer safe") {
		t.Fatalf("summary:\n%s", s)
	}
}

// Loki itself down: the proofs, the query log and the ruler all fail to answer.
func TestVerifyLokiOutageRevertsNothing(t *testing.T) {
	c, rf := verifySetup(t, down(t).URL, queryLogLoki(t).URL, true)
	res, err := Verify(context.Background(), c, rf, time.Now(), VerifyOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Violations) != 0 {
		t.Fatalf("an outage is not a reason to revert: %+v", res.Violations)
	}
	for _, key := range []string{"querylog-not-live", "querylog-tail-not-visible", "querylog-patterns-not-visible", "querylog-unreadable", "ruler-unreadable"} {
		if !strings.Contains(strings.Join(res.Unchecked, "\n"), `"`+key+`"`) {
			t.Fatalf("%s missing from %q", key, res.Unchecked)
		}
	}
}

// A reader found in the evidence that could be read still fails its rule, and only that rule.
func TestVerifyOutageKeepsProvenReaders(t *testing.T) {
	c, rf := verifySetup(t, queryLogLoki(t, `{service_name="checkout"} |= "heartbeat"`).URL, down(t).URL, false)
	res, err := Verify(context.Background(), c, rf, time.Now(), VerifyOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Violations) != 1 || res.Violations[0].RuleID != "hb" || len(res.Violations[0].Reasons) != 1 || !strings.Contains(res.Violations[0].Reasons[0], "reads these lines") {
		t.Fatalf("violations: %+v", res.Violations)
	}
	if len(res.Keep.Rules) != 1 || len(res.Unchecked) != 1 {
		t.Fatalf("keep %d, unchecked %q", len(res.Keep.Rules), res.Unchecked)
	}
}
