package loki

import (
	"strconv"
	"testing"
	"time"
)

// taggedLine is a query's line as Loki 3.7.8 writes it: its own keys, the client's tags, then the
// size of the result.
func taggedLine(component, query, tags string) string {
	return `level=info ts=2026-12-22T01:00:00Z caller=metrics.go:285 component=` + component + ` org_id=fake latency=fast query=` + strconv.Quote(query) +
		` query_hash=1 query_type=filter range_type=range length=1h0m0s step=14s status=200 limit=100 total_entries=1 ` + tags +
		` disable_pipeline_wrappers=false has_labelfilter_before_parser=false approx_result_size=2B`
}

// readLines reads lines through the filters, as Loki applies them.
func readLines(t *testing.T, lines ...string) Result {
	t.Helper()
	r := &logReader{byComponent: map[string]executions{}, other: executions{}, foreign: map[string]int{}}
	for i, l := range lines {
		if !queryLogLine.MatchString(l) {
			continue
		}
		own, rest := filters["own"](l), filters["notOwn"](l)
		if own == rest {
			t.Fatalf("own %v, not own %v: %s", own, rest, l)
		}
		read := r.line
		if own {
			read = r.ownLine
		}
		if err := read(Entry{TS: time.Unix(int64(i+1), 0), Line: l}); err != nil {
			t.Fatal(err)
		}
	}
	return r.result()
}

// tagSets are tags named after every key the query log is read by.
var tagSets = []string{
	"source=team",
	"source=team caller=billing-cron",
	"caller=",
	"component=ruler",
	"component=ruler caller=c",
	"query=1",
	"query=",
	"query_type=stats",
	"query_type=labels",
	"query_type=volume step=1 limit=1",
	`msg="starting to tail logs"`,
	`msg="starting to tail logs" selectors=other`,
	"path=_loki_api_v1_patterns param_query=1",
	"status=1 step=1 limit=1 api=x",
	"source=team source=zeroreads",
	"source=zeroreads source=team",
	"source=zeroreads source=team caller=c",
}

// A client may call its tags anything. Whatever they are called, its query is one reader, with the
// text and the component Loki wrote.
func TestTagsNeverChangeAQuery(t *testing.T) {
	const query = `{service_name="checkout"} |= "cache refresh"`
	for _, tags := range tagSets {
		res := readLines(t, taggedLine("frontend", query, tags))
		if len(res.Queries) != 1 || res.Queries[0].Query != query || res.Queries[0].Component != "frontend" || res.Queries[0].Type != "filter" ||
			res.Metadata+res.Unparsed+res.Tails+res.Patterns != 0 || res.Lines != 1 || res.Oldest.IsZero() {
			t.Errorf("%s: %+v", tags, res)
		}
	}
}

// The analyzer's tag beside tags of other names is still checked against what the analyzer sends.
func TestTagsNeverHideAnotherClientsUseOfTheTag(t *testing.T) {
	for _, tags := range []string{"source=zeroreads", "source=zeroreads caller=c", "source=zeroreads component=ruler", "source=zeroreads query=1",
		"source=zeroreads query_type=stats", `source=zeroreads msg="starting to tail logs" selectors=x`} {
		if res := readLines(t, taggedLine("frontend", `{app="payments", env="prod"}`, tags)); res.Foreign != 1 {
			t.Errorf("%s: %+v", tags, res)
		}
	}
}

// A line without a component of its own does not take one from a tag, so it is never taken for the
// ruler's.
func TestComponentIsOnlyLokis(t *testing.T) {
	res := readLines(t, `level=info caller=metrics.go:285 org_id=fake query="{a=\"b\"}" query_type=filter status=200 component=ruler`)
	if len(res.Queries) != 1 || res.Queries[0].Component != "" {
		t.Fatalf("%+v", res)
	}
}

// Only the volume request itself reads the index alone: tags do not make another volume line one.
func TestTagsNeverMakeAVolumeRequest(t *testing.T) {
	const line = `level=info caller=metrics.go:576 org_id=fake latency=fast query_type=volume query="{a=\"b\"}" length=1h0m0s status=200`
	if res := readLines(t, line+" step=1 limit=1"); res.Metadata != 0 || len(res.Queries) != 1 {
		t.Fatalf("%+v", res)
	}
}
