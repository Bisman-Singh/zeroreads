package app

import (
	"strings"
	"testing"
)

// Datasource UIDs are unique per Grafana org only. Org 1's "loki" is the analysed Loki; org 2's
// "loki" is another one.
func TestDatasourceUIDsArePerOrg(t *testing.T) {
	c := &Config{}
	c.Loki.URL = "http://loki:3100"
	byOrg := map[int64]map[string]string{1: {"loki": "http://loki:3100"}, 2: {"loki": "http://other:3100"}}
	// other_datasources names a UID with no org: it cannot hide org 1's datasource at exactly loki.url.
	want, gaps := c.analysedDatasources(GrafanaConfig{Datasources: []string{"main"}, OtherDatasources: []string{"loki"}}, byOrg)
	if !want.reads(1, "loki") || want.reads(2, "loki") || len(gaps) != 0 {
		t.Errorf("org 1 reads %v, org 2 reads %v, gaps %v", want.reads(1, "loki"), want.reads(2, "loki"), gaps)
	}
	if !want.reads(2, "main") || !want.reads(3, "*") {
		t.Errorf("a listed datasource and an unresolved one read the analysed Loki in every org")
	}
}

// Without other_datasources, org 2's "loki" is unmapped in every run, whatever the map order.
func TestUnmappedDatasourceGapIsDeterministic(t *testing.T) {
	c := &Config{}
	c.Loki.URL = "http://loki:3100"
	byOrg := map[int64]map[string]string{1: {"loki": "http://loki:3100"}, 2: {"loki": "http://other:3100"}}
	seen := map[int]int{}
	for i := 0; i < 200; i++ {
		want, gaps := c.analysedDatasources(GrafanaConfig{Datasources: []string{"main"}}, byOrg)
		if !want.reads(1, "loki") || !want.reads(2, "loki") {
			t.Fatalf("both orgs' loki must count: an unmapped datasource reads until mapped")
		}
		seen[len(gaps)]++
	}
	if len(seen) != 1 || seen[1] != 200 {
		t.Errorf("gaps->runs %v, want the unmapped gap in all 200 runs", seen)
	}
}

// other_datasources names a UID with no org. When orgs have that UID at different URLs, other than
// loki.url, which datasource it declares is unknown: each of them counts as reading the analysed Loki
// and the gap names them. The same URL in every org is one datasource, and stays declared.
func TestOtherDatasourceUIDAtDifferentURLsAcrossOrgs(t *testing.T) {
	c := &Config{}
	c.Loki.URL = "http://loki:3100"
	g := GrafanaConfig{Datasources: []string{"main"}, OtherDatasources: []string{"archive"}}
	for _, run := range []struct {
		name  string
		byOrg map[int64]map[string]string
		reads bool
	}{
		{"different URLs", map[int64]map[string]string{1: {"archive": "http://archive-loki:3100"}, 2: {"archive": "http://loki-gateway.monitoring"}}, true},
		{"one URL", map[int64]map[string]string{1: {"archive": "http://archive-loki:3100"}, 2: {"archive": "http://archive-loki:3100/"}}, false},
		{"one org", map[int64]map[string]string{1: {"archive": "http://archive-loki:3100"}}, false},
	} {
		want, gaps := c.analysedDatasources(g, run.byOrg)
		for org := range run.byOrg {
			if want.reads(org, "archive") != run.reads {
				t.Errorf("%s: org %d archive reads %v", run.name, org, !run.reads)
			}
		}
		switch {
		case !run.reads && len(gaps) != 0:
			t.Errorf("%s: gaps %+v", run.name, gaps)
		case run.reads && (len(gaps) != 1 || gaps[0].Key != "grafana-datasource-unmapped" ||
			!strings.Contains(gaps[0].Reason, "archive (org 1, http://archive-loki:3100), archive (org 2, http://loki-gateway.monitoring)") ||
			!strings.Contains(gaps[0].Reason, "different URLs in different orgs")):
			t.Errorf("%s: gaps %+v", run.name, gaps)
		}
	}
	// An unmapped datasource and an unsure one are both named, each with its own reason.
	_, gaps := c.analysedDatasources(g, map[int64]map[string]string{1: {"archive": "http://a:3100", "x": "http://x:3100"}, 2: {"archive": "http://b:3100"}})
	if len(gaps) != 1 || !strings.Contains(gaps[0].Reason, "neither datasources nor other_datasources, so their queries count as reading the analysed Loki: x (org 1") ||
		!strings.Contains(gaps[0].Reason, "; these other_datasources UIDs") {
		t.Errorf("gaps %+v", gaps)
	}
}
