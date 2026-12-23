package app

import (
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
