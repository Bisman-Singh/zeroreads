package app

import (
	"testing"

	"github.com/Bisman-Singh/zeroreads/internal/analyze"
	"github.com/Bisman-Singh/zeroreads/internal/emit"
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
