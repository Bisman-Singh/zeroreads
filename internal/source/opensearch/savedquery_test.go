package opensearch

import (
	"slices"
	"strings"
	"testing"
)

// A stored PPL or SQL query names its indices after FROM or source, with or without a space. One whose
// names cannot be read may read every index.
func TestSavedQuerySources(t *testing.T) {
	for query, want := range map[string]string{
		"SELECT * FROM other-app":                                  "other-app",
		"SELECT * FROM`other-app`":                                 "other-app",
		"SELECT * FROM\"other-app\" x":                             "other-app",
		"SELECT * FROM/**/other-app":                               "other-app",
		"SELECT * FROM/* a * b **/ other-app/* ' */ LIMIT 5":       "other-app",
		"SELECT * from -- the 'app\n other-app":                    "other-app",
		"SELECT * FROM # app\n other-app":                          "other-app",
		"SELECT *FROM other-app":                                   "other-app",
		"SELECT 1FROM other-app":                                   "other-app",
		"SELECT \"a\"FROM other-app":                               "other-app",
		"SELECT 5 --1 FROM other-app":                              "other-app",
		"SELECT * FROM a x , `b` AS y,c WHERE d IN (1, 2)":         "a,b,c",
		"SELECT * FROM a,FROM b":                                   "a,b",
		"SELECT * FROM `a,b`":                                      "a,b",
		"SELECT * FROM cat.`other-app`":                            "cat.other-app",
		"SELECT * FROM .hidden":                                    ".hidden",
		"SELECT * FROM (SELECT * FROM`other-app`) t":               "other-app",
		"SELECT * FROM((a))":                                       "a",
		"SELECT `a'b` FROM c WHERE d = 'e' ORDER BY `f'g`, h":      "c",
		"source/**/=/**/other-app | head 5":                        "other-app",
		"| where msg = 'from' and a = 'source='":                   "",
		"| where from = 'x@example.com' | fields from, to":         every,
		"| where `from` = 'x@example.com'":                         "",
		"search source=a, b | where index = 3":                     "3,a,b",
		"SELECT * FROM":                                            every,
		"SELECT * FROM;":                                           every,
		"SELECT * FROM*":                                           every,
		"SELECT * FROM.x":                                          every,
		"SELECT * FROM ``":                                         every,
		"SELECT * FROM /* other-app":                               every,
		"SELECT * FROM 'other-app":                                 every,
		"SELECT * FROM --x\nother-app":                             every,
		"SELECT * FROM other-app--x":                               every,
		"SELECT * FROM a, ":                                        every,
		"SELECT * FROM <logs-{now/d}>":                             every,
		"SELECT '\\'' FROM a WHERE b = '\\''":                      every,
		"SELECT `a'b` FROM c JOIN d ON c.x = d.x WHERE e = `f'g`":  every,
		"source = [ search source=a ]":                             every,
		"source=logs // don't drop\n| lookup other-app id // it's": every,
		"// today's\nsource=other-app // it's":                     every,
		"source=logs | where url = 'https://a.example//b'":         "logs",
		"SELECT * FROM vectorSearch(table='other-app', x=1)":       every,
		"SELECT * FROM logs WHERE lower(a) IN ('b', 'c')":          "logs",
		"SELECT * FROM (SELECT * FROM logs) t, other-app":          "logs,other-app",
		"SELECT * FROM (SELECT * FROM logs WHERE a = 1) t, other":  "logs,other",
		"SELECT * FROM (logs), other":                              "logs,other",
		"SELECT EXTRACT(YEAR FROM ts), count(*) FROM logs":         "logs,ts",
		"source=": every,
	} {
		names, bounded := savedQuery{Query: query, Language: "SQL"}.sources()
		slices.Sort(names)
		got := strings.Join(slices.Compact(names), ",")
		if !bounded {
			got = every
		}
		if got != want {
			t.Errorf("%s: reads %q, want %q", query, got, want)
		}
	}
}

// What an object names many times is read once, and what it reads grows with the text of the query.
func TestSavedObjectsAreBounded(t *testing.T) {
	refs := slices.Repeat([]string{"p1"}, 5000)
	if res := readSaved(t, object("search", nil, refs...)); len(res.Uses) != 1 || len(res.Uses[0].Indices) != 1 {
		t.Errorf("%d uses", len(res.Uses))
	}
	wide := map[string]any{"_id": "index-pattern:wide", "type": "index-pattern", "index-pattern": map[string]any{"title": strings.Repeat("a,", 2*maxNames)}}
	if res := readSaved(t, wide, object("search", nil, "wide")); len(res.Uses) != 1 || len(res.Uses[0].Indices) != 0 {
		t.Errorf("uses %+v, want one of every index", res.Uses)
	}
	for _, unit := range []string{"from a,", "/*", "'", "`a`", "from a from ", "source=a,"} {
		text := strings.Repeat(unit, 10_000)
		names, _ := savedQuery{Query: text, Language: "PPL"}.sources()
		size := 0
		for _, n := range names {
			size += len(n)
		}
		if size > len(text) {
			t.Errorf("%q: %d bytes of names in %d bytes", unit, size, len(text))
		}
	}
}
