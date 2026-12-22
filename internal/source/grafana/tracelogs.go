package grafana

import (
	"context"
	"encoding/json"
	"maps"
	"regexp"
	"slices"

	"github.com/Bisman-Singh/zeroreads/internal/logql"
)

// traceToLogs is how a tracing datasource links a span to its logs. It is read from tracesToLogsV2, or
// from the older tracesToLogs when that is missing, as Grafana does.
type traceToLogs struct {
	Datasource  string `json:"datasourceUid"`
	CustomQuery bool   `json:"customQuery"`
	Query       string `json:"query"`
}

// storedDatasource is a datasource's own settings, which can hold queries and links.
type storedDatasource struct {
	uid      string
	jsonData map[string]json.RawMessage
}

// datasourceSettings reads what the datasources' own settings make a user run on Loki: the logs of a
// span, and links to Explore in derived fields and data links. The other settings that name a Loki
// datasource read no lines: a link from a trace to metrics runs on a metrics datasource, one to profiles
// on a profiles datasource, and an internal derived field or data link gives its text to the target in a
// field Loki ignores.
func (r *orgReader) datasourceSettings(ctx context.Context) {
	for _, d := range r.settings {
		r.traceLogs(d)
		for i, name := range slices.Sorted(maps.Keys(d.jsonData)) {
			var v any
			if name == "tracesToLogs" || name == "tracesToLogsV2" || json.Unmarshal(d.jsonData[name], &v) != nil {
				continue // the whole list decoded, so each part does
			}
			r.links(ctx, "datasource:"+d.uid+"/"+shortName(name, i), v)
		}
	}
}

// traceLogs reads the link from a span to its logs. A query that names its service is a reader. Any
// other takes the service from the span, so which lines it reads is known only when somebody opens a
// trace: that is one gap per datasource, not a reader of every service.
func (r *orgReader) traceLogs(d storedDatasource) {
	raw, ok := d.jsonData["tracesToLogsV2"]
	if !ok || string(raw) == "null" {
		if raw, ok = d.jsonData["tracesToLogs"]; !ok {
			return
		}
	}
	origin := "tracestologs:" + d.uid
	var t traceToLogs
	if err := json.Unmarshal(raw, &t); err != nil {
		r.gapOn(origin, []string{AnyLoki}, "its link from a span to logs is not in a format this version reads")
		return
	}
	if t.Datasource == "" {
		return // no link is shown
	}
	ds, _ := r.resolve(t.Datasource)
	if _, unknown := r.unknownDatasource(t.Datasource); unknown && len(ds) == 0 {
		ds = []string{AnyLoki}
	}
	if len(ds) == 0 {
		return // the logs are not in Loki
	}
	if t.CustomQuery && t.Query != "" {
		q, err := logql.Parse(t.Query)
		if err == nil && !slices.ContainsFunc(q.Selections, func(s logql.Selection) bool { return !r.namesService(s) }) {
			r.add(origin, ds, t.Query, false)
			return
		}
	}
	r.gapOn(origin, ds, "its link from a span to logs takes the service from the span, so it can read any service's logs when somebody opens a trace. "+
		"The query log holds the ones that were opened. Acknowledge this if reading such lines from a trace may stop")
}

// namesService reports whether a selector says which services it selects by itself.
func (r *orgReader) namesService(s logql.Selection) bool {
	return slices.ContainsFunc(s.Matchers, func(m logql.Matcher) bool {
		if r.c.ServiceLabel != "" && m.Name != r.c.ServiceLabel || isVariable(m.Name) || isVariable(m.Value) || m.Value == "" {
			return false
		}
		if m.Op == "=" {
			return true
		}
		re, err := regexp.Compile(`\A(?s:` + m.Value + `)\z`)
		return m.Op == "=~" && err == nil && !re.MatchString("any-service-0") && !re.MatchString("\x01")
	})
}
