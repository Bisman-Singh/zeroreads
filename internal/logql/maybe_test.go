package logql

import "testing"

// A query Parse refuses may still run on Loki when it has a stream selector, as LogQL a newer Loki
// accepts, or when a variable stands for a whole query. PromQL, whose { always follows a metric name,
// SQL, and an empty selector never do.
func TestMayBeLogQL(t *testing.T) {
	for _, c := range []struct {
		expr string
		may  bool
	}{
		{`up`, false},
		{`up{job="api"}`, false},
		{`http_requests_total{job="api",code=~"5.."}`, false},
		{`sum by (job) (rate(http_requests_total{job="api"}[5m]))`, false},
		{`sum(rate(http_requests_total[5m])) / sum(rate(http_requests_total[5m]))`, false},
		{`histogram_quantile(0.99, sum by (le) (rate(http_request_duration_seconds_bucket{job="api"}[5m])))`, false},
		{`http_requests_total offset 5m`, false},
		{`http_requests_total{job="api"} offset $offset`, false},
		{`job:http_requests:rate5m{job="api"}`, false},
		{`label_values(job)`, false},
		{`label_values(up{job="api"}, instance)`, false},
		{`SELECT * FROM t WHERE a = '{x}'`, false},
		{`{}`, false},
		{`up{}`, false},
		{`rate(http_requests_total{instance=~"$instance"}[$__rate_interval])`, false},
		{`sum by ($group) (rate(http_requests_total{job="api"}[5m]))`, false},
		{`sum(rate(${metric}{job="api"}[5m]))`, false},
		{`sum(rate($metric{job="api"}[5m]))`, false},
		{`${prefix}_requests_total{job="api"}`, false},
		{`rate(http_requests_total{job="api"}[5m]) > $threshold`, false},
		{"# {app=\"pay\"} is not run\nup", false},
		{`{app="pay"} | newparser`, true},
		{`sum by (x) (rate({app="pay"} | newparser [5m]))`, true},
		{`$query`, true},
		{`${query}`, true},
		{`${query:raw}`, true},
		{`[[query]]`, true},
		{`sum(${expr})`, true},
		{`$a / $b`, true},
		{`up {job="api"}`, false},
		{`node_filesystem_avail_bytes {fstype=~"ext.*"} - 0`, false},
		{`up or {job="api"}`, true},
		{`rate(http_requests_total[5m]) and{job="api"}`, true},
		{`$metric {job="api"}`, true},
		{`topk($n, rate(http_requests_total[5m]))`, true},
	} {
		if _, err := Parse(c.expr); err == nil {
			t.Errorf("%q parses, so MayBeLogQL is never asked about it", c.expr)
		}
		if got := MayBeLogQL(c.expr); got != c.may {
			t.Errorf("%q: MayBeLogQL %v, want %v", c.expr, got, c.may)
		}
	}
}
