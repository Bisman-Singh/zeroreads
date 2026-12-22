package app

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Bisman-Singh/zeroreads/internal/analyze"
)

// fakeAuditLog is an OpenSearch whose audit log has a request every minute until last, and none after.
func fakeAuditLog(t *testing.T, last time.Time) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var q struct {
			Aggs struct {
				First   any
				Entries struct {
					Histogram struct {
						Interval string                   `json:"fixed_interval"`
						Bounds   struct{ Min, Max int64 } `json:"extended_bounds"`
					} `json:"date_histogram"`
				}
			}
		}
		body, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(body, &q)
		h := q.Aggs.Entries.Histogram
		switch {
		case strings.HasPrefix(r.URL.Path, "/_resolve/index/"):
			io.WriteString(w, `{"indices":[{"name":"logs-checkout"}],"aliases":[],"data_streams":[]}`)
		case h.Interval != "":
			d, err := time.ParseDuration(h.Interval)
			if err != nil || d <= 0 {
				t.Errorf("fixed_interval %q", h.Interval)
				http.Error(w, "bad interval", http.StatusBadRequest)
				return
			}
			step, minute := d.Milliseconds(), time.Minute.Milliseconds()
			var buckets []string
			for at := h.Bounds.Min / step * step; at <= h.Bounds.Max; at += step {
				first := (max(at, h.Bounds.Min) + minute - 1) / minute * minute
				end := min(at+step-1, h.Bounds.Max, last.UnixMilli()) / minute * minute
				if end < first {
					buckets = append(buckets, fmt.Sprintf(`{"key":%d,"doc_count":0,"first":{"value":null},"last":{"value":null}}`, at))
					continue
				}
				buckets = append(buckets, fmt.Sprintf(`{"key":%d,"doc_count":1,"first":{"value":%d},"last":{"value":%d}}`, at, first, end))
			}
			fmt.Fprintf(w, `{"aggregations":{"entries":{"buckets":[%s]}}}`, strings.Join(buckets, ","))
		case q.Aggs.First != nil:
			io.WriteString(w, `{"aggregations":{"first":{"value":0}}}`)
		default:
			io.WriteString(w, `{"hits":{"hits":[]}}`)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

// evidence.max_silence at also how long an OpenSearch audit log may go without a request, and the gap
// names it.
func TestMaxSilenceAppliesToTheAuditLog(t *testing.T) {
	now := time.Now().Truncate(time.Minute)
	srv := fakeAuditLog(t, now.Add(-7*time.Hour))
	for _, c := range []struct {
		limit time.Duration // 0 leaves the setting at its default
		names string        // "" when seven hours are allowed
	}{
		{0, "evidence.max_silence at 6h0m0s"},
		{8 * time.Hour, ""},
		{7*time.Hour + time.Minute, ""},
		{2 * time.Hour, "evidence.max_silence at 2h0m0s"},
		{90 * time.Second, "evidence.max_silence at 1m30s"},
		{90 * 24 * time.Hour, ""}, // longer than the window
	} {
		var cfg Config
		cfg.Evidence.MaxSilence.Duration = c.limit
		cfg.Evidence.OpenSearch = []OpenSearchConfig{{Name: "os", URL: srv.URL, AuditIndex: "security-auditlog-*", DashboardsIndex: ".kibana*", Indices: []string{"logs-{service}"}}}
		_, gaps := cfg.openSearchEvidence(context.Background(), now.Add(-30*24*time.Hour), now, []string{"checkout"}, &Report{})
		var silent []analyze.Gap
		for _, g := range gaps {
			switch g.Key {
			case "opensearch-audit-silent":
				silent = append(silent, g)
			case "opensearch-audit-unreadable", "opensearch-unreadable":
				t.Fatalf("max_silence %s: %+v", c.limit, g)
			}
		}
		if (len(silent) == 1) != (c.names != "") {
			t.Errorf("max_silence %s: gaps %+v", c.limit, silent)
			continue
		}
		if c.names != "" && !strings.Contains(silent[0].Reason, c.names) {
			t.Errorf("max_silence %s: the gap must name the setting: %q", c.limit, silent[0].Reason)
		}
	}
}
