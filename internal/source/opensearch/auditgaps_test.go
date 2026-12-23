package opensearch

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// An audit log that answered every search without the marker is not written: a gap that fails the
// rules, not an outage that leaves them in place.
func TestAuditNotLiveIsNotAnOutage(t *testing.T) {
	f := &fake{auditCfg: fullAudit}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/"+probePrefix) {
			io.WriteString(w, `{}`)
			return
		}
		f.ServeHTTP(w, r)
	}))
	defer srv.Close()
	r := &Reader{Client: &Client{Base: srv.URL}, AuditIndex: "security-auditlog-*", DashboardsIndex: ".kibana*", ProveLive: true, ProveTimeout: 10 * time.Millisecond}
	res := r.Read(context.Background(), time.Now().Add(-time.Hour), time.Now())
	for _, g := range res.Gaps {
		if g.Key == "opensearch-audit-not-live" {
			if g.Outage {
				t.Fatalf("the marker never appeared, which is a finding, not an outage: %+v", g)
			}
			return
		}
	}
	t.Fatalf("no opensearch-audit-not-live gap: %+v", res.Gaps)
}

// Six hours is the threshold itself: exactly six hours between two entries is a gap.
func TestAuditSilenceOfSixHoursIsAGap(t *testing.T) {
	end := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	start := end.Add(-30 * 24 * time.Hour)
	old := float64(start.Add(-time.Hour).UnixMilli())
	f := &fake{auditCfg: fullAudit, firstTS: &old, silent: [2]time.Time{end.Add(-48*time.Hour + time.Millisecond), end.Add(-42 * time.Hour)}}
	srv := httptest.NewServer(f)
	defer srv.Close()
	res := (&Reader{Client: &Client{Base: srv.URL}, AuditIndex: "security-auditlog-*", DashboardsIndex: ".kibana*"}).Read(context.Background(), start, end)
	if got := gapKeys(res)["opensearch-audit-silent"]; !strings.Contains(got, "from 2026-12-19T12:00:00Z to 2026-12-19T18:00:00Z") {
		t.Fatalf("gap %q", got)
	}
}

// An answer without buckets cannot show the audit log was written: an error, never a pass.
func TestAuditSilenceWithoutBucketsIsAnError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `{"timed_out":false,"_shards":{"total":1,"successful":1,"failed":0},"aggregations":{"entries":{"buckets":[]}}}`)
	}))
	defer srv.Close()
	r := &Reader{Client: &Client{Base: srv.URL}, AuditIndex: "security-auditlog-*"}
	var res Result
	end := time.Now()
	if err := r.checkAuditSilence(context.Background(), end.Add(-24*time.Hour), end, &res); err == nil {
		t.Fatalf("no buckets passed the check: %+v", res.Gaps)
	}
}
