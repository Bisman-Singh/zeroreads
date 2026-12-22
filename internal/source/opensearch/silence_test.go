package opensearch

import (
	"context"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// An audit log that is old enough can still miss hours inside the window: audit logging turned off
// and on again, or a day's index deleted. A stretch of six hours or more without any entry is a gap,
// whether it is inside the window or at its end. Found by the bug hunt: only the oldest entry was
// checked.
func TestAuditSilenceIsAGap(t *testing.T) {
	end := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	start := end.Add(-30 * 24 * time.Hour)
	old := float64(start.Add(-time.Hour).UnixMilli())
	for _, c := range []struct {
		name     string
		from, to time.Time
		gap      string
	}{
		{"none", time.Time{}, time.Time{}, ""},
		{"five hours", end.Add(-48 * time.Hour), end.Add(-43 * time.Hour), ""},
		{"seven hours inside", end.Add(-48 * time.Hour), end.Add(-41 * time.Hour), "from 2026-12-19T12:00:00Z to 2026-12-19T19:00:00Z"},
		{"the last ten hours", end.Add(-10 * time.Hour), end.Add(time.Hour), "from 2026-12-21T02:00:00Z to 2026-12-21T12:00:00Z"},
	} {
		f := &fake{auditCfg: fullAudit, firstTS: &old, silent: [2]time.Time{c.from, c.to}}
		srv := httptest.NewServer(f)
		res := (&Reader{Client: &Client{Base: srv.URL}, AuditIndex: "security-auditlog-*", DashboardsIndex: ".kibana*"}).Read(context.Background(), start, end)
		srv.Close()
		got := gapKeys(res)["opensearch-audit-window"]
		if c.gap == "" && got != "" || c.gap != "" && !strings.Contains(got, c.gap) {
			t.Errorf("%s: gap %q, want %q", c.name, got, c.gap)
		}
	}
}
