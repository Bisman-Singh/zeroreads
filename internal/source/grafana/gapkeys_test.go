package grafana

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

// A listed object that does not decode stays that way, so its gap is acknowledged for good. A list that
// could not be read has another origin, and so another key.
func TestUndecodableItemAndFailedListHaveTheirOwnOrigins(t *testing.T) {
	for _, c := range []struct {
		item   bool // the list answers with an item that does not decode, else it fails
		origin string
		read   func(*orgReader)
	}{
		{true, "shorturls-undecodable", func(r *orgReader) { r.shortURLs(context.Background()) }},
		{false, "shorturls", func(r *orgReader) { r.shortURLs(context.Background()) }},
		{true, "dashboards-undecodable/v1", func(r *orgReader) {
			_ = r.listDashboards(context.Background(), "v1", map[string]k8sDashboard{}) // the gap is what is checked
		}},
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			if !c.item {
				http.Error(w, "upstream", http.StatusInternalServerError)
				return
			}
			_, _ = w.Write([]byte(`{"items":["not an object"]}`))
		}))
		r := &orgReader{c: &Client{Base: srv.URL}, org: 1, res: &Result{}}
		c.read(r)
		srv.Close()
		if len(r.res.Gaps) != 1 || r.res.Gaps[0].Origin != c.origin || r.res.Gaps[0].Outage == c.item {
			t.Errorf("item %v: gaps %+v, want origin %s", c.item, r.res.Gaps, c.origin)
		}
	}
}
