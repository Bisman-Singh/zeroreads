// Package opensearch reads usage evidence from OpenSearch: every search request recorded by the
// security plugin's audit log, alerting monitors, and OpenSearch Dashboards saved objects. It only
// reads.
//
// The model is deliberately coarse and sound. A request or stored query is assumed to read every line
// of every service in the indices it targets, unless its target indices provably do not overlap the
// indices holding the logs, or an exact term/terms filter on the service field provably selects other
// services. Full-text queries, KQL, Lucene strings, SQL and PPL are never interpreted.
package opensearch

import (
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Bisman-Singh/zeroreads/internal/fetch"
)

// Header marks the analyzer's own requests; audit entries carrying it are not usage.
const Header = "X-Zeroreads"

// Client talks to one OpenSearch cluster.
type Client struct {
	Base               string
	Username, Password string
	InsecureSkipVerify bool // for self-signed clusters
	HTTP               *http.Client
	untagged           bool // probe requests are sent like any client's, so the audit log records them
}

func (c *Client) do(ctx context.Context, method, path string, body any, out any) error {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(c.Base, "/")+path, rd)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if !c.untagged {
		req.Header.Set(Header, "1")
	}
	if c.Username != "" {
		req.SetBasicAuth(c.Username, c.Password)
	}
	res, err := fetch.Do(ctx, c.http(), req)
	if err != nil {
		return err
	}
	if !res.OK() {
		return &HTTPError{Method: method, Path: path, Status: res.Status, Body: res.Excerpt()}
	}
	if out == nil {
		return nil
	}
	if searched(path) {
		if err := partial(res.Body); err != nil {
			return fmt.Errorf("opensearch: %s %s: %w", method, path, err)
		}
	}
	if err := fetch.Decode(res.Body, out); err != nil {
		return fmt.Errorf("opensearch: %s %s: %w", method, path, err)
	}
	return nil
}

// searched reports whether path is a search, scroll or count, whose answer says how many shards
// answered. Other answers are keyed by index or pipeline names, which may be the same words.
func searched(path string) bool {
	p, _, _ := strings.Cut(path, "?")
	return strings.HasSuffix(p, "/_search") || strings.HasSuffix(p, "/_count") || p == "/_search/scroll"
}

// partial is an error when a search or count answered with a success status from only some shards,
// or timed out: the hits, counts and aggregations hold only what the shards that answered in time
// found, so audit entries and documents in the others are unseen. A shard count or timeout flag that
// does not decode is an answer that could not be read.
func partial(body []byte) error {
	var a struct {
		TimedOut bool `json:"timed_out"`
		Shards   *struct {
			Total      int  `json:"total"`
			Successful *int `json:"successful"`
			Skipped    int  `json:"skipped"`
			Failed     int  `json:"failed"`
			Failures   []struct {
				Reason struct {
					Type string `json:"type"`
				} `json:"reason"`
			} `json:"failures"`
		} `json:"_shards"`
	}
	var syntax *json.SyntaxError
	if err := json.Unmarshal(body, &a); errors.As(err, &syntax) {
		return nil // not JSON; decoding the answer reports it
	} else if err != nil {
		return fetch.Undecodable(err)
	}
	var why []string
	switch sh := a.Shards; {
	case sh == nil:
	case sh.Failed > 0:
		types := map[string]bool{}
		for _, f := range sh.Failures {
			if f.Reason.Type != "" {
				types[f.Reason.Type] = true
			}
		}
		w := fmt.Sprintf("%d of %d shards failed", sh.Failed, sh.Total)
		if len(types) > 0 {
			w += " (" + strings.Join(slices.Sorted(maps.Keys(types)), ", ") + ")"
		}
		why = append(why, w)
	case sh.Successful != nil && *sh.Successful+sh.Skipped < sh.Total:
		why = append(why, fmt.Sprintf("only %d of %d shards answered", *sh.Successful+sh.Skipped, sh.Total))
	}
	if a.TimedOut {
		why = append(why, "the search timed out")
	}
	if len(why) == 0 {
		return nil
	}
	return fmt.Errorf("partial answer: %s, so what the missing shards hold is unseen", strings.Join(why, " and "))
}

// http is the client's HTTP client, built once so connections are reused across a long scroll.
func (c *Client) http() *http.Client {
	if c.HTTP == nil {
		tr := http.DefaultTransport.(*http.Transport).Clone()
		if c.InsecureSkipVerify {
			tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true} //nolint:gosec // an explicit operator choice for self-signed clusters
		}
		c.HTTP = &http.Client{Timeout: 60 * time.Second, Transport: tr}
	}
	return c.HTTP
}

// HTTPError is a non-2xx answer from OpenSearch.
type HTTPError struct {
	Method, Path string
	Status       int
	Body         string
}

func (e *HTTPError) Error() string {
	return fmt.Sprintf("opensearch: %s %s: HTTP %d: %s", e.Method, e.Path, e.Status, e.Body)
}

// Quiet leaves the answer and the path's query out: an answer can quote the search it was sent.
func (e *HTTPError) Quiet() string {
	path, _, _ := strings.Cut(e.Path, "?")
	return fmt.Sprintf("opensearch: %s %s: HTTP %d", e.Method, path, e.Status)
}

// notFound reports a 404 whose body contains want.
func notFound(err error, want string) bool {
	var he *HTTPError
	return errors.As(err, &he) && he.Status == http.StatusNotFound && strings.Contains(he.Body, want)
}

// Use is one reading request or stored query.
type Use struct {
	Source  string   // audit | monitor | savedobject
	Origin  string   // path or object id
	Indices []string // index expressions it targets; empty means all indices
	Query   json.RawMessage
	// Opaque is true when the query language is not the DSL (SQL, PPL, KQL, Lucene): nothing is
	// interpreted and it reads everything in its indices.
	Opaque bool
	When   time.Time // last seen
	Count  int       // audited executions folded into this use; 0 for stored queries
}

// Gap is evidence that could not be read.
type Gap struct {
	Key, Origin, Reason string
	// Quiet is Reason without what OpenSearch answered, or "" when Reason quotes none of it.
	Quiet string
	// Outage means a request brought back nothing usable, or only part of an answer, so what it was
	// for was not looked at. A gap about something read but not understood is not one.
	Outage bool
}

// unread is a gap for what a failed request was for; err decides whether it is an outage.
func unread(key, origin string, err error) Gap {
	return Gap{Key: key, Origin: origin, Reason: err.Error(), Quiet: fetch.Quiet(err), Outage: fetch.Unanswered(err)}
}

// Result is everything read.
type Result struct {
	Uses  []Use
	Gaps  []Gap
	Notes []string
	Lines int // audit entries read
}

// Reader reads one cluster's evidence.
type Reader struct {
	Client *Client
	// AuditIndex is the audit log index pattern, e.g. security-auditlog-*.
	AuditIndex string
	// DashboardsIndex is the saved objects index pattern, e.g. .kibana*.
	DashboardsIndex string
	// ProveLive sends a marker search and waits until the audit log records it.
	ProveLive    bool
	ProveTimeout time.Duration

	maxPages int // the most pages one scroll reads; 0 means maxScrollPages
}

// errNotSeen means the audit log answered every search, and none held the marker.
var errNotSeen = errors.New("not recorded")

// probePrefix names the marker index a liveness probe searches; it never exists.
const probePrefix = "zeroreads-probe-"

// Read collects uses in [start, end).
func (r *Reader) Read(ctx context.Context, start, end time.Time) Result {
	var res Result
	r.checkAuditConfig(ctx, &res)
	if r.ProveLive {
		if err := r.proveLive(ctx); err != nil {
			g := unread("opensearch-audit-not-live", r.AuditIndex, err)
			g.Outage = g.Outage && !errors.Is(err, errNotSeen) // the audit log answered without the marker
			res.Gaps = append(res.Gaps, g)
		}
	}
	if err := r.readAudit(ctx, start, end, &res); err != nil {
		res.Gaps = append(res.Gaps, unread("opensearch-audit-unreadable", r.AuditIndex, err))
	} else if err := r.checkAuditWindow(ctx, start, end, &res); err != nil {
		res.Gaps = append(res.Gaps, unread("opensearch-audit-unreadable", r.AuditIndex, err))
	}
	if err := r.readMonitors(ctx, &res); err != nil {
		res.Gaps = append(res.Gaps, unread("opensearch-monitors-unreadable", "alerting", err))
	}
	if err := r.readSavedObjects(ctx, &res); err != nil {
		res.Gaps = append(res.Gaps, unread("opensearch-dashboards-unreadable", r.DashboardsIndex, err))
	}
	r.checkSearchPipelines(ctx, &res)
	res.Gaps = append(res.Gaps, Gap{Key: "opensearch-plugins", Origin: "notebooks, reporting, anomaly detection, observability, query workbench",
		Reason: "queries stored by these OpenSearch plugins are not read; the ones they run are in the audit log only while they run"})
	// Another cluster reaches this one over the transport layer, which the REST audit log does not
	// record, and nothing on this side lists who does.
	res.Gaps = append(res.Gaps, Gap{Key: "opensearch-transport-reads", Origin: "transport layer",
		Reason: "searches from other clusters (cross-cluster search, cross-cluster replication) are not in the REST audit log; acknowledge if no other cluster reads this one"})
	return res
}

// checkSearchPipelines records a gap when search pipelines exist: a request processor can rewrite a
// query after it is audited, so a filter in the audited body proves nothing.
func (r *Reader) checkSearchPipelines(ctx context.Context, res *Result) {
	var out map[string]json.RawMessage
	err := r.Client.do(ctx, http.MethodGet, "/_search/pipeline", nil, &out)
	switch {
	case notFound(err, ""):
		return // none defined
	case err != nil:
		res.Gaps = append(res.Gaps, Gap{Key: "opensearch-search-pipelines", Origin: "search pipelines", Reason: "search pipelines could not be listed: " + err.Error(), Quiet: "search pipelines could not be listed: " + fetch.Quiet(err),
			Outage: fetch.Unanswered(err)})
	case len(out) > 0:
		var names []string
		for n := range out {
			names = append(names, n)
		}
		sort.Strings(names)
		res.Gaps = append(res.Gaps, Gap{Key: "opensearch-search-pipelines", Origin: "search pipelines",
			Reason: "these search pipelines can rewrite queries after they are audited: " + strings.Join(names, ", ")})
	}
}

// checkAuditConfig records every audit setting that hides reading requests from the audit log.
func (r *Reader) checkAuditConfig(ctx context.Context, res *Result) {
	var out struct {
		Config struct {
			Enabled bool `json:"enabled"`
			Audit   struct {
				EnableREST       bool     `json:"enable_rest"`
				DisabledREST     []string `json:"disabled_rest_categories"`
				IgnoreUsers      []string `json:"ignore_users"`
				IgnoreRequests   []string `json:"ignore_requests"`
				IgnoreHeaders    []string `json:"ignore_headers"`
				IgnoreURLParams  []string `json:"ignore_url_params"`
				LogRequestBody   *bool    `json:"log_request_body"`
				ExcludeSensitive bool     `json:"exclude_sensitive_headers"`
			} `json:"audit"`
		} `json:"config"`
	}
	if err := r.Client.do(ctx, http.MethodGet, "/_plugins/_security/api/audit", nil, &out); err != nil {
		res.Gaps = append(res.Gaps, Gap{Key: "opensearch-audit-config-unreadable", Origin: "security plugin",
			Reason: "the audit configuration could not be read, so it is unknown which requests are logged: " + err.Error(),
			Quiet:  "the audit configuration could not be read, so it is unknown which requests are logged: " + fetch.Quiet(err), Outage: fetch.Unanswered(err)})
		return
	}
	a := out.Config.Audit
	switch {
	case !out.Config.Enabled:
		res.Gaps = append(res.Gaps, Gap{Key: "opensearch-audit-disabled", Origin: "security plugin", Reason: "audit logging is disabled"})
	case !a.EnableREST:
		res.Gaps = append(res.Gaps, Gap{Key: "opensearch-audit-disabled", Origin: "security plugin", Reason: "REST audit logging is disabled"})
	}
	for _, c := range a.DisabledREST {
		if strings.EqualFold(c, "AUTHENTICATED") {
			res.Gaps = append(res.Gaps, Gap{Key: "opensearch-audit-disabled", Origin: "security plugin",
				Reason: "the AUTHENTICATED REST category is disabled, so successful requests are not logged (it is disabled by default)"})
		}
	}
	if len(a.IgnoreUsers) > 0 {
		res.Gaps = append(res.Gaps, Gap{Key: "opensearch-audit-ignored-users", Origin: "security plugin",
			Reason: "requests by these users are not logged: " + strings.Join(a.IgnoreUsers, ", ")})
	}
	if len(a.IgnoreRequests) > 0 {
		res.Gaps = append(res.Gaps, Gap{Key: "opensearch-audit-ignored-requests", Origin: "security plugin",
			Reason: "these requests are not logged: " + strings.Join(a.IgnoreRequests, ", ")})
	}
	if len(a.IgnoreHeaders) > 0 {
		res.Gaps = append(res.Gaps, Gap{Key: "opensearch-audit-ignored-headers", Origin: "security plugin",
			Reason: "requests carrying these headers are not logged: " + strings.Join(a.IgnoreHeaders, ", ")})
	}
	if a.LogRequestBody != nil && !*a.LogRequestBody {
		res.Notes = append(res.Notes, "the audit log does not record request bodies, so every logged search is taken to read all of its indices")
	}
}

// proveLive sends an untagged search for a unique index that does not exist and waits until the
// audit log records it. It proves, end to end, that searches are audited and the audit index is
// readable with these credentials.
func (r *Reader) proveLive(ctx context.Context) error {
	nonce := make([]byte, 8)
	if _, err := rand.Read(nonce); err != nil {
		return err
	}
	marker := probePrefix + hex.EncodeToString(nonce)
	probe := *r.Client
	probe.untagged = true
	if err := probe.do(ctx, http.MethodPost, "/"+marker+"/_search?ignore_unavailable=true&allow_no_indices=true", map[string]any{"size": 0}, nil); err != nil {
		return fmt.Errorf("sending marker search: %w", err)
	}
	timeout := r.ProveTimeout
	if timeout == 0 {
		timeout = 2 * time.Minute
	}
	deadline := time.Now().Add(timeout)
	for {
		var out struct {
			Hits struct {
				Hits []hit `json:"hits"`
			} `json:"hits"`
		}
		path := "/" + marker + "/_search"
		err := r.Client.do(ctx, http.MethodPost, "/"+r.AuditIndex+"/_search?ignore_unavailable=true&allow_no_indices=true",
			map[string]any{"size": 10, "query": map[string]any{"match_phrase": map[string]any{"audit_rest_request_path": path}}}, &out)
		if err != nil {
			return fmt.Errorf("reading the audit log: %w", err)
		}
		for _, h := range out.Hits.Hits {
			var e struct {
				Path     string `json:"audit_rest_request_path"`
				Category string `json:"audit_category"`
			}
			if json.Unmarshal(h.Source, &e) == nil && e.Path == path && e.Category == "AUTHENTICATED" {
				return nil
			}
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("marker search %s never appeared in %s within %s: audit logging is off, does not log AUTHENTICATED REST requests, is not stored in that index, or ignores this user: %w", marker, r.AuditIndex, timeout, errNotSeen)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(2 * time.Second):
		}
	}
}

// checkAuditWindow records a gap when the audit log is empty or starts after the evidence window
// does, and checks the rest of the window for long silences.
func (r *Reader) checkAuditWindow(ctx context.Context, start, end time.Time, res *Result) error {
	var out struct {
		Aggs struct {
			First struct {
				Value *float64 `json:"value"`
			} `json:"first"`
		} `json:"aggregations"`
	}
	err := r.Client.do(ctx, http.MethodPost, "/"+r.AuditIndex+"/_search?ignore_unavailable=true&allow_no_indices=true",
		map[string]any{"size": 0, "aggs": map[string]any{"first": map[string]any{"min": map[string]any{"field": "@timestamp"}}}}, &out)
	if err != nil {
		return err
	}
	if out.Aggs.First.Value == nil {
		res.Gaps = append(res.Gaps, Gap{Key: "opensearch-audit-window", Origin: r.AuditIndex, Reason: "the audit log is empty"})
		return nil
	}
	first := time.UnixMilli(int64(*out.Aggs.First.Value)).UTC()
	if first.After(start) {
		res.Gaps = append(res.Gaps, Gap{Key: "opensearch-audit-window", Origin: r.AuditIndex,
			Reason: fmt.Sprintf("the audit log starts at %s, after the evidence window starts at %s", first.Format(time.RFC3339), start.UTC().Format(time.RFC3339))})
	}
	// Before its first entry the log holds nothing, which the gap above already says.
	return r.checkAuditSilence(ctx, later(start, first), end, res)
}

// auditSilence is the shortest stretch of the evidence window without a successful REST request that
// is a gap. It means audit logging was off, or its entries were removed, while requests went unseen;
// on a cluster that is really that quiet, the gap is acknowledged.
const auditSilence = 6 * time.Hour

// auditBucket is what the entries are grouped by. It is shorter than auditSilence, so no silence
// fits inside one bucket: each is the time between one bucket's last entry and a later one's first.
const auditBucket = auditSilence / 2

// maxAuditBuckets bounds one histogram request; a longer window is read in several.
const maxAuditBuckets = 10000

// checkAuditSilence records a gap for the stretches of [start, end) of auditSilence or more without a
// successful REST request, measured between the entries themselves as the Loki query log's are.
func (r *Reader) checkAuditSilence(ctx context.Context, start, end time.Time, res *Result) error {
	if !start.Before(end) {
		return nil
	}
	busy, err := r.auditBuckets(ctx, start, end)
	if err != nil {
		return fmt.Errorf("opensearch: the audit log's entries per %s of the window could not be read: %w", auditBucket, err)
	}
	var silent [][2]time.Time
	last := start
	for _, b := range busy {
		if b[0].Sub(last) >= auditSilence {
			silent = append(silent, [2]time.Time{last, b[0]})
		}
		last = b[1]
	}
	if end.Sub(last) >= auditSilence {
		silent = append(silent, [2]time.Time{last, end})
	}
	if len(silent) == 0 {
		return nil
	}
	longest := slices.MaxFunc(silent, func(a, b [2]time.Time) int { return cmp.Compare(a[1].Sub(a[0]), b[1].Sub(b[0])) })
	why := fmt.Sprintf("the audit log has no successful REST request from %s to %s (%s)", longest[0].UTC().Format(time.RFC3339), longest[1].UTC().Format(time.RFC3339),
		longest[1].Sub(longest[0]).Round(time.Minute))
	if len(silent) > 1 {
		why += fmt.Sprintf(", and %d more stretches of %s or more", len(silent)-1, auditSilence)
	}
	res.Gaps = append(res.Gaps, Gap{Key: "opensearch-audit-silent", Origin: r.AuditIndex,
		Reason: why + ", so audit logging was off or its entries were removed, and requests then are unseen"})
	return nil
}

// auditBuckets returns the first and last successful REST request of every bucket of auditBucket in
// [start, end) that holds one, in order. OpenSearch aligns the buckets to the Unix epoch; every bucket
// asked for must be in the answer exactly once, and its entries inside it.
func (r *Reader) auditBuckets(ctx context.Context, start, end time.Time) ([][2]time.Time, error) {
	size := auditBucket.Milliseconds()
	first := start.UnixMilli() - (start.UnixMilli()%size+size)%size
	n := int((end.UnixMilli()-1-first)/size) + 1
	type bucket struct {
		Key      int64 `json:"key"`
		DocCount int   `json:"doc_count"`
		First    struct {
			Value *float64 `json:"value"`
		} `json:"first"`
		Last struct {
			Value *float64 `json:"value"`
		} `json:"last"`
	}
	got := make([]*bucket, n)
	for k0 := 0; k0 < n; k0 += maxAuditBuckets {
		k1 := min(k0+maxAuditBuckets, n)
		from := later(start, time.UnixMilli(first+int64(k0)*size))
		to := earlier(end, time.UnixMilli(first+int64(k1)*size))
		var out struct {
			Aggs struct {
				Entries struct {
					Buckets []bucket `json:"buckets"`
				} `json:"entries"`
			} `json:"aggregations"`
		}
		q := map[string]any{"size": 0,
			"query": map[string]any{"bool": map[string]any{"filter": []any{
				map[string]any{"match": map[string]any{"audit_request_layer": "REST"}},
				map[string]any{"match": map[string]any{"audit_category": "AUTHENTICATED"}},
				map[string]any{"range": map[string]any{"@timestamp": map[string]any{"gte": from.UTC().Format(time.RFC3339Nano), "lt": to.UTC().Format(time.RFC3339Nano)}}},
			}}},
			"aggs": map[string]any{"entries": map[string]any{
				"date_histogram": map[string]any{"field": "@timestamp", "fixed_interval": fmt.Sprintf("%dm", int64(auditBucket/time.Minute)), "min_doc_count": 0,
					"extended_bounds": map[string]any{"min": from.UnixMilli(), "max": to.UnixMilli() - 1}},
				"aggs": map[string]any{"first": map[string]any{"min": map[string]any{"field": "@timestamp"}},
					"last": map[string]any{"max": map[string]any{"field": "@timestamp"}}}}}}
		if err := r.Client.do(ctx, http.MethodPost, "/"+r.AuditIndex+"/_search?ignore_unavailable=true&allow_no_indices=true", q, &out); err != nil {
			return nil, err
		}
		for _, b := range out.Aggs.Entries.Buckets {
			k := int((b.Key - first) / size)
			if (b.Key-first)%size != 0 || k < k0 || k >= k1 || got[k] != nil {
				return nil, fetch.Unexpected("a bucket at %s is not one asked for", time.UnixMilli(b.Key).UTC().Format(time.RFC3339))
			}
			got[k] = &b
		}
	}
	var busy [][2]time.Time
	for k, b := range got {
		at := first + int64(k)*size
		switch {
		case b == nil:
			return nil, fetch.Unexpected("the answer left out the bucket at %s", time.UnixMilli(at).UTC().Format(time.RFC3339))
		case b.DocCount == 0:
			continue
		case b.First.Value == nil || b.Last.Value == nil || int64(*b.First.Value) < at || int64(*b.Last.Value) < int64(*b.First.Value) || int64(*b.Last.Value) >= at+size:
			return nil, fetch.Unexpected("the bucket at %s does not say when its entries are", time.UnixMilli(at).UTC().Format(time.RFC3339))
		}
		busy = append(busy, [2]time.Time{time.UnixMilli(int64(*b.First.Value)).UTC(), time.UnixMilli(int64(*b.Last.Value)).UTC()})
	}
	return busy, nil
}

func later(a, b time.Time) time.Time {
	if a.After(b) {
		return a
	}
	return b
}

func earlier(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

type hit struct {
	ID     string          `json:"_id"`
	Index  string          `json:"_index"`
	Source json.RawMessage `json:"_source"`
}

// maxScrollPages bounds one scroll, so a cluster that keeps returning hits cannot keep a read going
// without end.
const maxScrollPages = 1_000_000

// scan reads every hit of a query with the scroll API.
func (r *Reader) scan(ctx context.Context, index string, query any, fn func(hit) error) error {
	var page struct {
		ScrollID string `json:"_scroll_id"`
		Hits     struct {
			Hits []hit `json:"hits"`
		} `json:"hits"`
	}
	if err := r.Client.do(ctx, http.MethodPost, "/"+index+"/_search?scroll=2m&size=1000&ignore_unavailable=true&allow_no_indices=true&expand_wildcards=all", map[string]any{"query": query, "sort": []any{"_doc"}}, &page); err != nil {
		return err
	}
	defer func() {
		if page.ScrollID != "" {
			_ = r.Client.do(context.Background(), http.MethodDelete, "/_search/scroll", map[string]any{"scroll_id": page.ScrollID}, nil)
		}
	}()
	limit := r.maxPages
	if limit == 0 {
		limit = maxScrollPages
	}
	for pages := 1; len(page.Hits.Hits) > 0; pages++ {
		if pages > limit {
			return fmt.Errorf("opensearch: search on %s still had hits after %d pages", index, limit)
		}
		for _, h := range page.Hits.Hits {
			if err := fn(h); err != nil {
				return err
			}
		}
		if page.ScrollID == "" {
			return fmt.Errorf("opensearch: search on %s returned no scroll id", index)
		}
		next := page
		next.Hits.Hits = nil
		if err := r.Client.do(ctx, http.MethodPost, "/_search/scroll", map[string]any{"scroll": "2m", "scroll_id": page.ScrollID}, &next); err != nil {
			return err
		}
		page = next
	}
	return nil
}

// containsAny reports whether path contains any of parts.
func containsAny(path string, parts ...string) bool {
	for _, s := range parts {
		if strings.Contains(path, s) {
			return true
		}
	}
	return false
}

// readingEndpoint reports whether a REST path can return or count document content, and whether its
// body is a query the DSL model understands. The cases are ordered: a specific path (/_search/scroll,
// /_msearch, /_search/template) must be decided before the general /_search it contains.
func readingEndpoint(method, path string) (reads, dsl bool) {
	p := strings.ToLower(path)
	switch {
	case containsAny(p, "/_plugins/_sql", "/_plugins/_ppl", "/_opendistro/_sql", "/_opendistro/_ppl"):
		return true, false
	case containsAny(p, "/_plugins/_alerting", "/_opendistro/_alerting"):
		// Monitors are read as stored queries; only running one on demand returns search results.
		return containsAny(p, "/_execute"), false
	case containsAny(p, "/_search/scroll", "/_search/point_in_time"):
		return false, false // continuations of an already audited search, or a snapshot handle
	case containsAny(p, "/_msearch", "/_search/template", "/_render/template", "/_mget", "/_termvectors", "/_mtermvectors", "/_explain",
		"/_async_search", "/_plugins/_asynchronous_search", "/_source", "/_field_caps", "/_validate", "/_knn",
		"/_delete_by_query", "/_update_by_query", "/_reindex"):
		return true, false
	case containsAny(p, "/_search", "/_count"):
		return true, true
	case strings.Contains(p, "/_doc/") && (method == http.MethodGet || method == http.MethodHead):
		return true, false
	case containsAny(p, "/_bulk", "/_refresh", "/_flush", "/_mapping", "/_settings", "/_stats", "/_cat/", "/_cluster/", "/_nodes",
		"/_plugins/_security", "/_alias", "/_template", "/_index_template", "/_component_template", "/_ingest", "/_create/",
		"/_update/", "/_resolve/", "/_tasks", "/_snapshot", "/_plugins/_ism", "/_forcemerge", "/_open", "/_close",
		"/_rollover", "/_data_stream"),
		strings.Contains(p, "/_doc") && method != http.MethodGet && method != http.MethodHead:
		return false, false
	case p == "/" || p == "":
		return false, false
	}
	return true, false // unknown endpoints may read: assume they do
}

// multiTarget endpoints name their indices per sub-request in the body, so the path does not bound them.
func multiTarget(path string) bool {
	return containsAny(strings.ToLower(path), "/_msearch", "/_mget", "/_mtermvectors", "/_reindex")
}

// indicesOf returns the index expressions a request path names; nil means every index.
func indicesOf(path string) []string {
	seg := strings.SplitN(strings.TrimPrefix(path, "/"), "/", 2)[0]
	if u, err := url.PathUnescape(seg); err == nil {
		seg = u
	}
	if seg == "" || strings.HasPrefix(seg, "_") {
		return nil
	}
	var out []string
	for _, e := range strings.Split(seg, ",") {
		e = strings.TrimSpace(e)
		if e == "" {
			continue
		}
		if e == "_all" || strings.HasPrefix(e, "<") {
			return nil // every index, or date math not resolved here
		}
		out = append(out, e)
	}
	return out
}

func (r *Reader) readAudit(ctx context.Context, start, end time.Time, res *Result) error {
	q := map[string]any{"bool": map[string]any{"filter": []any{
		// The security plugin's audit index is dynamically mapped: string fields are text with a
		// keyword subfield, or keyword when an index template says so. match works on both; the exact
		// values are checked again on every hit.
		map[string]any{"match": map[string]any{"audit_request_layer": "REST"}},
		map[string]any{"range": map[string]any{"@timestamp": map[string]any{"gte": start.UTC().Format(time.RFC3339Nano), "lt": end.UTC().Format(time.RFC3339Nano)}}},
	}}}
	seen := map[string]int{}
	return r.scan(ctx, r.AuditIndex, q, func(h hit) error {
		res.Lines++
		var e struct {
			Timestamp time.Time           `json:"@timestamp"`
			Layer     string              `json:"audit_request_layer"`
			Category  string              `json:"audit_category"`
			Path      string              `json:"audit_rest_request_path"`
			Method    string              `json:"audit_rest_request_method"`
			Body      string              `json:"audit_request_body"`
			Params    map[string]any      `json:"audit_rest_request_params"`
			Headers   map[string][]string `json:"audit_rest_request_headers"`
		}
		if err := fetch.Decode(h.Source, &e); err != nil {
			res.Gaps = append(res.Gaps, Gap{Key: "opensearch-audit-unparsed", Origin: h.ID, Reason: err.Error(), Quiet: fetch.Quiet(err)})
			return nil
		}
		for k := range e.Headers {
			if strings.EqualFold(k, Header) {
				return nil // the analyzer's own request
			}
		}
		if e.Layer != "REST" {
			return nil
		}
		if e.Category != "AUTHENTICATED" {
			return nil // failed or denied requests read nothing
		}
		if strings.HasPrefix(e.Path, "/"+probePrefix) {
			return nil // a liveness probe
		}
		reads, dsl := readingEndpoint(e.Method, e.Path)
		if !reads {
			return nil
		}
		u := Use{Source: "audit", Origin: e.Method + " " + e.Path, When: e.Timestamp, Opaque: !dsl}
		if !multiTarget(e.Path) {
			u.Indices = indicesOf(e.Path)
		}
		for _, p := range []string{"q", "search_pipeline", "source"} {
			if _, ok := e.Params[p]; ok {
				u.Opaque = true // a Lucene query string, a pipeline that may rewrite it, or a body in the URL
			}
		}
		if !u.Opaque && e.Body != "" {
			q, ok := dslQuery([]byte(e.Body))
			u.Query, u.Opaque = withoutRanges(q), !ok
		}
		// Identical requests are one use: a busy cluster repeats the same searches millions of times.
		k := u.Origin + "\x00" + strings.Join(u.Indices, ",") + "\x00" + string(u.Query) + "\x00" + strconv.FormatBool(u.Opaque)
		if i, ok := seen[k]; ok {
			res.Uses[i].Count++
			if u.When.After(res.Uses[i].When) {
				res.Uses[i].When = u.When
			}
			return nil
		}
		u.Count = 1
		seen[k] = len(res.Uses)
		res.Uses = append(res.Uses, u)
		return nil
	})
}

func (r *Reader) readMonitors(ctx context.Context, res *Result) error {
	const size = 10000
	var out struct {
		Hits struct {
			Total struct {
				Value int `json:"value"`
			} `json:"total"`
			Hits []hit `json:"hits"`
		} `json:"hits"`
	}
	err := r.Client.do(ctx, http.MethodPost, "/_plugins/_alerting/monitors/_search", map[string]any{"size": size, "track_total_hits": true,
		"query": map[string]any{"match_all": map[string]any{}}}, &out)
	if err != nil {
		if notFound(err, "no such index") {
			return nil // no monitor was ever created
		}
		return err
	}
	if out.Hits.Total.Value > len(out.Hits.Hits) {
		res.Gaps = append(res.Gaps, Gap{Key: "opensearch-monitors-unreadable", Origin: "alerting",
			Reason: fmt.Sprintf("only %d of %d monitors were read", len(out.Hits.Hits), out.Hits.Total.Value)})
	}
	for _, h := range out.Hits.Hits {
		type monitor struct {
			Type   string                       `json:"type"`
			Name   string                       `json:"name"`
			Inputs []map[string]json.RawMessage `json:"inputs"`
		}
		// The alerting config index stores a monitor at the top level of _source with type
		// "monitor"; older releases wrapped it in a "monitor" object. Workflows only chain monitors
		// that are read on their own.
		var doc struct {
			monitor
			Monitor *monitor `json:"monitor"`
		}
		if err := fetch.Decode(h.Source, &doc); err != nil {
			res.Gaps = append(res.Gaps, Gap{Key: "opensearch-monitors-unparsed", Origin: h.ID, Reason: err.Error(), Quiet: fetch.Quiet(err)})
			continue
		}
		m := doc.monitor
		if doc.Monitor != nil {
			m = *doc.Monitor
		}
		switch {
		case doc.Monitor == nil && m.Type == "workflow":
			continue
		case doc.Monitor == nil && m.Type != "monitor":
			res.Uses = append(res.Uses, Use{Source: "monitor", Origin: "alerting object " + h.ID + " of type " + strconv.Quote(m.Type), Opaque: true})
			continue
		}
		origin := "monitor " + m.Name + " (" + h.ID + ")"
		for _, in := range m.Inputs {
			for kind, raw := range in {
				switch kind {
				case "search":
					var s struct {
						Indices []string        `json:"indices"`
						Query   json.RawMessage `json:"query"`
					}
					opaque := json.Unmarshal(raw, &s) != nil
					q, ok := dslQuery(s.Query)
					res.Uses = append(res.Uses, Use{Source: "monitor", Origin: origin, Indices: expandList(s.Indices), Query: q, Opaque: opaque || !ok})
				case "doc_level_input":
					var d struct {
						Indices []string `json:"indices"`
					}
					_ = json.Unmarshal(raw, &d) // undecodable: no indices, so it reads every index
					res.Uses = append(res.Uses, Use{Source: "monitor", Origin: origin, Indices: expandList(d.Indices), Opaque: true})
				case "uri":
					// cluster metrics monitors call cluster APIs; a path reading documents is treated like any request
					var u struct {
						Path string `json:"path"`
					}
					if err := fetch.Decode(raw, &u); err != nil {
						res.Uses = append(res.Uses, Use{Source: "monitor", Origin: origin + " input uri (" + err.Error() + ")", Opaque: true})
						continue
					}
					if reads, _ := readingEndpoint(http.MethodGet, u.Path); reads {
						res.Uses = append(res.Uses, Use{Source: "monitor", Origin: origin, Indices: indicesOf(u.Path), Opaque: true})
					}
				default:
					res.Uses = append(res.Uses, Use{Source: "monitor", Origin: origin + " input " + kind, Opaque: true})
				}
			}
		}
	}
	return nil
}

// expandList normalizes stored index lists: an empty list or _all means every index.
func expandList(in []string) []string {
	var out []string
	for _, e := range in {
		for _, p := range strings.Split(e, ",") {
			p = strings.TrimSpace(p)
			if p == "_all" || strings.HasPrefix(p, "<") {
				return nil
			}
			if p != "" {
				out = append(out, p)
			}
		}
	}
	return out
}

// queryTypes are the saved objects that run searches against an index pattern.
var queryTypes = []string{"search", "visualization", "visualization-visbuilder", "augment-vis"}

func (r *Reader) readSavedObjects(ctx context.Context, res *Result) error {
	patterns := map[string]string{} // index-pattern id -> title
	var searches []hit
	var savedQueries []string
	isQuery := map[string]bool{}
	for _, t := range queryTypes {
		isQuery[t] = true
	}
	// Every object is read and filtered here: the type field's mapping is not relied on.
	if err := r.scan(ctx, r.DashboardsIndex, map[string]any{"match_all": map[string]any{}}, func(h hit) error {
		var doc struct {
			Type         string `json:"type"`
			IndexPattern struct {
				Title string `json:"title"`
			} `json:"index-pattern"`
		}
		if err := fetch.Decode(h.Source, &doc); err != nil {
			res.Gaps = append(res.Gaps, Gap{Key: "opensearch-dashboards-unparsed", Origin: h.ID + " in " + h.Index, Reason: err.Error(), Quiet: fetch.Quiet(err)})
			return nil
		}
		switch {
		case doc.Type == "index-pattern":
			patterns[h.Index+"\x00"+strings.TrimPrefix(h.ID, "index-pattern:")] = doc.IndexPattern.Title
		case doc.Type == "query":
			savedQueries = append(savedQueries, h.ID+" in "+h.Index)
		case isQuery[doc.Type]:
			searches = append(searches, h)
		}
		return nil
	}); err != nil {
		return err
	}
	if len(savedQueries) > 0 {
		res.Gaps = append(res.Gaps, Gap{Key: "opensearch-saved-queries", Origin: r.DashboardsIndex,
			Reason: "saved queries can be applied to any index pattern: " + strings.Join(savedQueries, ", ")})
	}
	for _, h := range searches {
		var doc struct {
			References []struct {
				Type string `json:"type"`
				ID   string `json:"id"`
			} `json:"references"`
		}
		_ = json.Unmarshal(h.Source, &doc) // undecodable: no references, so it reads every index
		var indices []string
		unresolved := false
		for _, ref := range doc.References {
			if ref.Type != "index-pattern" {
				continue
			}
			t, ok := patterns[h.Index+"\x00"+ref.ID]
			if !ok {
				unresolved = true
				continue
			}
			indices = append(indices, strings.Split(t, ",")...)
		}
		if unresolved || len(indices) == 0 {
			indices = nil // unknown target (a missing pattern, or a spec naming indices itself): every index
		}
		// Saved searches and visualizations carry KQL or Lucene query strings and structured filters,
		// none of which are interpreted, so they read everything in their indices.
		res.Uses = append(res.Uses, Use{Source: "savedobject", Origin: h.ID + " in " + h.Index, Indices: expandList(indices), Opaque: true})
	}
	return nil
}
