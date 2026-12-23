// Package loki reads usage evidence from Loki over its HTTP API. Its one write, SetRuleGroup, is
// only used when an operator applies rewrites with rewrite -apply.
package loki

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	crand "crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Bisman-Singh/zeroreads/internal/fetch"
	"go.yaml.in/yaml/v3"
)

// Client talks to one Loki (or a gateway in front of it).
type Client struct {
	Base        string // e.g. http://loki:3100
	OrgID       string // X-Scope-OrgID for multi-tenant Loki; empty for single tenant
	Username    string // basic auth, optional
	Password    string
	BearerToken string
	HTTP        *http.Client
	// MaxPage is the largest page asked for when one timestamp holds more lines than a normal page;
	// 0 means 1<<20.
	MaxPage int
	// Chunk bounds the time range of one request made by EachWindow, keeping each under Loki's
	// query length limit; 0 means 24h.
	Chunk time.Duration

	untagged bool // send without Tag (only for the query-log liveness marker)
}

func (c *Client) maxPage() int { return cmp.Or(c.MaxPage, 1<<20) }

func (c *Client) chunk() time.Duration { return cmp.Or(c.Chunk, 24*time.Hour) }

// Tag is sent as X-Query-Tags on every request, so the analyzer's own queries can be told apart in
// Loki's query log and never counted as usage.
const Tag = "Source=" + ownSource

// ownSource is the value of Tag, which Loki logs as source=zeroreads.
const ownSource = "zeroreads"

// Entry is one log line with its stream labels.
type Entry struct {
	Labels map[string]string
	TS     time.Time
	Line   string
}

func (c *Client) http() *http.Client {
	if c.HTTP != nil {
		return c.HTTP
	}
	return &http.Client{Timeout: 60 * time.Second}
}

func (c *Client) get(ctx context.Context, path string, q url.Values) ([]byte, error) {
	return c.send(ctx, http.MethodGet, path+"?"+q.Encode(), "", nil)
}

func (c *Client) send(ctx context.Context, method, path, contentType string, body []byte) ([]byte, error) {
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(c.Base, "/")+path, rd)
	if err != nil {
		return nil, err
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	if !c.untagged {
		req.Header.Set("X-Query-Tags", Tag)
	}
	c.authorize(req)
	res, err := fetch.Do(ctx, c.http(), req)
	if err != nil {
		return nil, err
	}
	if !res.OK() {
		return nil, &HTTPError{Status: res.Status, Body: res.Excerpt()}
	}
	out := res.Body
	return out, nil
}

// RuleNamespace returns every group of one ruler namespace, as the namespace file the ruler reads
// (groups: [...]). It is built from the rules listing, which every rule store supports.
func (c *Client) RuleNamespace(ctx context.Context, namespace string) ([]byte, error) {
	body, err := c.get(ctx, "/loki/api/v1/rules", url.Values{})
	if err != nil {
		return nil, err
	}
	var doc map[string][]any
	if err := yaml.Unmarshal(body, &doc); err != nil {
		return nil, fmt.Errorf("loki: rules: %w", fetch.Undecodable(err))
	}
	groups, ok := doc[namespace]
	if !ok {
		return nil, fmt.Errorf("loki: no rule namespace %q", namespace)
	}
	return yaml.Marshal(map[string]any{"groups": groups})
}

// SetRuleGroup creates or replaces a rule group in a namespace through the ruler API. Rulers whose
// storage is read-only (local files) refuse it.
func (c *Client) SetRuleGroup(ctx context.Context, namespace string, group []byte) error {
	_, err := c.send(ctx, http.MethodPost, "/loki/api/v1/rules/"+url.PathEscape(namespace), "application/yaml", group)
	return err
}

// HTTPError is a non-2xx answer from Loki.
type HTTPError struct {
	Status int
	Body   string
}

func (e *HTTPError) Error() string { return fmt.Sprintf("loki: HTTP %d: %s", e.Status, e.Body) }

// Quiet leaves the answer out: Loki can quote the query it was sent.
func (e *HTTPError) Quiet() string { return fmt.Sprintf("loki: HTTP %d", e.Status) }

// Refused reports whether Loki refused a query it cannot parse. Only that query is wrong: another
// query with a different pattern in it can still be answered.
func Refused(err error) bool {
	var he *HTTPError
	return errors.As(err, &he) && he.Status == http.StatusBadRequest && strings.Contains(he.Body, "parse error")
}

// TimedOut reports whether err is a query that took longer than the client waits for an answer or Loki
// allows a query to run. A connection that was never made is not one: Loki was not asked.
func TimedOut(err error) bool {
	var he *HTTPError
	if errors.As(err, &he) {
		return he.Status == http.StatusGatewayTimeout
	}
	var op *net.OpError
	if errors.As(err, &op) && op.Op == "dial" {
		return false
	}
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// ErrSeriesLimit is Loki refusing a metric query for more series than its
// limits_config.max_query_series, 500 by default. An inner aggregation counts too.
var ErrSeriesLimit = errors.New("loki: more series than limits_config.max_query_series")

// Is makes Loki's refusal for too many series match ErrSeriesLimit.
func (e *HTTPError) Is(target error) bool {
	return target == ErrSeriesLimit && e.Status == http.StatusBadRequest && strings.Contains(e.Body, "maximum number of series")
}

// SeriesLimit is the limit Loki named when it refused a query with ErrSeriesLimit, or "" if it named none.
func SeriesLimit(err error) string {
	var he *HTTPError
	if !errors.As(err, &he) || !he.Is(ErrSeriesLimit) {
		return ""
	}
	m := seriesLimitRe.FindStringSubmatch(he.Body)
	if m == nil {
		return ""
	}
	return m[1]
}

var seriesLimitRe = regexp.MustCompile(`maximum number of series \((\d+)\)`)

// ErrTruncated means a single timestamp holds more lines than the largest page, so they cannot all
// be read.
var ErrTruncated = errors.New("loki: more lines share one timestamp than the largest page allowed")

// MaxLines is the most lines one page asks for: Loki's limits_config.max_entries_limit_per_query
// refuses more by default.
const MaxLines = 5000

// Pages are sized by bytes as well as lines. A querier whose answer is larger than Loki's gRPC
// message limit, 4 MB by default, cannot hand it to the frontend, and the request times out instead
// of failing. firstPage is the first page of a read, before any line has been seen; later pages aim
// for pageBytes, a quarter of that limit, measured on the lines read so far.
const (
	firstPage = 500
	pageBytes = 1 << 20
)

// sizeHint names the Loki settings behind a page that fails at every size.
const sizeHint = "Loki answers a page larger than its gRPC message limit with a timeout: raise " +
	"server.grpc_server_max_recv_msg_size and server.grpc_server_max_send_msg_size, 4 MB by default, " +
	"if lines are that long; otherwise the query takes longer than limits_config.query_timeout"

// QueryWindow reads [start, end) in consecutive chunks of at most c.Chunk.
func (c *Client) QueryWindow(ctx context.Context, query string, start, end time.Time, pageSize int) ([]Entry, error) {
	var out []Entry
	err := c.EachWindow(ctx, query, start, end, pageSize, func(e Entry) error { out = append(out, e); return nil })
	return out, err
}

// EachWindow calls fn for every line of [start, end), oldest first, in chunks of at most c.Chunk,
// without holding more than one page in memory.
func (c *Client) EachWindow(ctx context.Context, query string, start, end time.Time, pageSize int, fn func(Entry) error) error {
	p := c.pager(query, pageSize)
	for s := start; s.Before(end); s = s.Add(c.chunk()) {
		e := s.Add(c.chunk())
		if e.After(end) {
			e = end
		}
		if err := p.each(ctx, s, e, fn); err != nil {
			return fmt.Errorf("window %s..%s: %w", s.Format(time.RFC3339), e.Format(time.RFC3339), err)
		}
	}
	return nil
}

// QueryRange returns every line of a log query in [start, end), oldest first.
func (c *Client) QueryRange(ctx context.Context, query string, start, end time.Time, pageSize int) ([]Entry, error) {
	var out []Entry
	if err := c.Each(ctx, query, start, end, pageSize, func(e Entry) error { out = append(out, e); return nil }); err != nil {
		return nil, err
	}
	return out, nil
}

// Each calls fn for every line of a log query in [start, end), oldest first, in pages of at most
// pageSize lines, MaxLines when it is 0, that shrink when lines are long. A page never splits the lines
// of one timestamp: the last timestamp of a full page is re-read by the next page, and a timestamp
// holding more lines than a page is read on its own with a larger limit.
func (c *Client) Each(ctx context.Context, query string, start, end time.Time, pageSize int, fn func(Entry) error) error {
	return c.pager(query, pageSize).each(ctx, start, end, fn)
}

// pager reads one query page by page, sizing each page from the lines read before it.
type pager struct {
	c     *Client
	query string
	max   int // the most lines one page may ask for, never above MaxLines
	limit int // lines the next page asks for
}

func (c *Client) pager(query string, pageSize int) *pager {
	if pageSize <= 0 || pageSize > MaxLines {
		pageSize = MaxLines
	}
	return &pager{c: c, query: query, max: pageSize, limit: min(firstPage, pageSize)}
}

func (p *pager) each(ctx context.Context, start, end time.Time, fn func(Entry) error) error {
	emit := func(es []Entry) error {
		for _, e := range es {
			if err := fn(e); err != nil {
				return err
			}
		}
		return nil
	}
	cursor := start
	for cursor.Before(end) {
		page, asked, err := p.next(ctx, cursor, end, p.max)
		if err != nil {
			return err
		}
		if len(page) < asked {
			return emit(page)
		}
		last := page[len(page)-1].TS
		if !last.Equal(page[0].TS) {
			var before []Entry
			for _, e := range page {
				if e.TS.Before(last) {
					before = append(before, e)
				}
			}
			if err := emit(before); err != nil {
				return err
			}
			cursor = last
			continue
		}
		all, err := p.crowded(ctx, last, asked)
		if err != nil {
			return err
		}
		if err := emit(all); err != nil {
			return err
		}
		cursor = last.Add(time.Nanosecond)
	}
	return nil
}

// crowded reads every line of one nanosecond, which holds at least asked lines, alone with a
// doubling limit until they fit. They must come in one answer, so a size failure is final.
func (p *pager) crowded(ctx context.Context, ts time.Time, asked int) ([]Entry, error) {
	for limit := asked * 2; ; limit *= 2 {
		if limit > p.c.maxPage() {
			return nil, ErrTruncated
		}
		all, _, err := p.c.page(ctx, p.query, ts, ts.Add(time.Nanosecond), limit)
		if mayBeTooLarge(ctx, err) {
			return nil, fmt.Errorf("loki: %d or more lines share the timestamp %s and cannot be read in one answer: %w; %s", limit/2, ts.Format(time.RFC3339Nano), err, sizeHint)
		}
		if err != nil {
			return nil, err
		}
		if len(all) < limit {
			return all, nil
		}
	}
}

// next reads one page of at most want lines from start. A page that may have failed for its size is
// asked again with half the lines, and no later page asks for as many. It returns the lines and how
// many were asked for, so a short page shows the range is exhausted.
func (p *pager) next(ctx context.Context, start, end time.Time, want int) ([]Entry, int, error) {
	for {
		asked := min(p.limit, want)
		page, size, err := p.c.page(ctx, p.query, start, end, asked)
		if err == nil {
			if len(page) > 0 {
				p.limit = min(max(pageBytes*len(page)/max(size, 1), 1), p.max)
			}
			return page, asked, nil
		}
		if !mayBeTooLarge(ctx, err) {
			return nil, 0, err
		}
		if asked == 1 {
			return nil, 0, fmt.Errorf("loki: a page failed even at one line: %w; %s", err, sizeHint)
		}
		p.max = asked / 2
		p.limit = p.max
	}
}

// mayBeTooLarge reports whether a failed page may have been refused for its size. Loki rarely says
// so: the querier cannot hand over an answer above the gRPC message limit and the request times out.
func mayBeTooLarge(ctx context.Context, err error) bool {
	if err == nil || ctx.Err() != nil {
		return false
	}
	var ne net.Error
	if (errors.As(err, &ne) && ne.Timeout()) || errors.Is(err, fetch.ErrTooLarge) {
		return true
	}
	var he *HTTPError
	if !errors.As(err, &he) {
		return false
	}
	return he.Status == http.StatusGatewayTimeout ||
		he.Status >= 500 && (strings.Contains(he.Body, "larger than max") || strings.Contains(he.Body, "ResourceExhausted"))
}

// page reads one page and returns its lines and the size of the answer.
func (c *Client) page(ctx context.Context, query string, start, end time.Time, limit int) ([]Entry, int, error) {
	return c.pageFrom(ctx, query, start, end, limit, "forward")
}

// pageFrom reads one page forward from the start of the range, or backward from its end.
func (c *Client) pageFrom(ctx context.Context, query string, start, end time.Time, limit int, direction string) ([]Entry, int, error) {
	q := url.Values{}
	q.Set("query", uncached(query))
	q.Set("direction", direction)
	q.Set("limit", strconv.Itoa(limit))
	q.Set("start", strconv.FormatInt(start.UnixNano(), 10))
	q.Set("end", strconv.FormatInt(end.UnixNano(), 10))
	body, err := c.get(ctx, "/loki/api/v1/query_range", q)
	if err != nil {
		return nil, 0, err
	}
	page, err := decodeStreams(body)
	if err != nil {
		return nil, 0, err
	}
	// A line outside the requested range (a misbehaving proxy or cache) would move the paging cursor
	// backwards and repeat pages forever, or count lines twice.
	for _, e := range page {
		if e.TS.Before(start) || !e.TS.Before(end) {
			return nil, 0, fmt.Errorf("loki: %w", fetch.Unexpected("a line at %s is outside the requested range %s..%s", e.TS, start, end))
		}
	}
	sort.SliceStable(page, func(i, j int) bool { return page[i].TS.Before(page[j].TS) })
	return page, len(body), nil
}

// uncached makes query one Loki has not seen, by a comment: its results caches go by the text of a query,
// and an answer from them can lack lines that arrived late. Loki 3.7.8 has no other way: it forgets
// Cache-Control: no-cache when it splits a range.
func uncached(query string) string {
	var nonce [8]byte
	_, _ = crand.Read(nonce[:]) // it never fails
	return query + "#" + hex.EncodeToString(nonce[:])
}

func decodeStreams(body []byte) ([]Entry, error) {
	var resp struct {
		Status string `json:"status"`
		Data   struct {
			ResultType string `json:"resultType"`
			Result     []struct {
				Stream map[string]string   `json:"stream"`
				Values [][]json.RawMessage `json:"values"`
			} `json:"result"`
		} `json:"data"`
	}
	if err := fetch.Decode(body, &resp); err != nil {
		return nil, fmt.Errorf("loki: %w", err)
	}
	if resp.Data.ResultType != "streams" {
		return nil, fmt.Errorf("loki: %w", fetch.Unexpected("expected streams, got %q", resp.Data.ResultType))
	}
	var out []Entry
	for _, r := range resp.Data.Result {
		for _, v := range r.Values {
			if len(v) < 2 {
				return nil, fmt.Errorf("loki: %w", fetch.Unexpected("a line without both a timestamp and a text"))
			}
			var tsStr, line string
			if err := fetch.Decode(v[0], &tsStr); err != nil {
				return nil, fmt.Errorf("loki: a line's timestamp: %w", err)
			}
			if err := fetch.Decode(v[1], &line); err != nil {
				return nil, fmt.Errorf("loki: a line's text: %w", err)
			}
			ns, err := strconv.ParseInt(tsStr, 10, 64)
			if err != nil {
				return nil, fmt.Errorf("loki: %w", fetch.Unexpected("a timestamp %q is not a whole number", tsStr))
			}
			out = append(out, Entry{Labels: r.Stream, TS: time.Unix(0, ns).UTC(), Line: line})
		}
	}
	return out, nil
}

// FirstLine is the time of the first line of query in [start, end), or zero when there is none. The
// range next to start, up to near, is read first, then the rest one chunk at a time.
func (c *Client) FirstLine(ctx context.Context, query string, start, end time.Time, near time.Duration) (time.Time, error) {
	for lo, span := start, cmp.Or(near, c.chunk()); lo.Before(end); lo, span = lo.Add(span), c.chunk() {
		hi := minTime(lo.Add(span), end)
		es, _, err := c.pageFrom(ctx, query, lo, hi, 1, "forward")
		if err != nil {
			return time.Time{}, err
		}
		if len(es) > 0 {
			return es[0].TS, nil
		}
	}
	return time.Time{}, nil
}

// LastLine is the time of the last line of query in [start, end), or zero when there is none. The
// range next to end, back to near, is read first, then the rest one chunk at a time.
func (c *Client) LastLine(ctx context.Context, query string, start, end time.Time, near time.Duration) (time.Time, error) {
	for hi, span := end, cmp.Or(near, c.chunk()); hi.After(start); hi, span = hi.Add(-span), c.chunk() {
		lo := maxTime(hi.Add(-span), start)
		es, _, err := c.pageFrom(ctx, query, lo, hi, 1, "backward")
		if err != nil {
			return time.Time{}, err
		}
		if len(es) > 0 {
			return es[len(es)-1].TS, nil
		}
	}
	return time.Time{}, nil
}

func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

func maxTime(a, b time.Time) time.Time {
	if a.After(b) {
		return a
	}
	return b
}

// Steps cuts time into steps of a fixed length since the Unix epoch, as Loki aligns metric queries
// when asked to. Step k holds the times after Start+k*Step up to and including Start+(k+1)*Step:
// what count_over_time counts at the step's end.
type Steps struct {
	Start time.Time
	Step  time.Duration
	Busy  []bool // whether the step holds a line
}

// End is when step k ends.
func (s Steps) End(k int) time.Time { return s.Start.Add(time.Duration(k+1) * s.Step) }

// holds fails when a line was counted in step k and at, the line read for it, is not in it. The first and
// the last step reach past the range, and retention can have deleted the lines of an old one: Loki takes
// none under 24 hours.
func (s Steps) holds(k int, at time.Time) error {
	from, to := s.Start.Add(time.Duration(k)*s.Step), s.End(k)
	if k == 0 || k == len(s.Busy)-1 || at.After(from) && !at.After(to) || time.Since(to) >= 24*time.Hour {
		return nil
	}
	return &LeftOutError{From: from, To: to}
}

// LeftOutError is a time in which Loki counts lines and does not answer with any.
type LeftOutError struct{ From, To time.Time }

func (e *LeftOutError) Error() string {
	return fmt.Sprintf("loki: Loki counts lines from %s to %s but answers with none: lines that arrived late can be like that until they are stored, so a later run can succeed",
		e.From.Format(time.RFC3339), e.To.Format(time.RFC3339))
}

// BusySteps counts the lines of query in every step of whole seconds that holds part of [start, end),
// in requests of at most a chunk each. A count carries no line, so it costs nothing whatever the lines
// hold.
func (c *Client) BusySteps(ctx context.Context, query string, start, end time.Time, step time.Duration) (Steps, error) {
	if step < time.Second || step%time.Second != 0 {
		return Steps{}, fmt.Errorf("loki: step %s is not whole seconds", step)
	}
	ns := start.UnixNano()
	ns -= ((ns % int64(step)) + int64(step)) % int64(step)
	s := Steps{Start: time.Unix(0, ns).UTC(), Step: step}
	n := int((end.Sub(s.Start) + step - 1) / step)
	s.Busy = make([]bool, max(n, 0))
	secs := strconv.FormatInt(int64(step/time.Second), 10)
	expr := "sum(count_over_time(" + query + " [" + secs + "s]))"
	per := max(int(c.chunk()/step), 1)
	for k0 := 0; k0 < n; k0 += per {
		k1 := min(k0+per, n)
		q := url.Values{}
		q.Set("query", uncached(expr))
		q.Set("start", strconv.FormatInt(s.End(k0).UnixNano(), 10))
		q.Set("end", strconv.FormatInt(s.End(k1-1).UnixNano(), 10))
		q.Set("step", secs)
		body, err := c.get(ctx, "/loki/api/v1/query_range", q)
		if err != nil {
			return Steps{}, err
		}
		points, err := decodeMatrix(body)
		if err != nil {
			return Steps{}, err
		}
		for _, p := range points {
			k := int((p.at.Sub(s.Start)+step/2)/step) - 1
			if k < k0 || k >= k1 || p.at.Sub(s.End(k)).Abs() > time.Second {
				return Steps{}, fmt.Errorf("loki: %w", fetch.Unexpected("a count at %s is not at the end of a step asked for", p.at))
			}
			s.Busy[k] = s.Busy[k] || p.value > 0
		}
	}
	return s, nil
}

// point is one value of a range metric query.
type point struct {
	at    time.Time
	value float64
}

// decodeMatrix reads every point of a range metric query's answer.
func decodeMatrix(body []byte) ([]point, error) {
	var resp struct {
		Data struct {
			ResultType string `json:"resultType"`
			Result     []struct {
				Values [][2]json.Number `json:"values"`
			} `json:"result"`
		} `json:"data"`
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	if err := dec.Decode(&resp); err != nil {
		return nil, fmt.Errorf("loki: %w", fetch.Undecodable(err))
	}
	if resp.Data.ResultType != "matrix" {
		return nil, fmt.Errorf("loki: %w", fetch.Unexpected("expected matrix, got %q", resp.Data.ResultType))
	}
	var out []point
	for _, r := range resp.Data.Result {
		for _, v := range r.Values {
			at, err := v[0].Float64()
			if err != nil {
				return nil, fmt.Errorf("loki: %w", fetch.Unexpected("a time %q is not a number", v[0]))
			}
			val, err := v[1].Float64()
			if err != nil {
				return nil, fmt.Errorf("loki: %w", fetch.Unexpected("a value %q is not a number", v[1]))
			}
			out = append(out, point{at: time.UnixMilli(int64(at*1000 + 0.5)).UTC(), value: val})
		}
	}
	return out, nil
}

// Sample is one series of an instant metric query.
type Sample struct {
	Labels map[string]string
	Value  float64
}

// Instant runs a metric query at time at.
func (c *Client) Instant(ctx context.Context, query string, at time.Time) ([]Sample, error) {
	q := url.Values{}
	q.Set("query", query)
	q.Set("time", strconv.FormatInt(at.UnixNano(), 10))
	body, err := c.get(ctx, "/loki/api/v1/query", q)
	if err != nil {
		return nil, err
	}
	var resp struct {
		Data struct {
			ResultType string `json:"resultType"`
			Result     []struct {
				Metric map[string]string  `json:"metric"`
				Value  [2]json.RawMessage `json:"value"`
			} `json:"result"`
		} `json:"data"`
	}
	if err := fetch.Decode(body, &resp); err != nil {
		return nil, fmt.Errorf("loki: %w", err)
	}
	if resp.Data.ResultType != "vector" {
		return nil, fmt.Errorf("loki: %w", fetch.Unexpected("expected vector, got %q", resp.Data.ResultType))
	}
	var out []Sample
	for _, r := range resp.Data.Result {
		var s string
		if err := fetch.Decode(r.Value[1], &s); err != nil {
			return nil, fmt.Errorf("loki: a sample's value: %w", err)
		}
		v, err := strconv.ParseFloat(s, 64)
		if err != nil {
			return nil, fmt.Errorf("loki: %w", fetch.Unexpected("a value %q is not a number", s))
		}
		out = append(out, Sample{Labels: r.Metric, Value: v})
	}
	return out, nil
}

// LabelValues lists the values of a label seen in [start, end).
func (c *Client) LabelValues(ctx context.Context, label string, start, end time.Time) ([]string, error) {
	q := url.Values{}
	q.Set("start", strconv.FormatInt(start.UnixNano(), 10))
	q.Set("end", strconv.FormatInt(end.UnixNano(), 10))
	body, err := c.get(ctx, "/loki/api/v1/label/"+url.PathEscape(label)+"/values", q)
	if err != nil {
		return nil, err
	}
	var resp struct {
		Data []string `json:"data"`
	}
	if err := fetch.Decode(body, &resp); err != nil {
		return nil, fmt.Errorf("loki: %w", err)
	}
	sort.Strings(resp.Data)
	return resp.Data, nil
}

// LabelNames lists the index label names of the streams a selector matches in [start, end).
// Structured metadata are not index labels and are not listed.
func (c *Client) LabelNames(ctx context.Context, selector string, start, end time.Time) ([]string, error) {
	q := url.Values{}
	q.Set("query", selector)
	q.Set("start", strconv.FormatInt(start.UnixNano(), 10))
	q.Set("end", strconv.FormatInt(end.UnixNano(), 10))
	body, err := c.get(ctx, "/loki/api/v1/labels", q)
	if err != nil {
		return nil, err
	}
	var resp struct {
		Data []string `json:"data"`
	}
	if err := fetch.Decode(body, &resp); err != nil {
		return nil, fmt.Errorf("loki: %w", err)
	}
	sort.Strings(resp.Data)
	return resp.Data, nil
}

// Sample returns at most limit lines of a log query in [start, end), oldest first, in pages sized
// like Each's. It is for bounded samples: lines sharing a timestamp with the end of a page may be
// left out. Use QueryRange to read everything.
func (c *Client) Sample(ctx context.Context, query string, start, end time.Time, limit int) ([]Entry, error) {
	p := c.pager(query, limit)
	var out []Entry
	for cursor := start; len(out) < limit && cursor.Before(end); {
		page, asked, err := p.next(ctx, cursor, end, limit-len(out))
		if err != nil {
			return nil, err
		}
		out = append(out, page...)
		if len(page) < asked {
			break
		}
		cursor = page[len(page)-1].TS.Add(time.Nanosecond)
	}
	return out, nil
}

// authorize adds the tenant and credentials to req.
func (c *Client) authorize(req *http.Request) {
	if c.OrgID != "" {
		req.Header.Set("X-Scope-OrgID", c.OrgID)
	}
	switch {
	case c.BearerToken != "":
		req.Header.Set("Authorization", "Bearer "+c.BearerToken)
	case c.Username != "":
		req.SetBasicAuth(c.Username, c.Password)
	}
}

// tlsConfig is the TLS configuration of the client's HTTP transport (its CA, for example), for
// connections made outside it.
func (c *Client) tlsConfig(server string) *tls.Config {
	cfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if c.HTTP != nil {
		if tr, ok := c.HTTP.Transport.(*http.Transport); ok && tr.TLSClientConfig != nil {
			cfg = tr.TLSClientConfig.Clone()
		}
	}
	cfg.ServerName = server
	return cfg
}

// OpenTail opens a live tail over a websocket, reads the handshake answer and closes it. Loki logs
// the tail when it starts.
func (c *Client) OpenTail(ctx context.Context, query string) error {
	u, err := url.Parse(strings.TrimRight(c.Base, "/") + "/loki/api/v1/tail?query=" + url.QueryEscape(query))
	if err != nil {
		return err
	}
	host := u.Host
	if u.Port() == "" {
		port := "80"
		if u.Scheme == "https" {
			port = "443"
		}
		host = net.JoinHostPort(u.Hostname(), port)
	}
	d := &net.Dialer{Timeout: 10 * time.Second}
	var conn net.Conn
	if u.Scheme == "https" {
		conn, err = (&tls.Dialer{NetDialer: d, Config: c.tlsConfig(u.Hostname())}).DialContext(ctx, "tcp", host)
	} else {
		conn, err = d.DialContext(ctx, "tcp", host)
	}
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }() // the probe only needs the tail registered
	key := make([]byte, 16)
	if _, err := crand.Read(key); err != nil {
		return err
	}
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", "websocket")
	req.Header.Set("Sec-WebSocket-Version", "13")
	req.Header.Set("Sec-WebSocket-Key", base64.StdEncoding.EncodeToString(key))
	c.authorize(req)
	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
	if err := req.Write(conn); err != nil {
		return fetch.Failure(req, err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), req)
	if err != nil {
		return fetch.Failure(req, err)
	}
	_ = resp.Body.Close() // a switching-protocols answer has no body; the status is what counts
	switch resp.StatusCode {
	case http.StatusSwitchingProtocols:
		select { // let the querier register the tail before closing
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Second):
			return nil
		}
	case http.StatusNotFound, http.StatusNotImplemented:
		return ErrNotServed
	}
	return fmt.Errorf("loki: tail: HTTP %d", resp.StatusCode)
}
