package loki

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"testing"
	"time"
)

// defaultEntryLimit is Loki's default limits_config.max_entries_limit_per_query.
const defaultEntryLimit = 5000

// entryLimited serves lines like fakeLokiHandler, and refuses a page of more lines than Loki's
// default entry limit with Loki's 400. It records the limit of every page asked.
func entryLimited(t *testing.T, lines []fakeLine) (*httptest.Server, *[]int) {
	t.Helper()
	inner := fakeLokiHandler(t, lines, new(int))
	var asked []int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("step") == "" {
			limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
			asked = append(asked, limit)
			if limit > defaultEntryLimit {
				http.Error(w, fmt.Sprintf("max entries limit per query exceeded, limit > max_entries_limit_per_query (%d > %d)", limit, defaultEntryLimit), http.StatusBadRequest)
				return
			}
		}
		inner(w, r)
	}))
	t.Cleanup(srv.Close)
	return srv, &asked
}

// A page never asks for more than MaxLines lines, which stays within Loki's default entry limit, nor
// for more than the read still needs, however many lines the caller wants.
func TestPagesNeverAskForMoreThanMaxLines(t *testing.T) {
	if MaxLines > defaultEntryLimit {
		t.Fatalf("MaxLines %d is over Loki's default entry limit", MaxLines)
	}
	var lines []fakeLine
	for i := 0; i < 20000; i++ {
		lines = append(lines, fakeLine{stream: "a", ts: int64(1000 + i), line: fmt.Sprintf("%05d short line", i)})
	}
	srv, asked := entryLimited(t, lines)
	c := &Client{Base: srv.URL}
	got, err := c.Sample(context.Background(), `{s="a"}`, time.Unix(0, 0), time.Unix(0, 1<<40), 8000)
	if err != nil || len(got) != 8000 {
		t.Fatalf("Sample of 8000 lines: %d lines, %v (pages asked %v)", len(got), err, *asked)
	}
	if want := []int{firstPage, MaxLines, 8000 - firstPage - MaxLines}; !slices.Equal(*asked, want) {
		t.Fatalf("pages asked %v, want %v", *asked, want)
	}
	*asked = nil
	all, err := c.QueryRange(context.Background(), `{s="a"}`, time.Unix(0, 0), time.Unix(0, 1<<40), 20000)
	if err != nil || len(all) != 20000 || slices.Max(*asked) > MaxLines {
		t.Fatalf("QueryRange of 20000 lines: %d lines, %v (pages asked %v)", len(all), err, *asked)
	}
}

// A query log of short lines is read whole under Loki's default entry limit.
func TestQueryLogPagesStayUnderLokisEntryLimit(t *testing.T) {
	base := time.Now().Add(-time.Hour).UnixNano()
	var lines []fakeLine
	for i := 0; i < 12000; i++ {
		lines = append(lines, fakeLine{"loki", base + int64(i)*1000, fmt.Sprintf(`level=info caller=metrics.go:1 component=frontend query_type=filter query="{a=\"%d\"}"`, i%7)})
	}
	srv, asked := entryLimited(t, lines)
	res, err := (&QueryLog{Logs: &Client{Base: srv.URL}, Selector: `{s="loki"}`}).Read(context.Background(), time.Unix(0, base-1), time.Now())
	if err != nil {
		t.Fatalf("%v (pages asked %v)", err, *asked)
	}
	if res.Lines != 12000 {
		t.Fatalf("read %d lines, want 12000", res.Lines)
	}
}

// Loki's query timeout answers 504 from the frontend. That page may have been too large, so it is
// asked again with half the lines instead of failing the read.
func TestPagesShrinkOnGatewayTimeout(t *testing.T) {
	lines := longLines()
	srv, asked := limitedLoki(t, lines, grpcLimit, func(w http.ResponseWriter, _ *http.Request, _ int) {
		w.Header().Set("Retry-After", "0") // retried at once: only the final 504 matters here
		http.Error(w, "context deadline exceeded", http.StatusGatewayTimeout)
	})
	got, err := (&Client{Base: srv.URL}).QueryRange(context.Background(), `{s=~".+"}`, time.Unix(0, 0), time.Unix(0, 1<<40), MaxLines)
	if err != nil {
		t.Fatalf("a 504 must shrink the page, not fail the read: %v (asked %v)", err, *asked)
	}
	wantExactly(t, got, lines)
}
