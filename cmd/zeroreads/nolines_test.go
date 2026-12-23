package main

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// analyze says on the console which service had no lines, and still exits 0.
func TestAnalyzeSaysThatNoLinesWereFound(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/values") {
			_, _ = io.WriteString(w, `{"status":"success","data":["checkout"]}`)
			return
		}
		if strings.HasSuffix(r.URL.Path, "/labels") {
			_, _ = io.WriteString(w, `{"status":"success"}`)
			return
		}
		_, _ = io.WriteString(w, `{"status":"success","data":{"resultType":"vector","result":[]}}`)
	}))
	defer srv.Close()
	t.Chdir(t.TempDir())
	writeFile(t, "collector.yaml", "receivers: {otlp: {}}\nexporters: {otlp_http/loki: {}}\nservice: {pipelines: {logs: {receivers: [otlp], exporters: [otlp_http/loki]}}}\n")
	writeFile(t, "zeroreads.yaml", "loki: {url: '"+srv.URL+"'}\nscope: {services: [s1, s2, s3, s4, s5, s6, s7]}\nevidence: {query_log: {enabled: false}, ruler: false}\n"+
		"collector: {config_files: [collector.yaml], pipeline: logs, sinks: {otlp_http/loki: {loki: true}}}\n")
	var stderr bytes.Buffer
	if code := run(context.Background(), []string{"analyze", "-o", "out"}, &stderr); code != 0 {
		t.Fatalf("exit %d: %s", code, &stderr)
	}
	for _, want := range []string{
		"analyze: No log lines with service_name=\"s1\" in the last 24h. Check scope.services, scope.loki_label and discovery.window.\n",
		"service_name=\"s5\"", "analyze: 2 more services had no log lines; the report names them.\n", "analyze: Values of service_name in the last 24h: checkout.\n",
	} {
		if !strings.Contains(stderr.String(), want) {
			t.Errorf("lacks %q:\n%s", want, &stderr)
		}
	}
	if strings.Contains(stderr.String(), "s6") {
		t.Errorf("names more than five:\n%s", &stderr)
	}
}
