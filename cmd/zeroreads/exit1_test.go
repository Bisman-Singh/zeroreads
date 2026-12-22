package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Bisman-Singh/zeroreads/internal/app"
)

// Exit 1 means some evidence could not be read: nothing is reverted, which is not the same as nothing
// needing it, since a reader there is unknown.
func TestVerifyOutageSaysWhatIsUnknown(t *testing.T) {
	grafana := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Retry-After", "0") // retried at once, so the test does not wait
		http.Error(w, "upstream connect error", http.StatusServiceUnavailable)
	}))
	defer grafana.Close()
	cfg, rules, _, _ := verifySetup(t, ", grafana: [{url: \""+grafana.URL+"\", datasources: [loki]}]")
	summary := filepath.Join(t.TempDir(), "summary.md")
	t.Setenv("GITHUB_STEP_SUMMARY", summary)
	var code int
	// Only the plain rule, so the outage is the one thing that fails the check.
	rf, err := app.LoadRules(rules)
	if err != nil {
		t.Fatal(err)
	}
	rf.Rules = rf.Rules[1:]
	if err := app.SaveRules(rules, rf); err != nil {
		t.Fatal(err)
	}
	out := stdout(t, func() {
		code, err = runVerify(context.Background(), []string{"-c", cfg, "-rules", rules, "-drift=false"})
	})
	if err != nil || code != 1 {
		t.Fatalf("exit %d, %v:\n%s", code, err, out)
	}
	b, err := os.ReadFile(summary)
	if err != nil {
		t.Fatal(err)
	}
	for _, text := range []string{out, string(b)} {
		if strings.Contains(text, "nothing to revert") || !strings.Contains(strings.ToLower(text), "nothing is reverted, since none is proven unsafe, but a reader in the evidence that could not be read stays unknown") {
			t.Errorf("exit 1 wording:\n%s", text)
		}
	}
}
