package app

import (
	"strings"
	"testing"
)

// A credential pasted into a *_env setting instead of a variable name must not be printed back: the
// error reaches CI logs and step summaries. Found by the security review.
func TestUnsetCredentialNamesOnlyTheSetting(t *testing.T) {
	const pasted = "zr_pasted_credential_0123456789"
	_, gErr := GrafanaConfig{URL: "http://g", TokenEnv: pasted}.client()
	_, lErr := lokiClient("http://l", "", "u", "loki", pasted, "")
	_, oErr := OpenSearchConfig{Name: "os", URL: "https://o", Username: "u", PasswordEnv: pasted}.client()
	for setting, err := range map[string]error{"evidence.grafana.token_env": gErr, "loki.password_env": lErr, "evidence.opensearch.os.password_env": oErr} {
		if err == nil || strings.Contains(err.Error(), pasted) || !strings.Contains(err.Error(), setting) {
			t.Errorf("%s: %v", setting, err)
		}
	}
}
