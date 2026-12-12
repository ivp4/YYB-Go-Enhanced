package httpapi

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"yyb_go/internal/qr"
)

func TestAppstoreCallbackDenialStopsClientRetries(t *testing.T) {
	err := &qr.AppstoreOAuthCallbackError{StatusCode: http.StatusForbidden, UpstreamCode: -107, OpenIDPresent: true}
	for _, scanOnly := range []bool{false, true} {
		out := httptest.NewRecorder()
		writeLoginBufferNotReady(out, err, scanOnly)
		var body struct {
			Code int `json:"code"`
			Data struct {
				Retryable     *bool                         `json:"retryable"`
				OAuthCallback qr.AppstoreOAuthCallbackError `json:"oauth_callback"`
			} `json:"data"`
		}
		if decodeErr := json.Unmarshal(out.Body.Bytes(), &body); decodeErr != nil {
			t.Fatal(decodeErr)
		}
		if out.Code != http.StatusConflict || body.Code != http.StatusConflict || body.Data.Retryable == nil || *body.Data.Retryable {
			t.Fatalf("expected an HTTP 409 that explicitly stops retries (scanOnly=%t)", scanOnly)
		}
		if result := body.Data.OAuthCallback; result.StatusCode != http.StatusForbidden || result.UpstreamCode != -107 || !result.OpenIDPresent || result.AccessTokenPresent {
			t.Fatalf("incorrect callback metadata (scanOnly=%t)", scanOnly)
		}
	}
}
