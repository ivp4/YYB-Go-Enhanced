package httpapi

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"yyb_go/internal/qr"
)

func TestConfirmationFailureClassification(t *testing.T) {
	for _, tc := range []struct {
		status int
		reason string
		retry  bool
	}{
		{401, "oauth_callback_denied", false},
		{403, "oauth_callback_denied", false},
		{200, "oauth_callback_missing_cookies", true},
	} {
		for _, scanOnly := range []bool{false, true} {
			out := httptest.NewRecorder()
			err := &qr.AppstoreOAuthCallbackError{StatusCode: tc.status}
			writeLoginBufferNotReady(out, fmt.Errorf("wrapped: %w", err), scanOnly)
			var got struct {
				Msg  string
				Data struct {
					Stage     string `json:"upstream_stage"`
					Reason    string
					Retryable *bool
				}
			}
			if err := json.Unmarshal(out.Body.Bytes(), &got); err != nil {
				t.Fatal(err)
			}
			if out.Code != 409 || got.Data.Stage != "oauth_callback" || got.Data.Reason != tc.reason ||
				got.Data.Retryable == nil || *got.Data.Retryable != tc.retry ||
				strings.HasPrefix(got.Msg, "buffer not ready") != tc.retry {
				t.Fatalf("bad classification for HTTP %d: %s", tc.status, out.Body.String())
			}
			if scanOnly && strings.Contains(got.Msg, "OAuth") {
				t.Fatal("regional link exposed upstream details in message")
			}
			if !scanOnly && !tc.retry && got.Msg != fmt.Sprintf("OAuth callback denied (HTTP %d)", tc.status) {
				t.Fatalf("unexpected refusal message %q", got.Msg)
			}
		}
	}
	out := httptest.NewRecorder()
	writeLoginBufferNotReady(out, errors.New("still waiting"), false)
	if !strings.Contains(out.Body.String(), "buffer not ready: still waiting") || strings.Contains(out.Body.String(), "oauth_callback") {
		t.Fatal("ordinary pending confirmation was reclassified")
	}
}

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
