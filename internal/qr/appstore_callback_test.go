package qr

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"yyb_go/internal/protocol"
)

// Exercise the real client transport, including response.Request and automatic
// decompression. All HTTP traffic stays on an ephemeral loopback test server.
func TestAppstoreDenialOverTLS(t *testing.T) {
	for _, tc := range []struct {
		name      string
		http2     bool
		wantMajor int
	}{
		{"http1", false, 1},
		{"http2", true, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.Header().Set("Content-Encoding", "gzip")
				w.WriteHeader(http.StatusForbidden)
				z := gzip.NewWriter(w)
				_, _ = io.WriteString(z, `{"code":-107,"msg":"RC_NO_AUTH_ERR","user_info":null,"ext_info":null}`)
				_ = z.Close()
			}))
			server.EnableHTTP2 = tc.http2
			server.StartTLS()
			defer server.Close()
			transport, err := protocol.NewHTTPTransport("", false)
			if err != nil {
				t.Fatal(err)
			}
			defer transport.CloseIdleConnections()
			transport.TLSClientConfig = server.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
			endpoint, err := url.Parse(server.URL + "/pc_yyb/pcyyb_oauth")
			if err != nil {
				t.Fatal(err)
			}
			trace := &appstoreOAuthTrace{transport: transport, callbackHost: endpoint.Host, callbackPath: endpoint.Path}
			client := &http.Client{Transport: trace}
			resp, err := client.Get(endpoint.String())
			if err != nil {
				t.Fatal(err)
			}
			got := trace.finish(resp, &AppstoreOAuthCallbackError{})
			if resp.ProtoMajor != tc.wantMajor || got == nil || got.UpstreamCode != -107 || got.StatusCode != 403 {
				t.Fatalf("unexpected response for %s: %+v", resp.Proto, got)
			}
		})
	}
}

func TestAppstoreDenialOnlyReportsKnownError(t *testing.T) {
	const refusal = `{"code":-107,"msg":"RC_NO_AUTH_ERR","user_info":null,"ext_info":null}`
	const endpoint = "https://yybadaccess.3g.qq.com/pc_yyb/pcyyb_oauth"
	for _, tc := range []struct {
		name, source, body string
		want               int
	}{
		{"official refusal", endpoint, refusal, -107},
		{"unrelated data omitted", endpoint, `{"msg":"RC_NO_AUTH_ERR","code":-107,"extra":"private"}`, -107},
		{"foreign origin", "https://example.test/pc_yyb/pcyyb_oauth", refusal, 0},
		{"different page", endpoint + "/other", refusal, 0},
		{"untrusted message", endpoint, `{"code":-107,"msg":"private"}`, 0},
		{"other code", endpoint, `{"code":-109,"msg":"RC_NO_AUTH_ERR"}`, 0},
		{"malformed", endpoint, refusal + "private", 0},
		{"too large", endpoint, refusal + strings.Repeat(" ", 4096), 0},
		{"empty body", endpoint, "", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req, err := http.NewRequest(http.MethodGet, tc.source, nil)
			if err != nil {
				t.Fatal(err)
			}
			trace := appstoreOAuthTrace{callbackHost: "yybadaccess.3g.qq.com", callbackPath: "/pc_yyb/pcyyb_oauth"}
			body := strings.NewReader(tc.body)
			resp := &http.Response{Request: req, StatusCode: http.StatusForbidden, Body: io.NopCloser(body)}
			var logged bytes.Buffer
			prev := log.Writer()
			log.SetOutput(&logged)
			defer log.SetOutput(prev)
			got := trace.finish(resp, &AppstoreOAuthCallbackError{})
			if got == nil || !got.Denied() || got.UpstreamCode != tc.want {
				t.Fatalf("unexpected denial: %+v", got)
			}
			if len(tc.body)-body.Len() > 4097 {
				t.Fatal("denial body read was not bounded")
			}
			wire, err := json.Marshal(got)
			if err != nil {
				t.Fatal(err)
			}
			for _, text := range []string{got.Error(), string(wire), logged.String()} {
				if strings.Contains(text, "private") || strings.Contains(text, "user_info") || strings.Contains(text, "-107") != (tc.want == -107) {
					t.Errorf("incorrect or unredacted refusal metadata: %s", text)
				}
			}
		})
	}
}

func TestAppstoreDenialOverridesExistingCookies(t *testing.T) {
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	endpoint, err := url.Parse(callbackURL)
	if err != nil {
		t.Fatal(err)
	}
	jar.SetCookies(endpoint, []*http.Cookie{{Name: "openid", Value: "synthetic-user"}, {Name: "accesstoken", Value: "synthetic-value"}})
	requests := 0
	session := &Session{Product: "appstore", Status: "authorized", AuthorizeCode: "synthetic", Jar: jar,
		HTTPClient: &http.Client{Jar: jar, Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			requests++
			return &http.Response{Request: req, StatusCode: http.StatusForbidden, Body: io.NopCloser(strings.NewReader(`{"code":-107,"msg":"RC_NO_AUTH_ERR"}`))}, nil
		})},
	}
	for i := 0; i < 2; i++ {
		_, err := (&Client{}).GetLoginBuffer(context.Background(), session)
		var denied *AppstoreOAuthCallbackError
		if !errors.As(err, &denied) || !denied.Denied() || denied.UpstreamCode != -107 || !denied.OpenIDPresent || !denied.AccessTokenPresent {
			t.Fatalf("expected explicit denial despite cookies, got %v", err)
		}
	}
	if requests != 1 || session.Credentials != nil || session.Status == "confirmed" {
		t.Fatal("denial was retried or accepted")
	}
}
