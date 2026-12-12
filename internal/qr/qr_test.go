package qr

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"reflect"
	"strings"
	"testing"
	"time"

	"yyb_go/internal/protocol"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (fn roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) { return fn(req) }

func TestValidateQRCodeImage(t *testing.T) {
	// 1x1 transparent PNG. Keeping the fixture inline makes this test independent
	// from the network and from files in the resource directory.
	const pngBase64 = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII="
	data, err := base64.StdEncoding.DecodeString(pngBase64)
	if err != nil {
		t.Fatal(err)
	}
	if err := validateQRCodeImage(data); err != nil {
		t.Fatalf("valid PNG rejected: %v", err)
	}
	if err := validateQRCodeImage([]byte("<html>blocked</html>")); err == nil {
		t.Fatal("HTML response was accepted as a QR image")
	}
}

func TestDataURIImageUsesDetectedMimeType(t *testing.T) {
	const pngBase64 = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII="
	data, _ := base64.StdEncoding.DecodeString(pngBase64)
	uri := DataURIImage(data)
	if !strings.HasPrefix(uri, "data:image/png;base64,") {
		t.Fatalf("unexpected data URI prefix: %s", uri)
	}
	if !bytes.Contains([]byte(uri), []byte(pngBase64)) {
		t.Fatal("data URI does not contain the encoded image")
	}
}

func TestPollQRCodeAllowsWechatLongPoll(t *testing.T) {
	sess := &Session{
		WXUUID: "test-uuid",
		HTTPClient: &http.Client{
			Timeout: 8 * time.Second,
			Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
				deadline, ok := req.Context().Deadline()
				if !ok || time.Until(deadline) < 30*time.Second {
					t.Fatalf("poll request deadline is too short: %v", deadline)
				}
				return &http.Response{
					StatusCode: http.StatusOK,
					Body:       io.NopCloser(strings.NewReader("window.wx_errcode=408;")),
					Header:     make(http.Header),
					Request:    req,
				}, nil
			}),
		},
	}
	result, err := (&Client{}).PollQRCode(context.Background(), sess)
	if err != nil {
		t.Fatal(err)
	}
	if result.Status != "pending" {
		t.Fatalf("status = %q, want pending", result.Status)
	}
}

func TestPollQRCodeTreatsLongPollDeadlineAsPending(t *testing.T) {
	sess := &Session{
		WXUUID: "test-uuid",
		HTTPClient: &http.Client{
			Timeout: 8 * time.Second,
			Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
				return nil, context.DeadlineExceeded
			}),
		},
	}
	result, err := (&Client{}).PollQRCode(context.Background(), sess)
	if err != nil {
		t.Fatal(err)
	}
	if result.Status != "pending" {
		t.Fatalf("status = %q, want pending", result.Status)
	}
}

func TestAppstoreLoginBufferRetrySkipsCompletedOAuthExchange(t *testing.T) {
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}

	var oauthRequests, ticketRequests int
	transport := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		header := make(http.Header)
		body := ""
		status := http.StatusOK
		switch req.URL.Path {
		case "/pc_yyb/pcyyb_oauth":
			oauthRequests++
			if oauthRequests == 1 {
				header.Add("Set-Cookie", "openid=test-openid; Path=/; Secure")
				header.Add("Set-Cookie", "accesstoken=test-access; Path=/; Secure")
			} else {
				status = http.StatusBadRequest
				header.Add("Set-Cookie", "openid=; Path=/; Max-Age=0; Secure")
				header.Add("Set-Cookie", "accesstoken=; Path=/; Max-Age=0; Secure")
			}
		case "/pc_yyb_auth/pcyyb_get_wx_login_buffer_auth":
			ticketRequests++
			cookie, err := req.Cookie("accesstoken")
			if err != nil || cookie.Value != "test-access" {
				t.Fatal("ticket request is missing the credential issued by the callback")
			}
			if ticketRequests == 1 {
				return nil, context.DeadlineExceeded
			}
			body = `{"code":0,"ext_info":{"list_s":{"login_buffer":{"value":["test-login-buffer"]}}}}`
		default:
			t.Fatalf("unexpected request path: %s", req.URL.Path)
		}
		return &http.Response{StatusCode: status, Header: header, Body: io.NopCloser(strings.NewReader(body)), Request: req}, nil
	})
	client := &Client{
		loginBuffers: protocol.NewLoginBufferClientWithHTTPClient(&http.Client{Transport: transport}, time.Second),
	}
	session := &Session{
		Product:       "appstore",
		AuthorizeCode: "test-oauth-code",
		Status:        "authorized",
		HTTPClient:    &http.Client{Jar: jar, Transport: transport},
		Jar:           jar,
	}

	if _, err := client.GetLoginBuffer(context.Background(), session); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("first ticket attempt error = %v, want a timeout", err)
	}
	result, err := client.GetLoginBuffer(context.Background(), session)
	if err != nil {
		t.Fatalf("ticket retry failed: %v", err)
	}
	if result.LoginBuffer != "test-login-buffer" || result.Credentials.OpenID != "test-openid" || session.Status != "confirmed" {
		t.Fatal("ticket retry did not confirm the authorized session")
	}
	if oauthRequests != 1 || ticketRequests != 2 {
		t.Fatalf("OAuth requests = %d, ticket requests = %d; want 1 and 2", oauthRequests, ticketRequests)
	}
}

func TestAppstoreCallbackTransportErrorRedactsURLAndKeepsTimeout(t *testing.T) {
	const privateCode = "synthetic-private-oauth-code"
	const privateURL = "https://callback-proxy.example.test/failure?detail=synthetic-private-query"
	session := &Session{
		Product:       "appstore",
		AuthorizeCode: privateCode,
		Status:        "authorized",
		HTTPClient: &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			if req.URL.Query().Get("code") != privateCode {
				t.Fatal("callback did not send the synthetic authorization code")
			}
			return nil, &url.Error{Op: "proxy", URL: privateURL, Err: context.DeadlineExceeded}
		})},
	}

	_, err := (&Client{}).GetLoginBuffer(context.Background(), session)
	if !errors.Is(err, context.DeadlineExceeded) || !protocol.IsTimeoutError(err) {
		t.Fatalf("callback error = %v, want a classified context deadline", err)
	}
	for _, private := range []string{privateCode, "callback-proxy.example.test", "synthetic-private-query"} {
		if strings.Contains(err.Error(), private) {
			t.Errorf("callback error exposed synthetic private data %q", private)
		}
	}
}

func TestAppstoreMissingCookiesReportsCallbackStatus(t *testing.T) {
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	const privateCode = "synthetic-private-code"
	const privateBody = "synthetic-private-body"
	callbackRequests := 0
	transport := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Path != "/pc_yyb/pcyyb_oauth" {
			t.Fatalf("refused callback was followed by an unexpected request to %s", req.URL.Path)
		}
		callbackRequests++
		status := http.StatusForbidden
		if callbackRequests > 1 {
			status = http.StatusBadRequest
		}
		return &http.Response{
			StatusCode: status,
			Body:       io.NopCloser(strings.NewReader(privateBody)),
			Request:    req,
		}, nil
	})
	session := &Session{
		Product:       "appstore",
		AuthorizeCode: privateCode,
		Status:        "authorized",
		Jar:           jar,
		HTTPClient:    &http.Client{Jar: jar, Transport: transport},
	}
	client := &Client{
		loginBuffers: protocol.NewLoginBufferClientWithHTTPClient(&http.Client{Transport: transport}, time.Second),
	}
	_, err = client.GetLoginBuffer(context.Background(), session)
	if err == nil || !strings.Contains(err.Error(), "HTTP 403") {
		t.Fatalf("callback error = %v, want HTTP 403", err)
	}
	if strings.Contains(err.Error(), privateCode) || strings.Contains(err.Error(), privateBody) {
		t.Fatal("callback error exposed private data")
	}
	_, retryErr := client.GetLoginBuffer(context.Background(), session)
	if retryErr == nil || retryErr.Error() != err.Error() {
		t.Errorf("repeated confirmation error = %v, want original callback error %v", retryErr, err)
	}
	if callbackRequests != 1 {
		t.Errorf("callback requests = %d, want 1", callbackRequests)
	}
	if session.Credentials != nil || session.LoginBuffer != "" || session.Status != "authorized" {
		t.Fatal("callback without required credentials was confirmed")
	}
}

func TestAppstoreCallbackTraceRedactsRedirectAndCookieValues(t *testing.T) {
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	const privateCode = "synthetic-oauth-code"
	const privateBody = "synthetic-forbidden-body"
	const redirectURL = "https://oauth-result.example.test/denied?detail=synthetic-redirect-query"
	transport := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		switch {
		case req.URL.Host == "yybadaccess.3g.qq.com" && req.URL.Path == "/pc_yyb/pcyyb_oauth":
			return &http.Response{
				StatusCode: http.StatusFound,
				Header: http.Header{
					"Location": {redirectURL},
					"Set-Cookie": {
						"openid=synthetic-openid-value; Domain=.3g.qq.com; Path=/pc_yyb/; Secure",
						"accesstoken=synthetic-token-value; Path=/private-cookie-scope; Secure",
						"private-session-cookie=synthetic-other-cookie-value; Path=/; Secure",
					},
				},
				Body:    http.NoBody,
				Request: req,
			}, nil
		case req.URL.String() == redirectURL:
			return &http.Response{
				StatusCode: http.StatusForbidden,
				Body:       io.NopCloser(strings.NewReader(privateBody)),
				Request:    req,
			}, nil
		default:
			t.Fatalf("unexpected callback request path %q", req.URL.Path)
			return nil, nil
		}
	})
	session := &Session{
		Product:       "appstore",
		AuthorizeCode: privateCode,
		Status:        "authorized",
		Jar:           jar,
		HTTPClient:    &http.Client{Jar: jar, Transport: transport},
	}

	_, err = (&Client{}).GetLoginBuffer(context.Background(), session)
	var callbackErr *AppstoreOAuthCallbackError
	if !errors.As(err, &callbackErr) {
		t.Fatalf("callback error = %v, want AppstoreOAuthCallbackError", err)
	}
	if callbackErr.StatusCode != http.StatusForbidden || !callbackErr.OpenIDPresent || callbackErr.AccessTokenPresent {
		t.Fatalf("callback diagnostics = %+v, want HTTP 403 with OpenID only", callbackErr)
	}
	wantResponses := []appstoreOAuthHop{
		{
			StatusCode:     http.StatusFound,
			CallbackOrigin: true,
			CookieHeaders:  3,
			Cookies: []appstoreOAuthCookie{
				{Name: "openid", Domain: "3g.qq.com", Path: "/pc_yyb/"},
				{Name: "accesstoken", Path: "other"},
			},
		},
		{StatusCode: http.StatusForbidden},
	}
	if !reflect.DeepEqual(callbackErr.Responses, wantResponses) {
		t.Fatalf("callback trace = %+v, want %+v", callbackErr.Responses, wantResponses)
	}

	encoded, err := json.Marshal(callbackErr)
	if err != nil {
		t.Fatal(err)
	}
	for _, private := range []string{
		privateCode, privateBody, "synthetic-redirect-query", "oauth-result.example.test",
		"synthetic-openid-value", "synthetic-token-value", "synthetic-other-cookie-value",
		"private-cookie-scope", "private-session-cookie",
	} {
		if bytes.Contains(encoded, []byte(private)) {
			t.Error("callback trace exposed private metadata")
		}
	}
}
