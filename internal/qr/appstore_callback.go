package qr

import (
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"strings"

	"yyb_go/internal/protocol"
)

// The HTTP client can include the OAuth code or redirect URL in a transport
// error. Keep the cause available for classification, outside the error text.
type appstoreOAuthRequestError struct{ cause error }

func (e appstoreOAuthRequestError) Error() string {
	if protocol.IsTimeoutError(e.cause) || strings.Contains(strings.ToLower(e.cause.Error()), "timeout") {
		return "OAuth callback request timeout"
	}
	return "OAuth callback request failed"
}

func (e appstoreOAuthRequestError) Unwrap() error { return e.cause }

// AppstoreOAuthCallbackError describes a denied callback or missing cookies.
// It contains no credential values or untrusted response text.
type AppstoreOAuthCallbackError struct {
	StatusCode         int                `json:"http_status"`
	UpstreamCode       int                `json:"upstream_code,omitempty"`
	OpenIDPresent      bool               `json:"openid_present"`
	AccessTokenPresent bool               `json:"accesstoken_present"`
	Responses          []appstoreOAuthHop `json:"responses"`
}

func (e *AppstoreOAuthCallbackError) Error() string {
	if e.UpstreamCode == -107 {
		return fmt.Sprintf("OAuth callback denied (HTTP %d, -107 RC_NO_AUTH_ERR)", e.StatusCode)
	}
	if e.Denied() && e.OpenIDPresent && e.AccessTokenPresent {
		return fmt.Sprintf("OAuth callback denied (HTTP %d)", e.StatusCode)
	}
	return fmt.Sprintf("OAuth callback did not set required cookies (HTTP %d)", e.StatusCode)
}

func (e *AppstoreOAuthCallbackError) Denied() bool {
	return e.StatusCode == http.StatusUnauthorized || e.StatusCode == http.StatusForbidden
}

type appstoreOAuthHop struct {
	StatusCode     int                   `json:"http_status"`
	CallbackOrigin bool                  `json:"callback_origin"`
	CookieHeaders  int                   `json:"set_cookie_count"`
	Cookies        []appstoreOAuthCookie `json:"credential_cookies,omitempty"`
}

type appstoreOAuthCookie struct {
	Name   string `json:"name"`
	Domain string `json:"domain"`
	Path   string `json:"path"`
}

// appstoreOAuthTrace observes response metadata for the callback and its
// redirects. The regular HTTP client still handles redirect and cookie policy.
type appstoreOAuthTrace struct {
	transport    http.RoundTripper
	callbackHost string
	callbackPath string
	responses    []appstoreOAuthHop
}

func (t *appstoreOAuthTrace) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := t.transport.RoundTrip(req)
	if err != nil || resp == nil {
		return resp, err
	}
	hop := appstoreOAuthHop{
		StatusCode:     resp.StatusCode,
		CallbackOrigin: req.URL.Scheme == "https" && req.URL.Host == t.callbackHost,
		CookieHeaders:  len(resp.Header.Values("Set-Cookie")),
	}
	for _, cookie := range resp.Cookies() {
		switch cookie.Name {
		case "openid", "accesstoken", "refreshtoken", "open_id", "access_token", "refresh_token":
			domain := strings.ToLower(strings.TrimPrefix(cookie.Domain, "."))
			switch domain {
			case "", t.callbackHost, "3g.qq.com", "qq.com":
			default:
				domain = "other"
			}
			path := cookie.Path
			switch path {
			case "", "/", "/pc_yyb", "/pc_yyb/", t.callbackPath:
			default:
				path = "other"
			}
			hop.Cookies = append(hop.Cookies, appstoreOAuthCookie{Name: cookie.Name, Domain: domain, Path: path})
		}
	}
	t.responses = append(t.responses, hop)
	return resp, nil
}

// Only recognize the exact refusal observed in the Windows login window.
// Never forward a response body, arbitrary message, or number from a redirect.
func (t *appstoreOAuthTrace) denialCode(resp *http.Response) int {
	if resp.Request == nil || resp.Request.URL == nil {
		return 0
	}
	u := resp.Request.URL
	if u.Scheme != "https" || u.Host != t.callbackHost || u.Path != t.callbackPath {
		return 0
	}
	const limit = 4096
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil || len(data) > limit {
		return 0
	}
	var reply struct {
		Code int    `json:"code"`
		Msg  string `json:"msg"`
	}
	if json.Unmarshal(data, &reply) == nil && reply.Code == -107 && reply.Msg == "RC_NO_AUTH_ERR" {
		return -107
	}
	return 0
}

// finish owns the final response body. Explicit denials take precedence over
// any cookies that might already be present in the session.
func (t *appstoreOAuthTrace) finish(resp *http.Response, missing *AppstoreOAuthCallbackError) *AppstoreOAuthCallbackError {
	defer resp.Body.Close()
	result := AppstoreOAuthCallbackError{
		StatusCode:         resp.StatusCode,
		OpenIDPresent:      true,
		AccessTokenPresent: true,
		Responses:          t.responses,
	}
	if missing != nil {
		result.OpenIDPresent = missing.OpenIDPresent
		result.AccessTokenPresent = missing.AccessTokenPresent
	}
	if result.Denied() {
		result.UpstreamCode = t.denialCode(resp)
	} else {
		_, _ = io.Copy(io.Discard, resp.Body)
	}
	if diagnostic, err := json.Marshal(result); err == nil {
		log.Printf("qr: appstore OAuth callback %s", diagnostic)
	}
	if missing != nil || result.Denied() {
		return &result
	}
	return nil
}
