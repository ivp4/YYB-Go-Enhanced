package qr

import (
	"encoding/json"
	"fmt"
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

// AppstoreOAuthCallbackError describes a completed callback whose cookie jar
// did not yield the required credentials. It contains no credential values.
type AppstoreOAuthCallbackError struct {
	StatusCode         int                `json:"http_status"`
	OpenIDPresent      bool               `json:"openid_present"`
	AccessTokenPresent bool               `json:"accesstoken_present"`
	Responses          []appstoreOAuthHop `json:"responses"`
}

func (e *AppstoreOAuthCallbackError) Error() string {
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

func (t *appstoreOAuthTrace) report(status int, missing *AppstoreOAuthCallbackError) {
	result := AppstoreOAuthCallbackError{
		StatusCode:         status,
		OpenIDPresent:      true,
		AccessTokenPresent: true,
		Responses:          t.responses,
	}
	if missing != nil {
		result.OpenIDPresent = missing.OpenIDPresent
		result.AccessTokenPresent = missing.AccessTokenPresent
		*missing = result
	}
	if diagnostic, err := json.Marshal(result); err == nil {
		log.Printf("qr: appstore OAuth callback %s", diagnostic)
	}
}
