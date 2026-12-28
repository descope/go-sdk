package auth

import (
	"context"
	"net/http"
	"strings"

	"github.com/descope/go-sdk/descope"
	"github.com/descope/go-sdk/descope/api"
)

// Sent by a browser that could not renew its device proof. It never replaces the proof. Per the DBSC protocol:
// https://w3c.github.io/webappsec-dbsc/#header-secure-session-skipped
const secureSessionSkippedHeaderName = "Secure-Session-Skipped"

// refreshCredentials is a refresh token, with the browser's optional proof that it holds the device the token is bound to,
// per the DBSC protocol: https://developer.chrome.com/docs/web-platform/device-bound-session-credentials
// Descope rejects a bound refresh token that comes without its proof.
type refreshCredentials struct {
	refreshToken       string
	deviceProofCookies []*http.Cookie
	deviceProofSkipped string
}

// provideTokens returns the session token and the refresh credentials of the request.
func (auth *authenticationsBase) provideTokens(r *http.Request) (string, refreshCredentials) {
	sessionToken, refreshToken := auth.requestTokensProvider.ProvideTokens(r)
	refresh := refreshCredentials{refreshToken: refreshToken}
	if r == nil {
		return sessionToken, refresh
	}
	refresh.deviceProofSkipped = r.Header.Get(secureSessionSkippedHeaderName)
	for _, c := range r.Cookies() {
		if c.Name == descope.DeviceBoundRefreshCookieName || strings.HasPrefix(c.Name, descope.DeviceBoundRefreshCookieName+"-") {
			refresh.deviceProofCookies = append(refresh.deviceProofCookies, c)
		}
	}
	return sessionToken, refresh
}

func (auth *authenticationsBase) postWithRefresh(ctx context.Context, uri string, body any, options *api.HTTPRequest, refresh refreshCredentials) (*api.HTTPResponse, error) {
	return auth.client.DoPostRequest(ctx, uri, body, refresh.addDeviceProof(options), api.RawCredential(refresh.refreshToken))
}

func (auth *authenticationsBase) getWithRefresh(ctx context.Context, uri string, options *api.HTTPRequest, refresh refreshCredentials) (*api.HTTPResponse, error) {
	return auth.client.DoGetRequest(ctx, uri, refresh.addDeviceProof(options), api.RawCredential(refresh.refreshToken))
}

func (refresh refreshCredentials) addDeviceProof(options *api.HTTPRequest) *api.HTTPRequest {
	if options == nil {
		options = &api.HTTPRequest{}
	}
	options.Cookies = refresh.deviceProofCookies
	if refresh.deviceProofSkipped != "" {
		options.Headers = map[string]string{secureSessionSkippedHeaderName: refresh.deviceProofSkipped}
		options.NoRetry = true // only the browser can renew the proof
	}
	return options
}
