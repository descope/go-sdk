package auth

import (
	"context"
	"net/http"
	"strings"

	"github.com/descope/go-sdk/descope"
	"github.com/descope/go-sdk/descope/api"
)

// Sent by a browser that could not renew its device proof.
// https://w3c.github.io/webappsec-dbsc/#header-secure-session-skipped
const secureSessionSkippedHeaderName = "Secure-Session-Skipped"

// refreshCredentials is a refresh token, with the browser's proof that it holds the device the token is bound to.
// Descope rejects a bound refresh token that comes without its proof.
type refreshCredentials struct {
	token        string
	proofCookies []*http.Cookie
	proofSkipped string
}

// requestCredentials returns the session token and the refresh credentials of the request.
func (auth *authenticationsBase) requestCredentials(r *http.Request) (string, refreshCredentials) {
	sessionToken, refreshToken := auth.requestTokensProvider.ProvideTokens(r)
	refresh := refreshCredentials{token: refreshToken}
	if r == nil {
		return sessionToken, refresh
	}
	refresh.proofSkipped = r.Header.Get(secureSessionSkippedHeaderName)
	for _, c := range r.Cookies() {
		if c.Name == descope.DeviceBoundRefreshCookieName || strings.HasPrefix(c.Name, descope.DeviceBoundRefreshCookieName+"-") {
			refresh.proofCookies = append(refresh.proofCookies, c)
		}
	}
	return sessionToken, refresh
}

func (auth *authenticationsBase) postWithRefresh(ctx context.Context, uri string, body any, options *api.HTTPRequest, refresh refreshCredentials) (*api.HTTPResponse, error) {
	return auth.client.DoPostRequest(ctx, uri, body, refresh.addProof(options), refresh.token)
}

func (auth *authenticationsBase) getWithRefresh(ctx context.Context, uri string, refresh refreshCredentials) (*api.HTTPResponse, error) {
	return auth.client.DoGetRequest(ctx, uri, refresh.addProof(nil), refresh.token)
}

func (refresh refreshCredentials) addProof(options *api.HTTPRequest) *api.HTTPRequest {
	if options == nil {
		options = &api.HTTPRequest{}
	}
	options.Cookies = refresh.proofCookies
	if refresh.proofSkipped != "" {
		options.Headers = map[string]string{secureSessionSkippedHeaderName: refresh.proofSkipped}
	}
	return options
}
