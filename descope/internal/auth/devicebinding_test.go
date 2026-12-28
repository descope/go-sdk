package auth

import (
	"context"
	"net/http"
	"testing"

	"github.com/descope/go-sdk/descope"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Every method that takes the refresh token from a request
var requestRefreshTokenCalls = map[string]func(a *authenticationService, r *http.Request) error{
	"Logout":    func(a *authenticationService, r *http.Request) error { return a.Logout(r, nil) },
	"LogoutAll": func(a *authenticationService, r *http.Request) error { return a.LogoutAll(r, nil) },
	"Me":        func(a *authenticationService, r *http.Request) error { _, err := a.Me(r); return err },
	"MyTenants": func(a *authenticationService, r *http.Request) error {
		_, err := a.MyTenants(context.Background(), r, true, nil)
		return err
	},
	"History": func(a *authenticationService, r *http.Request) error { _, err := a.History(r); return err },
	"RefreshSessionWithRequest": func(a *authenticationService, r *http.Request) error {
		_, _, err := a.RefreshSessionWithRequest(r, nil)
		return err
	},
	"ValidateAndRefreshSessionWithRequest": func(a *authenticationService, r *http.Request) error {
		_, _, err := a.ValidateAndRefreshSessionWithRequest(r, nil)
		return err
	},
	"SelectTenantWithRequest": func(a *authenticationService, r *http.Request) error {
		_, err := a.SelectTenantWithRequest(context.Background(), "t1", r, nil)
		return err
	},
	"OTP.SignIn": func(a *authenticationService, r *http.Request) error {
		_, err := a.OTP().SignIn(context.Background(), descope.MethodEmail, "a@b.com", r, stepup)
		return err
	},
	"OTP.UpdateUserEmail": func(a *authenticationService, r *http.Request) error {
		_, err := a.OTP().UpdateUserEmail(context.Background(), "id", "a@b.com", nil, r)
		return err
	},
	"OTP.UpdateUserPhone": func(a *authenticationService, r *http.Request) error {
		_, err := a.OTP().UpdateUserPhone(context.Background(), descope.MethodSMS, "id", "+11111111111", nil, r)
		return err
	},
	"MagicLink.SignIn": func(a *authenticationService, r *http.Request) error {
		_, err := a.MagicLink().SignIn(context.Background(), descope.MethodEmail, "a@b.com", "https://x.com", r, stepup)
		return err
	},
	"MagicLink.UpdateUserEmail": func(a *authenticationService, r *http.Request) error {
		_, err := a.MagicLink().UpdateUserEmail(context.Background(), "id", "a@b.com", "https://x.com", nil, r)
		return err
	},
	"MagicLink.UpdateUserPhone": func(a *authenticationService, r *http.Request) error {
		_, err := a.MagicLink().UpdateUserPhone(context.Background(), descope.MethodSMS, "id", "+11111111111", "https://x.com", nil, r)
		return err
	},
	"EnchantedLink.SignIn": func(a *authenticationService, r *http.Request) error {
		_, err := a.EnchantedLink().SignIn(context.Background(), "a@b.com", "https://x.com", r, stepup)
		return err
	},
	"EnchantedLink.UpdateUserEmail": func(a *authenticationService, r *http.Request) error {
		_, err := a.EnchantedLink().UpdateUserEmail(context.Background(), "id", "a@b.com", "https://x.com", nil, r)
		return err
	},
	"EnchantedLink.SignInWithPhone": func(a *authenticationService, r *http.Request) error {
		_, err := a.EnchantedLink().SignInWithPhone(context.Background(), "+11111111111", "https://x.com", r, stepup)
		return err
	},
	"EnchantedLink.UpdateUserPhone": func(a *authenticationService, r *http.Request) error {
		_, err := a.EnchantedLink().UpdateUserPhone(context.Background(), "id", "+11111111111", "https://x.com", nil, r)
		return err
	},
	"TOTP.UpdateUser": func(a *authenticationService, r *http.Request) error {
		_, err := a.TOTP().UpdateUser(context.Background(), "id", r)
		return err
	},
	"TOTP.SignInCode": func(a *authenticationService, r *http.Request) error {
		_, err := a.TOTP().SignInCode(context.Background(), "id", "123456", r, stepup, nil)
		return err
	},
	"NOTP.SignIn": func(a *authenticationService, r *http.Request) error {
		_, err := a.NOTP().SignIn(context.Background(), "id", r, stepup)
		return err
	},
	"NOTP.UpdateUser": func(a *authenticationService, r *http.Request) error {
		_, err := a.NOTP().UpdateUser(context.Background(), "id", "+11111111111", nil, r)
		return err
	},
	"OAuth.Start": func(a *authenticationService, r *http.Request) error {
		_, err := a.OAuth().Start(context.Background(), descope.OAuthGoogle, "https://x.com", "", r, stepup, nil)
		return err
	},
	"OAuth.UpdateUser": func(a *authenticationService, r *http.Request) error {
		_, err := a.OAuth().UpdateUser(context.Background(), descope.OAuthGoogle, "https://x.com", "", false, r, nil, nil)
		return err
	},
	"SAML.Start": func(a *authenticationService, r *http.Request) error {
		_, err := a.SAML().Start(context.Background(), "t1", "https://x.com", r, stepup, nil)
		return err
	},
	"SSO.Start": func(a *authenticationService, r *http.Request) error {
		_, err := a.SSO().Start(context.Background(), "t1", "https://x.com", "", "", "", r, stepup, nil)
		return err
	},
	"WebAuthn.SignInStart": func(a *authenticationService, r *http.Request) error {
		_, err := a.WebAuthn().SignInStart(context.Background(), "id", "https://x.com", r, stepup)
		return err
	},
	"WebAuthn.UpdateUserDeviceStart": func(a *authenticationService, r *http.Request) error {
		_, err := a.WebAuthn().UpdateUserDeviceStart(context.Background(), "id", "https://x.com", r)
		return err
	},
	"Password.UpdateUserPassword": func(a *authenticationService, r *http.Request) error {
		return a.Password().UpdateUserPassword(context.Background(), "id", "pass", r)
	},
}

var stepup = &descope.LoginOptions{Stepup: true}

// runRequestCall returns the request that the SDK sent to Descope
func runRequestCall(t *testing.T, call func(a *authenticationService, r *http.Request) error, r *http.Request) *http.Request {
	t.Helper()
	var sent *http.Request
	// an error response, only the outgoing request matters here
	a, err := newTestAuth(nil, DoBadRequest(func(r *http.Request) { sent = r }))
	require.NoError(t, err)
	require.Error(t, call(a, r))
	require.NotNil(t, sent, "nothing was sent")
	return sent
}

func TestDeviceBindingForwarded(t *testing.T) {
	for name, call := range requestRefreshTokenCalls {
		t.Run(name, func(t *testing.T) {
			r := &http.Request{Header: http.Header{}}
			r.AddCookie(&http.Cookie{Name: descope.RefreshCookieName, Value: jwtRTokenValid})
			r.AddCookie(&http.Cookie{Name: descope.DeviceBoundRefreshCookieName, Value: "1.abc"})
			r.AddCookie(&http.Cookie{Name: descope.DeviceBoundRefreshCookieName + "-custom", Value: "2.def"}) // project with a custom refresh cookie name
			r.AddCookie(&http.Cookie{Name: descope.DeviceBoundRefreshCookieName + "X", Value: "x"})           // only the prefix matches
			r.AddCookie(&http.Cookie{Name: "app", Value: "secret"})
			r.Header.Set(secureSessionSkippedHeaderName, "unreachable")
			r.Header.Set("X-App", "secret")

			sent := runRequestCall(t, call, r)

			assert.Equal(t, descope.DeviceBoundRefreshCookieName+"=1.abc; "+descope.DeviceBoundRefreshCookieName+"-custom=2.def", sent.Header.Get("Cookie"))
			assert.Equal(t, []string{"unreachable"}, sent.Header.Values(secureSessionSkippedHeaderName))
			assert.Empty(t, sent.Header.Get("X-App"))
		})
	}
}

func TestDeviceBindingAbsent(t *testing.T) {
	for name, call := range requestRefreshTokenCalls {
		t.Run(name, func(t *testing.T) {
			r := &http.Request{Header: http.Header{}}
			r.AddCookie(&http.Cookie{Name: descope.RefreshCookieName, Value: jwtRTokenValid})

			sent := runRequestCall(t, call, r)

			assert.NotContains(t, sent.Header, "Cookie")
			assert.NotContains(t, sent.Header, secureSessionSkippedHeaderName)
		})
	}
}

// A plain sign-in sends no refresh token, so a leftover cookie from an older session must stay behind
func TestDeviceBindingWithoutRefreshToken(t *testing.T) {
	r := &http.Request{Header: http.Header{}}
	r.AddCookie(&http.Cookie{Name: descope.RefreshCookieName, Value: jwtRTokenValid})
	r.AddCookie(&http.Cookie{Name: descope.DeviceBoundRefreshCookieName, Value: "leftover"})
	r.Header.Set(secureSessionSkippedHeaderName, "unreachable")

	sent := runRequestCall(t, func(a *authenticationService, r *http.Request) error {
		_, err := a.OTP().SignIn(context.Background(), descope.MethodEmail, "a@b.com", r, nil)
		return err
	}, r)

	assert.NotContains(t, sent.Header, "Cookie")
	assert.NotContains(t, sent.Header, secureSessionSkippedHeaderName)
}

// The browser has to renew the proof first, so sending the same request again only makes the user wait
func TestDeviceBindingSkippedNotRetried(t *testing.T) {
	r := &http.Request{Header: http.Header{}}
	r.AddCookie(&http.Cookie{Name: descope.RefreshCookieName, Value: jwtRTokenValid})
	r.Header.Set(secureSessionSkippedHeaderName, "unreachable")
	calls := 0
	a, err := newTestAuth(nil, func(_ *http.Request) (*http.Response, error) {
		calls++
		return &http.Response{StatusCode: http.StatusServiceUnavailable, Body: http.NoBody}, nil
	})
	require.NoError(t, err)

	_, _, err = a.RefreshSessionWithRequest(r, nil)

	require.Error(t, err)
	assert.Equal(t, 1, calls)
}
