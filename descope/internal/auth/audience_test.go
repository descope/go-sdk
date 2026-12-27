package auth

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/descope/go-sdk/descope"
	"github.com/descope/go-sdk/descope/sdk"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// the aud claim of jwtTokenValid, which is also the session token of the mocked refresh response
const testTokenAudience = "test"

// newAudienceTestAuth returns an auth service with the given config audience and a counter of the requests it sent
func newAudienceTestAuth(t *testing.T, audience ...string) (*authenticationService, *int) {
	t.Helper()
	calls := 0
	a, err := newTestAuthConf(&AuthParams{ProjectID: "a", PublicKey: publicKey, Audience: audience}, nil, DoOk(func(_ *http.Request) { calls++ }))
	require.NoError(t, err)
	return a, &calls
}

func requireAudienceMismatch(t *testing.T, ok bool, err error) {
	t.Helper()
	require.False(t, ok)
	require.ErrorIs(t, err, descope.ErrInvalidAudience)
	require.NotErrorIs(t, err, descope.ErrInvalidToken)
}

func TestValidateSessionWithTokenAudience(t *testing.T) {
	a, _ := newAudienceTestAuth(t)
	ok, token, err := a.ValidateSessionWithToken(context.Background(), jwtTokenValid)
	require.NoError(t, err)
	require.True(t, ok)
	assert.Equal(t, []string{testTokenAudience}, token.Audience)
	assert.NotContains(t, token.Claims, "aud")

	ok, _, err = a.ValidateSessionWithToken(context.Background(), jwtTokenValid, descope.WithAudience(testTokenAudience))
	require.NoError(t, err)
	require.True(t, ok)

	// one matching value is enough
	ok, _, err = a.ValidateSessionWithToken(context.Background(), jwtTokenValid, descope.WithAudience("other", testTokenAudience))
	require.NoError(t, err)
	require.True(t, ok)

	ok, token, err = a.ValidateSessionWithToken(context.Background(), jwtTokenValid, descope.WithAudience("other", "another"))
	requireAudienceMismatch(t, ok, err)
	assert.Nil(t, token)

	// the last option wins
	ok, _, err = a.ValidateSessionWithToken(context.Background(), jwtTokenValid, descope.WithAudience(testTokenAudience), descope.WithAudience("other"))
	requireAudienceMismatch(t, ok, err)
}

func TestValidateSessionAudienceOfToken(t *testing.T) {
	signingKey, _ := dpopNewKeyPair(t)
	a := dpopNewAuthForKey(t, signingKey)
	for name, test := range map[string]struct {
		aud      any
		expected []string
		match    string
	}{
		"none":     {aud: nil},
		"string":   {aud: "single", expected: []string{"single"}, match: "single"},
		"multiple": {aud: []string{"first", "second"}, expected: []string{"first", "second"}, match: "second"},
	} {
		t.Run(name, func(t *testing.T) {
			sessionToken := dpopSignSessionJWT(t, signingKey, map[string]any{"aud": test.aud})
			ok, token, err := a.ValidateSessionWithToken(context.Background(), sessionToken)
			require.NoError(t, err)
			require.True(t, ok)
			assert.Equal(t, test.expected, token.Audience)

			ok, _, err = a.ValidateSessionWithToken(context.Background(), sessionToken, descope.WithAudience("other"))
			requireAudienceMismatch(t, ok, err)

			if test.match != "" {
				ok, _, err = a.ValidateSessionWithToken(context.Background(), sessionToken, descope.WithAudience(test.match))
				require.NoError(t, err)
				require.True(t, ok)
			}
		})
	}
}

func TestValidateSessionConfigAudience(t *testing.T) {
	a, _ := newAudienceTestAuth(t, "other")
	ok, _, err := a.ValidateSessionWithToken(context.Background(), jwtTokenValid)
	requireAudienceMismatch(t, ok, err)

	// the option replaces the config audience
	ok, _, err = a.ValidateSessionWithToken(context.Background(), jwtTokenValid, descope.WithAudience(testTokenAudience))
	require.NoError(t, err)
	require.True(t, ok)

	a, _ = newAudienceTestAuth(t, "other", testTokenAudience)
	ok, _, err = a.ValidateSessionWithToken(context.Background(), jwtTokenValid)
	require.NoError(t, err)
	require.True(t, ok)
	ok, _, err = a.ValidateSessionWithToken(context.Background(), jwtTokenValid, descope.WithAudience("other"))
	requireAudienceMismatch(t, ok, err)
}

func TestValidateSessionWithRequestAudience(t *testing.T) {
	a, _ := newAudienceTestAuth(t)
	request := &http.Request{Header: http.Header{}}
	request.AddCookie(&http.Cookie{Name: descope.SessionCookieName, Value: jwtTokenValid})
	ok, _, err := a.ValidateSessionWithRequest(request, descope.WithAudience(testTokenAudience))
	require.NoError(t, err)
	require.True(t, ok)
	ok, _, err = a.ValidateSessionWithRequest(request, descope.WithAudience("other"))
	requireAudienceMismatch(t, ok, err)
}

// An audience option with nothing to check fails every function, before any request is sent
func TestSessionAudienceInvalidOption(t *testing.T) {
	request := &http.Request{Header: http.Header{}}
	request.AddCookie(&http.Cookie{Name: descope.SessionCookieName, Value: jwtTokenValid})
	request.AddCookie(&http.Cookie{Name: descope.RefreshCookieName, Value: jwtRTokenValid})
	ctx := context.Background()
	for name, option := range map[string]descope.SessionValidationOption{
		"no values":   descope.WithAudience(),
		"empty value": descope.WithAudience(""),
		"one empty":   descope.WithAudience(testTokenAudience, ""),
	} {
		t.Run(name, func(t *testing.T) {
			// the config audience matches, so only the option can fail the call
			a, calls := newAudienceTestAuth(t, testTokenAudience)
			for fn, call := range map[string]func() (bool, error){
				"ValidateSessionWithRequest": func() (bool, error) {
					ok, _, err := a.ValidateSessionWithRequest(request, option)
					return ok, err
				},
				"ValidateSessionWithToken": func() (bool, error) {
					ok, _, err := a.ValidateSessionWithToken(ctx, jwtTokenValid, option)
					return ok, err
				},
				"RefreshSessionWithRequest": func() (bool, error) {
					ok, _, err := a.RefreshSessionWithRequest(request, nil, option)
					return ok, err
				},
				"RefreshSessionWithToken": func() (bool, error) {
					ok, _, err := a.RefreshSessionWithToken(ctx, jwtRTokenValid, option)
					return ok, err
				},
				"RefreshSessionWithTokenAndWriter": func() (bool, error) {
					ok, _, err := a.RefreshSessionWithTokenAndWriter(ctx, jwtRTokenValid, nil, option)
					return ok, err
				},
				"RefreshSessionInfoWithToken": func() (bool, error) {
					ok, _, err := a.RefreshSessionInfoWithToken(ctx, jwtRTokenValid, option)
					return ok, err
				},
				"ValidateAndRefreshSessionWithRequest": func() (bool, error) {
					ok, _, err := a.ValidateAndRefreshSessionWithRequest(request, nil, option)
					return ok, err
				},
				"ValidateAndRefreshSessionWithTokens": func() (bool, error) {
					ok, _, err := a.ValidateAndRefreshSessionWithTokens(ctx, jwtTokenValid, jwtRTokenValid, option)
					return ok, err
				},
			} {
				ok, err := call()
				require.False(t, ok, fn)
				require.ErrorIs(t, err, descope.ErrInvalidArguments, fn)
			}
			assert.Zero(t, *calls)
		})
	}
}

func TestSessionValidationNilOption(t *testing.T) {
	a, _ := newAudienceTestAuth(t)
	ok, _, err := a.ValidateSessionWithToken(context.Background(), jwtTokenValid, nil)
	require.NoError(t, err)
	require.True(t, ok)
}

// The audience is checked on the new session token, so the refresh request is sent also on a mismatch
func TestRefreshSessionAudience(t *testing.T) {
	request := &http.Request{Header: http.Header{}}
	request.AddCookie(&http.Cookie{Name: descope.RefreshCookieName, Value: jwtRTokenValid})
	ctx := context.Background()
	for fn, call := range map[string]func(a *authenticationService, options ...descope.SessionValidationOption) (bool, error){
		"RefreshSessionWithRequest": func(a *authenticationService, options ...descope.SessionValidationOption) (bool, error) {
			ok, _, err := a.RefreshSessionWithRequest(request, nil, options...)
			return ok, err
		},
		"RefreshSessionWithToken": func(a *authenticationService, options ...descope.SessionValidationOption) (bool, error) {
			ok, _, err := a.RefreshSessionWithToken(ctx, jwtRTokenValid, options...)
			return ok, err
		},
		"RefreshSessionWithTokenAndWriter": func(a *authenticationService, options ...descope.SessionValidationOption) (bool, error) {
			ok, _, err := a.RefreshSessionWithTokenAndWriter(ctx, jwtRTokenValid, nil, options...)
			return ok, err
		},
		"RefreshSessionInfoWithToken": func(a *authenticationService, options ...descope.SessionValidationOption) (bool, error) {
			ok, _, err := a.RefreshSessionInfoWithToken(ctx, jwtRTokenValid, options...)
			return ok, err
		},
	} {
		t.Run(fn, func(t *testing.T) {
			a, calls := newAudienceTestAuth(t)
			ok, err := call(a, descope.WithAudience(testTokenAudience))
			require.NoError(t, err)
			require.True(t, ok)
			assert.Equal(t, 1, *calls)

			ok, err = call(a, descope.WithAudience("other"))
			requireAudienceMismatch(t, ok, err)
			assert.Equal(t, 2, *calls)

			// config audience
			a, _ = newAudienceTestAuth(t, "other")
			ok, err = call(a)
			requireAudienceMismatch(t, ok, err)
			ok, err = call(a, descope.WithAudience(testTokenAudience))
			require.NoError(t, err)
			require.True(t, ok)
		})
	}
}

// The refresh already happened, so its cookies are written also on a mismatch
func TestRefreshSessionAudienceMismatchKeepsCookies(t *testing.T) {
	a, _ := newAudienceTestAuth(t)
	response := httptest.NewRecorder()
	ok, _, err := a.RefreshSessionWithTokenAndWriter(context.Background(), jwtRTokenValid, response, descope.WithAudience("other"))
	requireAudienceMismatch(t, ok, err)
	require.NotEmpty(t, response.Result().Cookies())
}

// With refresh token rotation the old refresh token is spent, so a mismatch still returns the rotated one
func TestRefreshSessionInfoWithTokenAudienceMismatchKeepsRefreshToken(t *testing.T) {
	a, _ := newAudienceTestAuth(t)
	// the provided token differs from the refreshJwt of the response, as with rotation
	ok, info, err := a.RefreshSessionInfoWithToken(context.Background(), jwtTokenValid, descope.WithAudience("other"))
	requireAudienceMismatch(t, ok, err)
	require.NotNil(t, info)
	require.NotNil(t, info.RefreshToken)
	assert.Equal(t, jwtRTokenValid, info.RefreshToken.JWT)
	assert.Nil(t, info.SessionToken)

	// any other failure returns no info
	ok, info, err = a.RefreshSessionInfoWithToken(context.Background(), jwtTokenExpired, descope.WithAudience("other"))
	require.False(t, ok)
	require.Error(t, err)
	assert.Nil(t, info)
}

func TestValidateAndRefreshSessionWithTokensAudience(t *testing.T) {
	ctx := context.Background()
	a, calls := newAudienceTestAuth(t)
	ok, _, err := a.ValidateAndRefreshSessionWithTokens(ctx, jwtTokenValid, jwtRTokenValid, descope.WithAudience(testTokenAudience))
	require.NoError(t, err)
	require.True(t, ok)
	assert.Zero(t, *calls)

	// a live session for another audience is rejected without spending the refresh token
	ok, token, err := a.ValidateAndRefreshSessionWithTokens(ctx, jwtTokenValid, jwtRTokenValid, descope.WithAudience("other"))
	requireAudienceMismatch(t, ok, err)
	assert.Nil(t, token)
	assert.Zero(t, *calls)

	// an expired session is refreshed, and the audience is checked on the new session
	ok, _, err = a.ValidateAndRefreshSessionWithTokens(ctx, jwtTokenExpired, jwtRTokenValid, descope.WithAudience(testTokenAudience))
	require.NoError(t, err)
	require.True(t, ok)
	assert.Equal(t, 1, *calls)
	ok, _, err = a.ValidateAndRefreshSessionWithTokens(ctx, jwtTokenExpired, jwtRTokenValid, descope.WithAudience("other"))
	requireAudienceMismatch(t, ok, err)
	assert.Equal(t, 2, *calls)
	ok, _, err = a.ValidateAndRefreshSessionWithTokens(ctx, "", jwtRTokenValid, descope.WithAudience("other"))
	requireAudienceMismatch(t, ok, err)
	assert.Equal(t, 3, *calls)
}

func TestValidateAndRefreshSessionWithRequestAudience(t *testing.T) {
	request := &http.Request{Header: http.Header{}}
	request.AddCookie(&http.Cookie{Name: descope.SessionCookieName, Value: jwtTokenValid})
	request.AddCookie(&http.Cookie{Name: descope.RefreshCookieName, Value: jwtRTokenValid})
	a, calls := newAudienceTestAuth(t)
	ok, _, err := a.ValidateAndRefreshSessionWithRequest(request, nil, descope.WithAudience(testTokenAudience))
	require.NoError(t, err)
	require.True(t, ok)
	ok, _, err = a.ValidateAndRefreshSessionWithRequest(request, nil, descope.WithAudience("other"))
	requireAudienceMismatch(t, ok, err)
	assert.Zero(t, *calls)
}

// The middleware passes no option, so it enforces the config audience
func TestAuthenticationMiddlewareConfigAudience(t *testing.T) {
	for name, test := range map[string]struct {
		audience string
		status   int
	}{
		"match":    {audience: testTokenAudience, status: http.StatusOK},
		"mismatch": {audience: "other", status: http.StatusUnauthorized},
	} {
		t.Run(name, func(t *testing.T) {
			a, _ := newAudienceTestAuth(t, test.audience)
			handler := sdk.AuthenticationMiddleware(a, func(w http.ResponseWriter, _ *http.Request, err error) {
				assert.ErrorIs(t, err, descope.ErrInvalidAudience)
				w.WriteHeader(http.StatusUnauthorized)
			}, nil)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusOK)
			}))
			req := httptest.NewRequest(http.MethodGet, "/resource", nil)
			req.Header.Set("Authorization", "Bearer "+jwtTokenValid)
			res := httptest.NewRecorder()
			handler.ServeHTTP(res, req)
			assert.Equal(t, test.status, res.Result().StatusCode)
		})
	}
}
