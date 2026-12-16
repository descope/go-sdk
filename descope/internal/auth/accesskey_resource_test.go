package auth

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/descope/go-sdk/descope"
	"github.com/descope/go-sdk/descope/tests/helpers"
	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jwt"
	"github.com/stretchr/testify/require"
)

const resourceKeyAudience = "https://api.example.com"

// resourceKeyToken signs a session token like the one an access key bound to a resource gets: its aud is the
// resource's URIs, not the project ID.
func resourceKeyToken(t *testing.T, sign func(jwt.Token) string) string {
	t.Helper()
	tok := jwt.New()
	require.NoError(t, tok.Set("iss", "https://api.descope.com/P1"))
	require.NoError(t, tok.Set("sub", "K1"))
	require.NoError(t, tok.Set("aud", []string{resourceKeyAudience}))
	require.NoError(t, tok.Set("iat", time.Now()))
	require.NoError(t, tok.Set("exp", time.Now().Add(time.Hour)))
	require.NoError(t, tok.Set("drn", "DS"))
	require.NoError(t, tok.Set("permissions", []string{"read"}))
	return sign(tok)
}

func TestExchangeAccessKeyResourceAudience(t *testing.T) {
	p, k := compactTestProvider(t)
	sign := func(tok jwt.Token) string {
		c, err := jwt.Sign(tok, jwt.WithKey(jwa.ES384(), k))
		require.NoError(t, err)
		return string(c)
	}
	sessionJWT := resourceKeyToken(t, sign)

	authParams := &AuthParams{ProjectID: "P1", PublicKey: p.conf.PublicKey}
	exchange := func(t *testing.T, jwtValue string, loginOptions *descope.AccessKeyLoginOptions) (bool, *descope.Token, error) {
		body := fmt.Sprintf(`{"sessionJwt": %q}`, jwtValue)
		response := map[string]any{}
		require.NoError(t, json.Unmarshal([]byte(body), &response))
		a, err := newTestAuthConf(authParams, nil, helpers.DoOkWithBody(func(_ *http.Request) {}, response))
		require.NoError(t, err)
		return a.ExchangeAccessKey(context.Background(), "K1secret", loginOptions)
	}

	for name, loginOptions := range map[string]*descope.AccessKeyLoginOptions{
		"without a requested resource": nil,
		"with the requested resource":  {Resource: resourceKeyAudience},
	} {
		t.Run(name, func(t *testing.T) {
			ok, token, err := exchange(t, sessionJWT, loginOptions)
			require.NoError(t, err)
			require.True(t, ok)
			require.NotNil(t, token)
			require.Equal(t, "K1", token.ID)
			require.Equal(t, "P1", token.ProjectID)
			require.Equal(t, []any{"read"}, token.Claims["permissions"])
		})
	}

	t.Run("the token still validates as a session token", func(t *testing.T) {
		a, err := newTestAuthConf(authParams, nil, helpers.DoOk(nil))
		require.NoError(t, err)
		ok, token, err := a.ValidateSessionWithToken(context.Background(), sessionJWT)
		require.NoError(t, err)
		require.True(t, ok)
		require.Equal(t, "K1", token.ID)
	})

	t.Run("a token signed by another key is still rejected", func(t *testing.T) {
		_, other := compactTestProvider(t)
		forged := resourceKeyToken(t, func(tok jwt.Token) string {
			c, err := jwt.Sign(tok, jwt.WithKey(jwa.ES384(), other))
			require.NoError(t, err)
			return string(c)
		})
		ok, token, err := exchange(t, forged, &descope.AccessKeyLoginOptions{Resource: resourceKeyAudience})
		require.Error(t, err)
		require.False(t, ok)
		require.Nil(t, token)
	})
}
