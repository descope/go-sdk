package client

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"filippo.io/mldsa"
	"github.com/descope/go-sdk/descope"
	"github.com/descope/go-sdk/descope/logger"
	"github.com/descope/go-sdk/descope/tests/mocks"
	mocksauth "github.com/descope/go-sdk/descope/tests/mocks/auth"
	mocksmgmt "github.com/descope/go-sdk/descope/tests/mocks/mgmt"
	"github.com/lestrrat-go/jwx/v4/jwa"
	"github.com/lestrrat-go/jwx/v4/jwk"
	"github.com/lestrrat-go/jwx/v4/jws"
	"github.com/lestrrat-go/jwx/v4/jwt"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestEnvVariableProjectID(t *testing.T) {
	expectedProjectID := "test"
	err := os.Setenv(descope.EnvironmentVariableProjectID, expectedProjectID)
	defer func() {
		err = os.Setenv(descope.EnvironmentVariableProjectID, "")
		require.NoError(t, err)
	}()
	require.NoError(t, err)
	a, err := New()
	require.NoError(t, err)
	assert.EqualValues(t, expectedProjectID, a.config.ProjectID)
	assert.NotNil(t, a.Auth)
	assert.NotNil(t, a.Management)
}

func TestEnvVariablePublicKey(t *testing.T) {
	expectedPublicKey := "test"
	err := os.Setenv(descope.EnvironmentVariablePublicKey, expectedPublicKey)
	defer func() {
		err = os.Setenv(descope.EnvironmentVariablePublicKey, "")
		require.NoError(t, err)
	}()
	require.NoError(t, err)
	a, err := NewWithConfig(&Config{ProjectID: "a"})
	require.NoError(t, err)
	assert.EqualValues(t, expectedPublicKey, a.config.PublicKey)
	assert.NotNil(t, a.Auth)
	assert.NotNil(t, a.Management)
}

func TestEnvVariableManagementKey(t *testing.T) {
	expectedManagementKey := "test"
	err := os.Setenv(descope.EnvironmentVariableManagementKey, expectedManagementKey)
	defer func() {
		err = os.Setenv(descope.EnvironmentVariableManagementKey, "")
		require.NoError(t, err)
	}()
	require.NoError(t, err)
	a, err := NewWithConfig(&Config{ProjectID: "a"})
	require.NoError(t, err)
	assert.EqualValues(t, expectedManagementKey, a.config.ManagementKey)
	assert.NotNil(t, a.Auth)
	assert.NotNil(t, a.Management)
}

// A 256-bit JWK with an all-zero key, valid for the SDK's startup checks
const testJWEKey = `{"kty":"oct","kid":"test-kid","k":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}`

func TestEnvVariableJWTEncryptionKeys(t *testing.T) {
	t.Setenv(descope.EnvironmentVariableJWTEncryptionKeys, testJWEKey)
	a, err := NewWithConfig(&Config{ProjectID: "a"})
	require.NoError(t, err)
	assert.Equal(t, []string{testJWEKey}, a.config.JWTEncryptionKeys)
}

func TestConfigJWTEncryptionKeysOverrideEnvVariable(t *testing.T) {
	t.Setenv(descope.EnvironmentVariableJWTEncryptionKeys, "not-a-jwk")
	a, err := NewWithConfig(&Config{ProjectID: "a", JWTEncryptionKeys: []string{testJWEKey}})
	require.NoError(t, err)
	assert.Equal(t, []string{testJWEKey}, a.config.JWTEncryptionKeys)
}

func TestInvalidJWTEncryptionKeysEnvVariable(t *testing.T) {
	t.Setenv(descope.EnvironmentVariableJWTEncryptionKeys, "not-a-jwk")
	_, err := NewWithConfig(&Config{ProjectID: "a"})
	require.ErrorIs(t, err, descope.ErrInvalidArguments)
}

func TestEnvVariableAuthManagementKey(t *testing.T) {
	expectedManagementKey := "test"
	err := os.Setenv(descope.EnvironmentVariableAuthManagementKey, expectedManagementKey)
	defer func() {
		err = os.Setenv(descope.EnvironmentVariableAuthManagementKey, "")
		require.NoError(t, err)
	}()
	require.NoError(t, err)
	a, err := NewWithConfig(&Config{ProjectID: "a"})
	require.NoError(t, err)
	assert.EqualValues(t, expectedManagementKey, a.config.AuthManagementKey)
	assert.NotNil(t, a.Auth)
	assert.NotNil(t, a.Management)
}

func TestManagementKeys(t *testing.T) {
	expectedManagementKey := "management-key"
	expectedAuthManagementKey := "auth-management-key"
	projectID := "test-project"

	// Capture the last request
	var lastRequest *http.Request
	mockClient := mocks.NewTestClient(func(r *http.Request) (*http.Response, error) {
		lastRequest = r
		return &http.Response{
			StatusCode: 200,
			Body:       io.NopCloser(strings.NewReader(`{}`)),
			Header:     make(http.Header),
		}, nil
	})

	// Create client with both management keys
	client, err := NewWithConfig(&Config{
		ProjectID:         projectID,
		ManagementKey:     expectedManagementKey,
		AuthManagementKey: expectedAuthManagementKey,
		DefaultClient:     mockClient,
	})
	require.NoError(t, err)
	assert.EqualValues(t, expectedManagementKey, client.config.ManagementKey)
	assert.EqualValues(t, expectedAuthManagementKey, client.config.AuthManagementKey)

	ctx := context.Background()

	// Test 1: Management API should use ManagementKey
	_, _ = client.Management.User().Load(ctx, "test-user")
	require.NotNil(t, lastRequest)
	authHeader := lastRequest.Header.Get("Authorization")
	expectedMgmtBearer := fmt.Sprintf("Bearer %s:%s", projectID, expectedManagementKey)
	assert.Equal(t, expectedMgmtBearer, authHeader)

	// Test 2: Auth API should use AuthManagementKey
	_, _ = client.Auth.OTP().SignIn(ctx, descope.MethodEmail, "test@example.com", nil, nil)
	require.NotNil(t, lastRequest)
	authHeader = lastRequest.Header.Get("Authorization")
	expectedAuthBearer := fmt.Sprintf("Bearer %s:%s", projectID, expectedAuthManagementKey)
	assert.Equal(t, expectedAuthBearer, authHeader)

	// Test 3: Auth API with a refresh JWT and a management key
	refreshJWT := "test-refresh-jwt"
	cookie := &http.Cookie{Name: descope.RefreshCookieName, Value: refreshJWT}
	_, _ = client.Auth.OTP().UpdateUserEmail(ctx, "test@example.com", "test@example.com", nil, &http.Request{
		Header: http.Header{"Cookie": []string{cookie.String()}},
	})
	require.NotNil(t, lastRequest)
	authHeader = lastRequest.Header.Get("Authorization")
	expectedAuthBearer = fmt.Sprintf("Bearer %s:%s:%s", projectID, refreshJWT, expectedAuthManagementKey)
	assert.Equal(t, expectedAuthBearer, authHeader)
}

func TestFetchLicenseSuccess(t *testing.T) {
	mockClient := mocks.NewTestClient(func(_ *http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: 200,
			Body:       io.NopCloser(strings.NewReader(`{"rateLimitTier":"tier4"}`)),
			Header:     make(http.Header),
		}, nil
	})
	client, err := NewWithConfig(&Config{
		ProjectID:     "test",
		ManagementKey: "mgmt-key",
		DefaultClient: mockClient,
	})
	require.NoError(t, err)
	assert.NotNil(t, client)
}

func TestFetchLicenseFGALicenseType(t *testing.T) {
	fgaHeaders := map[string]string{}
	mockClient := mocks.NewTestClient(func(r *http.Request) (*http.Response, error) {
		body := `{}`
		if strings.Contains(r.URL.Path, "mgmt/license") {
			body = `{"rateLimitTier":"tier4","fgaLicenseType":"fga-enterprise"}`
		}
		fgaHeaders[r.URL.Path] = r.Header.Get("x-descope-fga-license")
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body)), Header: make(http.Header)}, nil
	})
	client, err := NewWithConfig(&Config{
		ProjectID:     "test",
		ManagementKey: "mgmt-key",
		DefaultClient: mockClient,
	})
	require.NoError(t, err)

	require.NoError(t, client.Management.FGA().DeleteRelations(context.Background(), []*descope.FGARelation{{Resource: "r", ResourceType: "doc", Relation: "owner", Target: "u", TargetType: "user"}}))
	require.NoError(t, client.Management.Tenant().Delete(context.Background(), "t1", false))
	assert.Equal(t, "fga-enterprise", fgaHeaders["/v1/mgmt/fga/relations/delete"])
	assert.Contains(t, fgaHeaders, "/v1/mgmt/tenant/delete")
	assert.Empty(t, fgaHeaders["/v1/mgmt/tenant/delete"])
}

func TestConcurrentClients(t *testing.T) {
	// This test should be run with the 'race' flag, to ensure that
	// creating two client in a concurrent manner is safe

	c, err := NewWithConfig(&Config{ProjectID: "a", PublicKey: "test", LogLevel: logger.LogDebugLevel})
	assert.NoError(t, err)
	go func() {
		_, err2 := NewWithConfig(&Config{ProjectID: "a", PublicKey: "test", LogLevel: logger.LogDebugLevel})
		assert.NoError(t, err2)
	}()

	// SignUpOrIn is called to trigger logging, to ensure it is safe
	// during a concurrent creation of another client
	_, _ = c.Auth.OTP().SignUpOrIn(context.Background(), descope.MethodEmail, "test@test.com", nil)
}

func TestEmptyProjectID(t *testing.T) {
	_, err := New()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "Project ID is missing")
}

func TestAllowEmptyProjectID(t *testing.T) {
	a, err := NewWithConfig(&Config{AllowEmptyProjectID: true})
	require.NoError(t, err)
	assert.Empty(t, a.config.ProjectID)
	assert.NotNil(t, a.Auth)
	assert.NotNil(t, a.Management)
}

func TestEmptyConfig(t *testing.T) {
	_, err := NewWithConfig(nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "config")
}

func TestDescopeSDKMock(t *testing.T) {
	updateJWTWithCustomClaimsCalled := false
	validateSessionResponse := "test1"
	updateJWTWithCustomClaimsResponse := "test2"
	api := DescopeClient{
		Auth: &mocksauth.MockAuthentication{
			MockSession: mocksauth.MockSession{
				ValidateAndRefreshSessionResponseFailure: true,
				ValidateAndRefreshSessionResponse:        &descope.Token{JWT: validateSessionResponse},
				ValidateAndRefreshSessionError:           descope.ErrPublicKey,
			},
		},
		Management: &mocksmgmt.MockManagement{
			MockJWT: &mocksmgmt.MockJWT{
				UpdateJWTWithCustomClaimsResponse: updateJWTWithCustomClaimsResponse,
				UpdateJWTWithCustomClaimsAssert: func(jwt string, _ map[string]any, _ int32) {
					updateJWTWithCustomClaimsCalled = true
					assert.EqualValues(t, "some jwt", jwt)
				},
			},
		},
	}
	ctx := context.Background()
	ok, info, err := api.Auth.ValidateAndRefreshSessionWithRequest(nil, nil)
	assert.False(t, ok)
	assert.NotEmpty(t, info)
	assert.EqualValues(t, validateSessionResponse, info.JWT)
	assert.ErrorIs(t, err, descope.ErrPublicKey)

	res, err := api.Management.JWT().UpdateJWTWithCustomClaims(ctx, "some jwt", nil, 0)
	require.NoError(t, err)
	assert.True(t, updateJWTWithCustomClaimsCalled)
	assert.EqualValues(t, updateJWTWithCustomClaimsResponse, res)
}

func TestProtocolVersionHeaderFollowsCachedKeySet(t *testing.T) {
	mldsaKey, err := mldsa.GenerateKey(mldsa.MLDSA44())
	require.NoError(t, err)
	akpKeySet := fmt.Sprintf(`{"keys":[{"kty":"AKP","alg":"ML-DSA-44","kid":"mldsa44","use":"sig","pub":%q}]}`, base64.RawURLEncoding.EncodeToString(mldsaKey.PublicKey().Bytes()))
	unknownKidToken := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"ML-DSA-44","kid":"unknown","typ":"JWT"}`)) + "." + base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"u"}`)) + "." + base64.RawURLEncoding.EncodeToString([]byte("sig"))

	tests := map[string]struct {
		publicKey string
		expected  string
	}{
		"no pinned key":        {publicKey: "", expected: "2"},
		"pinned RS256 key":     {publicKey: `{"kty":"RSA","kid":"k","alg":"RS256","n":"AQAB","e":"AQAB"}`, expected: ""},
		"pinned unparsable":    {publicKey: "not json", expected: ""},
		"pinned ML-DSA-44 key": {publicKey: `{"kty":"AKP","kid":"k","alg":"ML-DSA-44","pub":"AA"}`, expected: ""},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			t.Setenv(descope.EnvironmentVariablePublicKey, "")
			var lastHeader http.Header
			httpClient := mocks.NewTestClient(func(r *http.Request) (*http.Response, error) {
				body := `{}`
				if strings.Contains(r.URL.Path, "/keys/") {
					body = akpKeySet
				} else {
					lastHeader = r.Header.Clone()
				}
				return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body))}, nil
			})
			a, err := NewWithConfig(&Config{ProjectID: "a", PublicKey: test.publicKey, ManagementKey: "m", DefaultClient: httpClient})
			require.NoError(t, err)
			_, _ = a.Auth.OTP().SignUpOrIn(context.Background(), descope.MethodEmail, "a@b.c", nil)
			require.NotNil(t, lastHeader)
			assert.Empty(t, lastHeader.Get("x-descope-protocol-version"))

			_, _, _ = a.Auth.ValidateSessionWithToken(context.Background(), unknownKidToken)
			lastHeader = nil
			_, _ = a.Auth.OTP().SignUpOrIn(context.Background(), descope.MethodEmail, "a@b.c", nil)
			require.NotNil(t, lastHeader)
			assert.Equal(t, test.expected, lastHeader.Get("x-descope-protocol-version"))
			lastHeader = nil
			_, _ = a.Management.User().Load(context.Background(), "u")
			require.NotNil(t, lastHeader)
			assert.Equal(t, test.expected, lastHeader.Get("x-descope-protocol-version"))
		})
	}
}

func TestConfigAudienceEmptyValue(t *testing.T) {
	for _, audience := range [][]string{{}, {""}, {"a", ""}} {
		c, err := NewWithConfig(&Config{ProjectID: "a", PublicKey: "test", Audience: audience})
		require.ErrorIs(t, err, descope.ErrInvalidArguments)
		require.ErrorContains(t, err, "Audience config cannot be an empty list or contain an empty value")
		require.Nil(t, c)
	}
}

func TestConfigAudience(t *testing.T) {
	raw, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	priv, err := jwk.Import(raw)
	require.NoError(t, err)
	pub, err := priv.PublicKey()
	require.NoError(t, err)
	require.NoError(t, pub.Set(jwk.KeyIDKey, "aud-test"))
	require.NoError(t, pub.Set(jwk.AlgorithmKey, jwa.ES256()))
	pubJSON, err := json.Marshal(pub)
	require.NoError(t, err)

	tok := jwt.New()
	require.NoError(t, tok.Set(jwt.AudienceKey, []string{"api-a"}))
	require.NoError(t, tok.Set(jwt.IssuerKey, "a"))
	require.NoError(t, tok.Set(jwt.ExpirationKey, time.Now().Add(time.Hour)))
	require.NoError(t, tok.Set("drn", descope.SessionCookieName))
	hdrs := jws.NewHeaders()
	require.NoError(t, hdrs.Set(jws.KeyIDKey, "aud-test"))
	signed, err := jwt.Sign(tok, jwt.WithKey(jwa.ES256(), priv, jws.WithProtectedHeaders(hdrs)))
	require.NoError(t, err)

	for name, test := range map[string]struct {
		audience []string
		err      error
	}{
		"none":     {},
		"match":    {audience: []string{"api-b", "api-a"}},
		"mismatch": {audience: []string{"api-b"}, err: descope.ErrInvalidAudience},
	} {
		t.Run(name, func(t *testing.T) {
			c, err := NewWithConfig(&Config{ProjectID: "a", PublicKey: string(pubJSON), Audience: test.audience})
			require.NoError(t, err)
			ok, token, err := c.Auth.ValidateSessionWithToken(context.Background(), string(signed))
			if test.err != nil {
				require.ErrorIs(t, err, test.err)
				require.False(t, ok)
				return
			}
			require.NoError(t, err)
			require.True(t, ok)
			assert.Equal(t, []string{"api-a"}, token.Audience)
		})
	}
}
