package auth

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"filippo.io/mldsa"
	"github.com/descope/go-sdk/descope"
	"github.com/descope/go-sdk/descope/api"
	"github.com/descope/go-sdk/descope/internal/utils"
	"github.com/descope/go-sdk/descope/tests/mocks"
	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/lestrrat-go/jwx/v3/jws"
	"github.com/lestrrat-go/jwx/v3/jwt"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type mixedKeySet struct {
	rsaKey   *rsa.PrivateKey
	ecKey    *ecdsa.PrivateKey
	mldsaKey *mldsa.PrivateKey
	jwks     []string
}

func newMixedKeySet(t *testing.T) *mixedKeySet {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	mldsaKey, err := mldsa.GenerateKey(mldsa.MLDSA44())
	require.NoError(t, err)
	return &mixedKeySet{
		rsaKey:   rsaKey,
		ecKey:    ecKey,
		mldsaKey: mldsaKey,
		jwks: []string{
			publicJWK(t, &rsaKey.PublicKey, "rs256", jwa.RS256()),
			publicJWK(t, &ecKey.PublicKey, "es256", jwa.ES256()),
			publicJWK(t, &rsaKey.PublicKey, "rs384", jwa.RS384()),
			akpJWKJSON(mldsaKey.PublicKey().Bytes(), "mldsa44", "ML-DSA-44", ""),
		},
	}
}

func (s *mixedKeySet) provider() *Provider {
	p, _ := newKeysTestProvider(&keysServer{keys: strings.Join(s.jwks, ",")})
	return p
}

func publicJWK(t *testing.T, raw any, kid string, alg jwa.SignatureAlgorithm) string {
	key, err := jwk.Import(raw)
	require.NoError(t, err)
	require.NoError(t, key.Set(jwk.KeyIDKey, kid))
	require.NoError(t, key.Set(jwk.AlgorithmKey, alg))
	require.NoError(t, key.Set(jwk.KeyUsageKey, "sig"))
	b, err := utils.Marshal(key)
	require.NoError(t, err)
	return string(b)
}

func akpJWKJSON(pub []byte, kid, alg, extraFields string) string {
	return fmt.Sprintf(`{"kty":"AKP","alg":%q,"kid":%q,"use":"sig","pub":%q%s}`, alg, kid, base64.RawURLEncoding.EncodeToString(pub), extraFields)
}

func testClaims(drn string) string {
	return fmt.Sprintf(`{"sub":"someuser","iss":"https://api.descope.com/a","drn":%q,"exp":%d}`, drn, time.Now().Add(time.Hour).Unix())
}

func signCompact(t *testing.T, alg, kid, claims string, sign func(signingInput []byte) ([]byte, error)) string {
	header := fmt.Sprintf(`{"alg":%q,"kid":%q,"typ":"JWT"}`, alg, kid)
	signingInput := base64.RawURLEncoding.EncodeToString([]byte(header)) + "." + base64.RawURLEncoding.EncodeToString([]byte(claims))
	signature, err := sign([]byte(signingInput))
	require.NoError(t, err)
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(signature)
}

func signMLDSA(t *testing.T, key *mldsa.PrivateKey, alg, kid, claims string) string {
	return signCompact(t, alg, kid, claims, func(signingInput []byte) ([]byte, error) {
		return key.Sign(rand.Reader, signingInput, crypto.Hash(0))
	})
}

func signRS256(t *testing.T, key *rsa.PrivateKey, headerAlg, kid, claims string) string {
	return signCompact(t, headerAlg, kid, claims, func(signingInput []byte) ([]byte, error) {
		digest := sha256.Sum256(signingInput)
		return rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
	})
}

func signJWX(t *testing.T, alg jwa.SignatureAlgorithm, key any, kid string) string {
	token, err := jwt.NewBuilder().Subject("someuser").Expiration(time.Now().Add(time.Hour)).Build()
	require.NoError(t, err)
	headers := jws.NewHeaders()
	require.NoError(t, headers.Set(jws.KeyIDKey, kid))
	signed, err := jwt.Sign(token, jwt.WithKey(alg, key, jws.WithProtectedHeaders(headers)))
	require.NoError(t, err)
	return string(signed)
}

func TestMixedKeySetValidatesEveryAlgorithm(t *testing.T) {
	keys := newMixedKeySet(t)
	p := keys.provider()
	tokens := map[string]string{
		"RS256":     signJWX(t, jwa.RS256(), keys.rsaKey, "rs256"),
		"ES256":     signJWX(t, jwa.ES256(), keys.ecKey, "es256"),
		"RS384":     signJWX(t, jwa.RS384(), keys.rsaKey, "rs384"),
		"ML-DSA-44": signMLDSA(t, keys.mldsaKey, "ML-DSA-44", "mldsa44", testClaims("DS")),
	}
	for name, signed := range tokens {
		t.Run(name, func(t *testing.T) {
			token, err := ValidateJWT(signed, p)
			require.NoError(t, err)
			assert.Equal(t, "someuser", token.ID)
		})
	}
}

func TestMLDSATokenRejected(t *testing.T) {
	keys := newMixedKeySet(t)
	otherMLDSAKey, err := mldsa.GenerateKey(mldsa.MLDSA44())
	require.NoError(t, err)
	mldsa65Key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	require.NoError(t, err)
	mldsa87Key, err := mldsa.GenerateKey(mldsa.MLDSA87())
	require.NoError(t, err)
	keys.jwks = append(keys.jwks,
		akpJWKJSON(mldsa65Key.PublicKey().Bytes(), "mldsa65", "ML-DSA-65", ""),
		akpJWKJSON(mldsa87Key.PublicKey().Bytes(), "mldsa87", "ML-DSA-87", ""),
		publicJWK(t, &keys.rsaKey.PublicKey, "rsa-as-mldsa44", mldsa44),
	)
	noHeaderAlgInput := base64.RawURLEncoding.EncodeToString([]byte(`{"kid":"rs256","typ":"JWT"}`)) + "." + base64.RawURLEncoding.EncodeToString([]byte(testClaims("DS")))
	noHeaderAlgDigest := sha256.Sum256([]byte(noHeaderAlgInput))
	noHeaderAlgSignature, err := rsa.SignPKCS1v15(rand.Reader, keys.rsaKey, crypto.SHA256, noHeaderAlgDigest[:])
	require.NoError(t, err)
	noHeaderAlg := noHeaderAlgInput + "." + base64.RawURLEncoding.EncodeToString(noHeaderAlgSignature)
	hmacWithAKPPub := signCompact(t, "HS256", "mldsa44", testClaims("DS"), func(signingInput []byte) ([]byte, error) {
		mac := hmac.New(sha256.New, keys.mldsaKey.PublicKey().Bytes())
		mac.Write(signingInput)
		return mac.Sum(nil), nil
	})
	rsaPubDER, err := x509.MarshalPKIXPublicKey(&keys.rsaKey.PublicKey)
	require.NoError(t, err)
	rsaPubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: rsaPubDER})
	hmacWithRSAPub := signCompact(t, "HS256", "rs256", testClaims("DS"), func(signingInput []byte) ([]byte, error) {
		mac := hmac.New(sha256.New, rsaPubPEM)
		mac.Write(signingInput)
		return mac.Sum(nil), nil
	})
	algNone := signCompact(t, "none", "rs256", testClaims("DS"), func([]byte) ([]byte, error) { return nil, nil })

	tests := map[string]string{
		"kid not in key set":                            signMLDSA(t, keys.mldsaKey, "ML-DSA-44", "unknown", testClaims("DS")),
		"header alg RS384 on RS256 key":                 signRS256(t, keys.rsaKey, "RS384", "rs256", testClaims("DS")),
		"header alg RS256 on ML-DSA-44 key":             signRS256(t, keys.rsaKey, "RS256", "mldsa44", testClaims("DS")),
		"HS256 with AKP pub as HMAC secret":             hmacWithAKPPub,
		"HS256 with RSA pub PEM as HMAC secret":         hmacWithRSAPub,
		"alg none":                                      algNone,
		"ML-DSA-65 key and token":                       signMLDSA(t, mldsa65Key, "ML-DSA-65", "mldsa65", testClaims("DS")),
		"ML-DSA-87 key and token":                       signMLDSA(t, mldsa87Key, "ML-DSA-87", "mldsa87", testClaims("DS")),
		"ML-DSA-87 header on ML-DSA-44 key":             signMLDSA(t, keys.mldsaKey, "ML-DSA-87", "mldsa44", testClaims("DS")),
		"ML-DSA-65 header on ML-DSA-44 key":             signMLDSA(t, keys.mldsaKey, "ML-DSA-65", "mldsa44", testClaims("DS")),
		"ML-DSA-44 header on ML-DSA-65 key":             signMLDSA(t, mldsa65Key, "ML-DSA-44", "mldsa65", testClaims("DS")),
		"ML-DSA-44 header on RS256 key":                 signMLDSA(t, keys.mldsaKey, "ML-DSA-44", "rs256", testClaims("DS")),
		"empty header alg":                              signMLDSA(t, keys.mldsaKey, "", "mldsa44", testClaims("DS")),
		"no header alg on RS256 key":                    noHeaderAlg,
		"ML-DSA-44 token on RSA key with ML-DSA-44 alg": signMLDSA(t, keys.mldsaKey, "ML-DSA-44", "rsa-as-mldsa44", testClaims("DS")),
	}
	for name, signed := range tests {
		t.Run(name, func(t *testing.T) {
			_, err := ValidateJWT(signed, keys.provider())
			require.Error(t, err)
			assert.ErrorIs(t, err, descope.ErrPublicKey)
		})
	}

	_, err = ValidateJWT(signMLDSA(t, otherMLDSAKey, "ML-DSA-44", "mldsa44", testClaims("DS")), keys.provider())
	require.Error(t, err)
	assert.ErrorIs(t, err, descope.ErrInvalidToken)
}

func TestMLDSA44VerifierRejectsOtherKeys(t *testing.T) {
	mldsa65Key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	require.NoError(t, err)
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	payload := []byte("payload")
	mldsa65Signature, err := mldsa65Key.Sign(rand.Reader, payload, crypto.Hash(0))
	require.NoError(t, err)
	require.NoError(t, mldsa.Verify(mldsa65Key.PublicKey(), payload, mldsa65Signature, nil))

	for name, key := range map[string]any{"ML-DSA-65 public key": mldsa65Key.PublicKey(), "RSA public key": &rsaKey.PublicKey} {
		t.Run(name, func(t *testing.T) {
			err := mldsa44Verifier{}.Verify(key, payload, mldsa65Signature)
			assert.ErrorIs(t, err, descope.ErrPublicKey)
		})
	}
}

func TestMLDSAKeyShapeRejected(t *testing.T) {
	keys := newMixedKeySet(t)
	pub := keys.mldsaKey.PublicKey().Bytes()
	mldsa65Key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	require.NoError(t, err)
	tests := map[string]string{
		"carries priv":      akpJWKJSON(pub, "bad", "ML-DSA-44", fmt.Sprintf(`,"priv":%q`, base64.RawURLEncoding.EncodeToString(make([]byte, 32)))),
		"null priv":         akpJWKJSON(pub, "bad", "ML-DSA-44", `,"priv":null`),
		"alg ML-DSA-65":     akpJWKJSON(mldsa65Key.PublicKey().Bytes(), "bad", "ML-DSA-65", ""),
		"alg RS256":         akpJWKJSON(pub, "bad", "RS256", ""),
		"no alg":            fmt.Sprintf(`{"kty":"AKP","kid":"bad","pub":%q}`, base64.RawURLEncoding.EncodeToString(pub)),
		"short pub":         akpJWKJSON(pub[:len(pub)-1], "bad", "ML-DSA-44", ""),
		"ML-DSA-65 pub":     akpJWKJSON(mldsa65Key.PublicKey().Bytes(), "bad", "ML-DSA-44", ""),
		"pub not base64url": strings.Replace(akpJWKJSON(pub, "bad", "ML-DSA-44", ""), `"pub":"`, `"pub":"!`, 1),
		"oct kty":           fmt.Sprintf(`{"kty":"oct","alg":"ML-DSA-44","kid":"bad","k":%q}`, base64.RawURLEncoding.EncodeToString(pub)),
	}
	for name, badKey := range tests {
		t.Run(name, func(t *testing.T) {
			p, _ := newKeysTestProvider(&keysServer{keys: badKey + "," + keys.jwks[0]})
			_, err := p.findKey("bad")
			require.Error(t, err)
			assert.ErrorIs(t, err, descope.ErrPublicKey)
			_, err = p.findKey("rs256")
			require.NoError(t, err)
		})
	}
}

func TestKeysFetchedFromV3WithV2Fallback(t *testing.T) {
	keys := newMixedKeySet(t)
	keySetBody := fmt.Sprintf(`{"keys":[%s]}`, strings.Join(keys.jwks, ","))
	tests := map[string]struct {
		v3Response   func() (*http.Response, error)
		expectedURLs []string
		expectError  bool
	}{
		"v3 ok": {
			v3Response: func() (*http.Response, error) {
				return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(keySetBody))}, nil
			},
			expectedURLs: []string{"/v3/keys/a"},
		},
		"v3 not found": {
			v3Response: func() (*http.Response, error) {
				return &http.Response{StatusCode: http.StatusNotFound, Body: io.NopCloser(strings.NewReader(`{}`))}, nil
			},
			expectedURLs: []string{"/v3/keys/a", "/v2/keys/a"},
		},
		"v3 serves html": {
			v3Response: func() (*http.Response, error) {
				return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(`<!DOCTYPE html><html></html>`))}, nil
			},
			expectedURLs: []string{"/v3/keys/a", "/v2/keys/a"},
		},
		"v3 serves json without keys": {
			v3Response: func() (*http.Response, error) {
				return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(`{"ok":true}`))}, nil
			},
			expectedURLs: []string{"/v3/keys/a", "/v2/keys/a"},
		},
		"v3 server error": {
			v3Response: func() (*http.Response, error) {
				return &http.Response{StatusCode: http.StatusInternalServerError, Body: io.NopCloser(strings.NewReader(`{}`))}, nil
			},
			expectedURLs: []string{"/v3/keys/a"},
			expectError:  true,
		},
		"v3 transport error": {
			v3Response:   func() (*http.Response, error) { return nil, errors.New("connection refused") },
			expectedURLs: []string{"/v3/keys/a"},
			expectError:  true,
		},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			var urls []string
			client := api.NewClient(api.ClientParams{ProjectID: "a", DefaultClient: mocks.NewTestClient(func(r *http.Request) (*http.Response, error) {
				urls = append(urls, r.URL.Path)
				if strings.HasPrefix(r.URL.Path, "/v3/") {
					return test.v3Response()
				}
				return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(`{"keys":[` + keys.jwks[0] + `]}`))}, nil
			})})
			p := NewProvider(client, &AuthParams{ProjectID: "a"})
			_, err := ValidateJWT(signRS256(t, keys.rsaKey, "RS256", "rs256", testClaims("DS")), p)
			if test.expectError {
				require.Error(t, err)
			} else {
				require.NoError(t, err)
			}
			assert.Equal(t, test.expectedURLs, urls)
		})
	}
}

func TestProtocolVersionHeaderTracksMLDSAKeyInCachedKeySet(t *testing.T) {
	keys := newMixedKeySet(t)
	keysStatus, keysBody := http.StatusInternalServerError, `{}`
	var lastHeader http.Header
	client := api.NewClient(api.ClientParams{ProjectID: "a", DefaultClient: mocks.NewTestClient(func(r *http.Request) (*http.Response, error) {
		if strings.Contains(r.URL.Path, "/keys/") {
			return &http.Response{StatusCode: keysStatus, Body: io.NopCloser(strings.NewReader(keysBody))}, nil
		}
		lastHeader = r.Header.Clone()
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(`{}`))}, nil
	})})
	p := NewProvider(client, &AuthParams{ProjectID: "a"})
	client.Conf.SendProtocolVersion = p.HoldsMLDSAKey
	protocolVersionAfterFetch := func() string {
		_ = p.requestKeys()
		_, err := client.DoPostRequest(context.Background(), "auth/something", nil, nil, "")
		require.NoError(t, err)
		return lastHeader.Get("x-descope-protocol-version")
	}

	assert.Empty(t, protocolVersionAfterFetch(), "failed fetch with nothing cached")
	keysStatus, keysBody = http.StatusOK, `{"keys":[`+strings.Join(keys.jwks, ",")+`]}`
	assert.Equal(t, "2", protocolVersionAfterFetch(), "key set with an AKP key")
	keysStatus = http.StatusInternalServerError
	assert.Equal(t, "2", protocolVersionAfterFetch(), "failed refresh keeps the cached AKP key")
	keysStatus, keysBody = http.StatusOK, `{"keys":[`+keys.jwks[0]+`]}`
	assert.Empty(t, protocolVersionAfterFetch(), "refresh without an AKP key")
}

func TestKeysFetchFailsWhenV3AndV2Fail(t *testing.T) {
	var urls []string
	client := api.NewClient(api.ClientParams{ProjectID: "a", DefaultClient: mocks.NewTestClient(func(r *http.Request) (*http.Response, error) {
		urls = append(urls, r.URL.Path)
		status := http.StatusInternalServerError
		if strings.HasPrefix(r.URL.Path, "/v3/") {
			status = http.StatusNotFound
		}
		return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(`{}`))}, nil
	})})
	p := NewProvider(client, &AuthParams{ProjectID: "a"})
	_, err := p.findKey("mldsa44")
	require.Error(t, err)
	assert.Equal(t, []string{"/v3/keys/a", "/v2/keys/a"}, urls)
}

func paddedSessionClaims(padSize int) string {
	return fmt.Sprintf(`{"sub":"someuser","iss":"https://api.descope.com/a","drn":"DS","exp":%d,"pad":%q}`, time.Now().Add(time.Hour).Unix(), strings.Repeat("a", padSize))
}

func (s *mixedKeySet) signSession(t *testing.T, alg string, claims string) string {
	keyByAlg := map[string]struct {
		alg jwa.SignatureAlgorithm
		key any
		kid string
	}{
		"RS256": {jwa.RS256(), s.rsaKey, "rs256"},
		"ES256": {jwa.ES256(), s.ecKey, "es256"},
		"RS384": {jwa.RS384(), s.rsaKey, "rs384"},
	}
	if alg == mldsa44.String() {
		return signMLDSA(t, s.mldsaKey, alg, "mldsa44", claims)
	}
	signer := keyByAlg[alg]
	headers := jws.NewHeaders()
	require.NoError(t, headers.Set(jws.KeyIDKey, signer.kid))
	signed, err := jws.Sign([]byte(claims), jws.WithKey(signer.alg, signer.key, jws.WithProtectedHeaders(headers)))
	require.NoError(t, err)
	return string(signed)
}

func (s *mixedKeySet) refreshSessionCookies(t *testing.T, sessionJWT string, encryptionKeys ...string) []*http.Cookie {
	refreshJWT := signRS256(t, s.rsaKey, "RS256", "rs256", testClaims("DSR"))
	body := fmt.Sprintf(`{"sessionJwt":%q,"refreshJwt":%q,"cookiePath":"/"}`, sessionJWT, refreshJWT)
	keySetBody := fmt.Sprintf(`{"keys":[%s]}`, strings.Join(s.jwks, ","))
	a, err := newTestAuthConf(&AuthParams{ProjectID: "a", SessionJWTViaCookie: true, JWTEncryptionKeys: encryptionKeys}, nil, func(r *http.Request) (*http.Response, error) {
		if strings.Contains(r.URL.Path, "/keys/") {
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(keySetBody))}, nil
		}
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(bytes.NewBufferString(body))}, nil
	})
	require.NoError(t, err)
	recorder := httptest.NewRecorder()
	ok, token, err := a.RefreshSessionWithTokenAndWriter(context.Background(), refreshJWT, recorder)
	require.NoError(t, err)
	require.True(t, ok)
	assert.Equal(t, sessionJWT, token.JWT)
	return recorder.Result().Cookies()
}

func TestLargeClassicalSessionTokenSetAsCookie(t *testing.T) {
	keys := newMixedKeySet(t)
	jwtWithLength := func(length int) string {
		unpaddedLength := len(keys.signSession(t, "RS256", paddedSessionClaims(0)))
		for pad := max(0, (length-unpaddedLength)*3/4-6); pad < 8192; pad++ {
			token := keys.signSession(t, "RS256", paddedSessionClaims(pad))
			if len(token) >= length {
				return token
			}
		}
		require.FailNow(t, "no padding yields the requested token length")
		return ""
	}
	findSession := func(cookies []*http.Cookie) *http.Cookie {
		for _, c := range cookies {
			if c.Name == descope.SessionCookieName {
				return c
			}
		}
		return nil
	}
	// classical session tokens keep the pre-ML-DSA behavior: no size cap
	large := findSession(keys.refreshSessionCookies(t, jwtWithLength(4000)))
	require.NotNil(t, large)
	assert.NotEmpty(t, large.Value)
	assert.GreaterOrEqual(t, large.MaxAge, 0)
}

func TestMLDSASessionTokenNotSetAsCookie(t *testing.T) {
	keys := newMixedKeySet(t)
	sessionJWT := keys.signSession(t, mldsa44.String(), testClaims("DS"))
	cookies := keys.refreshSessionCookies(t, sessionJWT)
	var session, refresh *http.Cookie
	for _, c := range cookies {
		switch c.Name {
		case descope.SessionCookieName:
			session = c
		case descope.RefreshCookieName:
			refresh = c
		}
	}
	require.NotNil(t, session)
	assert.Empty(t, session.Value)
	assert.Equal(t, -1, session.MaxAge)
	require.NotNil(t, refresh)
	assert.NotEmpty(t, refresh.Value)

	assert.True(t, isMLDSAToken(sessionJWT))
	assert.False(t, isMLDSAToken(keys.signSession(t, "RS256", testClaims("DS"))))
	assert.False(t, isMLDSAToken("not-a-jwt"))
	assert.False(t, isMLDSAToken(`{"payload":"e30","signatures":[]}`))
}

func TestEncryptedMLDSASessionTokenNotSetAsCookie(t *testing.T) {
	keys := newMixedKeySet(t)
	key, keyJWK := newTestJWEKey(t, "current", jweKeyBytes)
	sessionCookie := func(alg string) *http.Cookie {
		encrypted := encryptTestToken(t, keys.signSession(t, alg, testClaims("DS")), key)
		for _, c := range keys.refreshSessionCookies(t, encrypted, keyJWK) {
			if c.Name == descope.SessionCookieName {
				return c
			}
		}
		return nil
	}

	mldsa := sessionCookie(mldsa44.String())
	require.NotNil(t, mldsa)
	assert.Empty(t, mldsa.Value)
	assert.Equal(t, -1, mldsa.MaxAge)

	classical := sessionCookie("RS256")
	require.NotNil(t, classical)
	assert.NotEmpty(t, classical.Value)
	assert.GreaterOrEqual(t, classical.MaxAge, 0)
}

func TestMLDSASessionSetCookieFromResponseNotForwarded(t *testing.T) {
	keys := newMixedKeySet(t)
	sessionJWT := keys.signSession(t, mldsa44.String(), testClaims("DS"))
	refreshJWT := signRS256(t, keys.rsaKey, "RS256", "rs256", testClaims("DSR"))
	keySetBody := fmt.Sprintf(`{"keys":[%s]}`, strings.Join(keys.jwks, ","))
	a, err := newTestAuthConf(&AuthParams{ProjectID: "a", SessionJWTViaCookie: true}, nil, func(r *http.Request) (*http.Response, error) {
		if strings.Contains(r.URL.Path, "/keys/") {
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(keySetBody))}, nil
		}
		// cookie response mode: tokens arrive only as Set-Cookie headers
		h := http.Header{}
		h.Add("Set-Cookie", (&http.Cookie{Name: descope.SessionCookieName, Value: sessionJWT, Path: "/"}).String())
		h.Add("Set-Cookie", (&http.Cookie{Name: descope.RefreshCookieName, Value: refreshJWT, Path: "/"}).String())
		return &http.Response{StatusCode: http.StatusOK, Header: h, Body: io.NopCloser(strings.NewReader(`{"cookiePath":"/"}`))}, nil
	})
	require.NoError(t, err)
	recorder := httptest.NewRecorder()
	ok, _, err := a.RefreshSessionWithTokenAndWriter(context.Background(), refreshJWT, recorder)
	require.NoError(t, err)
	require.True(t, ok)
	var session, refresh *http.Cookie
	for _, c := range recorder.Result().Cookies() {
		switch c.Name {
		case descope.SessionCookieName:
			session = c
		case descope.RefreshCookieName:
			refresh = c
		}
	}
	require.NotNil(t, session)
	assert.Empty(t, session.Value)
	assert.Equal(t, -1, session.MaxAge)
	require.NotNil(t, refresh)
	assert.Equal(t, refreshJWT, refresh.Value)
}

func TestMLDSASessionSetCookieNotForwardedWhenNotFirstSessionCookie(t *testing.T) {
	keys := newMixedKeySet(t)
	sessionJWT := keys.signSession(t, mldsa44.String(), testClaims("DS"))
	refreshJWT := signRS256(t, keys.rsaKey, "RS256", "rs256", testClaims("DSR"))
	keySetBody := fmt.Sprintf(`{"keys":[%s]}`, strings.Join(keys.jwks, ","))
	const fallbackName = "OLD_DS"
	tests := map[string]struct {
		body        string
		cookieNames []string
	}{
		// the body session token is validated first, so the response session cookie is not
		"body session token, not set via cookie": {
			body:        fmt.Sprintf(`{"sessionJwt":%q,"refreshJwt":%q,"cookiePath":"/"}`, sessionJWT, refreshJWT),
			cookieNames: []string{descope.SessionCookieName},
		},
		// only the first session cookie is validated
		"second session cookie under a fallback name": {
			body:        `{"cookiePath":"/"}`,
			cookieNames: []string{descope.SessionCookieName, fallbackName},
		},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			params := AuthParams{ProjectID: "a"}
			params.SetCookieNames("", nil, "", []string{fallbackName})
			a, err := newTestAuthConf(&params, nil, func(r *http.Request) (*http.Response, error) {
				if strings.Contains(r.URL.Path, "/keys/") {
					return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(keySetBody))}, nil
				}
				h := http.Header{}
				for _, n := range tc.cookieNames {
					h.Add("Set-Cookie", (&http.Cookie{Name: n, Value: sessionJWT, Path: "/"}).String())
				}
				h.Add("Set-Cookie", (&http.Cookie{Name: descope.RefreshCookieName, Value: refreshJWT, Path: "/"}).String())
				return &http.Response{StatusCode: http.StatusOK, Header: h, Body: io.NopCloser(strings.NewReader(tc.body))}, nil
			})
			require.NoError(t, err)
			recorder := httptest.NewRecorder()
			ok, info, err := a.RefreshSessionWithTokenAndWriter(context.Background(), refreshJWT, recorder)
			require.NoError(t, err)
			require.True(t, ok)
			require.NotNil(t, info)
			seen := 0
			for _, c := range recorder.Result().Cookies() {
				if c.Name == descope.SessionCookieName || c.Name == fallbackName {
					seen++
					assert.Empty(t, c.Value, c.Name)
					assert.Equal(t, -1, c.MaxAge, c.Name)
				}
			}
			assert.Equal(t, len(tc.cookieNames), seen)
		})
	}
}
