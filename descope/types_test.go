package descope

import (
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v4/jwt"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestIsStepup(t *testing.T) {
	lo := &LoginOptions{Stepup: true}
	assert.True(t, lo.IsJWTRequired())
	lo = &LoginOptions{Stepup: false}
	assert.False(t, lo.IsJWTRequired())
	lo = nil
	assert.False(t, lo.IsJWTRequired())
}

func TestAuthFactors(t *testing.T) {
	to := &Token{}
	assert.False(t, to.IsMFA())
	to = &Token{Claims: map[string]any{}}
	assert.False(t, to.IsMFA())
	to = &Token{Claims: map[string]any{"amr": []any{string(AuthFactorEmail)}}}
	assert.False(t, to.IsMFA())
	to = &Token{Claims: map[string]any{"amr": []any{string(AuthFactorEmail), string(AuthFactorWebauthn), string(AuthFactorMFA)}}}
	assert.True(t, to.IsMFA())
}

func TestCustomClaims(t *testing.T) {
	to := &Token{Claims: map[string]any{}}
	assert.Nil(t, to.CustomClaim("a"))
	to = &Token{Claims: map[string]any{"a": "b"}}
	assert.EqualValues(t, "b", to.CustomClaim("a"))
	to = &Token{}
	assert.Nil(t, to.CustomClaim("a"))
}

func TestNewToken(t *testing.T) {
	jwtStr := "jwtttt"
	token := jwt.New()

	projectID := "123456"
	issuer := fmt.Sprintf("https://jame.com/%s", projectID)
	subject := "subj"
	expiration := time.Now()

	_ = token.Set(jwt.IssuerKey, issuer)
	_ = token.Set(jwt.SubjectKey, subject)
	_ = token.Set(jwt.ExpirationKey, expiration)

	resToken := NewToken(jwtStr, token)

	assert.EqualValues(t, jwtStr, resToken.JWT)
	assert.EqualValues(t, subject, resToken.ID)
	assert.EqualValues(t, projectID, resToken.ProjectID)
	assert.EqualValues(t, 0, resToken.RefreshExpiration)
	assert.EqualValues(t, expiration.Unix(), resToken.Expiration)
	assert.Empty(t, resToken.Audience)

	_ = token.Set(jwt.AudienceKey, []string{"a", "b"})
	resToken = NewToken(jwtStr, token)
	assert.Equal(t, []string{"a", "b"}, resToken.Audience)
	assert.NotContains(t, resToken.Claims, jwt.AudienceKey)

	nullClaimToken, err := jwt.Parse([]byte(`{"sub":"subj","nullClaim":null}`), jwt.WithVerify(false), jwt.WithValidate(false))
	require.NoError(t, err)
	claims := NewToken(jwtStr, nullClaimToken).Claims
	assert.Contains(t, claims, "nullClaim")
	assert.Nil(t, claims["nullClaim"])
}

func TestNewTokenCustomSubject(t *testing.T) {
	jwtStr := "jwtttt"
	token := jwt.New()

	projectID := "123456"
	issuer := fmt.Sprintf("https://jame.com/%s", projectID)
	subject := "subj"
	expiration := time.Now()

	_ = token.Set(jwt.IssuerKey, issuer)
	_ = token.Set(jwt.SubjectKey, subject+"none")
	_ = token.Set(jwt.ExpirationKey, expiration)
	_ = token.Set("dsub", subject)

	resToken := NewToken(jwtStr, token)

	assert.EqualValues(t, jwtStr, resToken.JWT)
	assert.EqualValues(t, subject, resToken.ID)
	assert.EqualValues(t, projectID, resToken.ProjectID)
	assert.EqualValues(t, 0, resToken.RefreshExpiration)
	assert.EqualValues(t, expiration.Unix(), resToken.Expiration)
}

func TestNewTokenWithProjectID(t *testing.T) {
	jwtStr := "jwtttt"
	token := jwt.New()

	projectID := "123456"
	issuer := projectID
	subject := "subj"
	expiration := time.Now()

	_ = token.Set(jwt.IssuerKey, issuer)
	_ = token.Set(jwt.SubjectKey, subject)
	_ = token.Set(jwt.ExpirationKey, expiration)

	resToken := NewToken(jwtStr, token)

	assert.EqualValues(t, jwtStr, resToken.JWT)
	assert.EqualValues(t, subject, resToken.ID)
	assert.EqualValues(t, projectID, resToken.ProjectID)
	assert.EqualValues(t, 0, resToken.RefreshExpiration)
	assert.EqualValues(t, expiration.Unix(), resToken.Expiration)
}

func TestGetCreatedTime(t *testing.T) {
	now := time.Now()
	ct := now.Unix()
	now = time.Unix(ct, 0)
	u := UserResponse{CreatedTime: int32(ct)} // nolint:gosec
	assert.True(t, u.GetCreatedTime().Equal(now))
	r := Role{CreatedTime: int32(ct)} // nolint:gosec
	assert.True(t, r.GetCreatedTime().Equal(now))

	c := ThirdPartyApplicationConsent{CreatedTime: int32(ct)} // nolint:gosec
	assert.True(t, c.GetCreatedTime().Equal(now))
}

func TestIsPermittedPerTenantFromTenantsClaim(t *testing.T) {
	tenantID := "somestring"
	dt := &Token{
		Claims: map[string]any{
			ClaimAuthorizedTenants: map[string]any{
				tenantID: map[string]any{
					ClaimAuthorizedGlobalPermissions: []any{"a", "b", "c"},
				},
			},
		},
	}
	p := dt.IsPermittedPerTenant(tenantID, "a")
	assert.True(t, p)
	p = dt.IsPermittedPerTenant(tenantID+"a", "a")
	assert.False(t, p)
	p = dt.IsPermittedPerTenant(tenantID, "d")
	assert.False(t, p)
}

func TestIsPermittedPerTenantWithCurrentTenant(t *testing.T) {
	tenantID := "t1"
	dt := &Token{
		Claims: map[string]any{
			ClaimDescopeCurrentTenant:        tenantID,
			ClaimAuthorizedGlobalPermissions: []any{"a", "b", "c"},
		},
	}
	p := dt.IsPermittedPerTenant(tenantID, "a")
	assert.True(t, p)
	p = dt.IsPermittedPerTenant(tenantID, "d")
	assert.False(t, p)
}

func TestIsPermitted(t *testing.T) {
	dt := &Token{
		Claims: map[string]any{
			ClaimAuthorizedGlobalPermissions: []any{"a", "b", "c"},
		},
	}
	p := dt.IsPermitted("a")
	assert.True(t, p)
	p = dt.IsPermitted("d")
	assert.False(t, p)
}

func TestAssociatedTenantStatusOmittedWhenEmpty(t *testing.T) {
	b, err := json.Marshal(&AssociatedTenant{TenantID: "T1", Roles: []string{"admin"}})
	require.NoError(t, err)
	assert.JSONEq(t, `{"tenantId":"T1","tenantName":"","roleNames":["admin"]}`, string(b))

	b, err = json.Marshal(&UserResponseAssociatedTenant{AssociatedTenant: AssociatedTenant{TenantID: "T1"}})
	require.NoError(t, err)
	assert.NotContains(t, string(b), "status")

	b, err = json.Marshal(&UserResponseAssociatedTenant{AssociatedTenant: AssociatedTenant{TenantID: "T1"}, Status: "disabled"})
	require.NoError(t, err)
	assert.Contains(t, string(b), `"status":"disabled"`)
}

func TestSessionValidationOptions(t *testing.T) {
	o := NewSessionValidationOptions()
	assert.False(t, o.AudienceSet)
	assert.Empty(t, o.Audience)

	o = NewSessionValidationOptions(nil, WithAudience("a", "b"))
	assert.True(t, o.AudienceSet)
	assert.Equal(t, []string{"a", "b"}, o.Audience)

	// an option with no values is still recorded, so that it fails the call instead of skipping the check
	o = NewSessionValidationOptions(WithAudience("a"), WithAudience())
	assert.True(t, o.AudienceSet)
	assert.Empty(t, o.Audience)
}
