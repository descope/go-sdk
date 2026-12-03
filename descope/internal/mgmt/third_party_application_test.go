package mgmt

import (
	"context"
	"net/http"
	"testing"

	"github.com/descope/go-sdk/descope"
	"github.com/descope/go-sdk/descope/tests/helpers"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestThirdPartyApplicationCreateSuccess(t *testing.T) {
	response := map[string]any{"id": "qux", "cleartext": "secret"}
	mgmt := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		require.Equal(t, "id1", req["id"])
		require.Equal(t, "abc", req["name"])
		require.Equal(t, "desc", req["description"])
		require.Equal(t, "logo", req["logo"])
		require.Equal(t, "http://dummy.com", req["loginPageUrl"])
		d, ok := req["jwtBearerSettings"].(map[string]any)
		require.True(t, ok)
		d, ok = d["issuers"].(map[string]any)
		require.True(t, ok)
		require.Len(t, d, 1)
		require.EqualValues(t, "http://dummy.com/jwks", d["issuer1"].(map[string]any)["jwksUri"])
		require.EqualValues(t, "RS256", d["issuer1"].(map[string]any)["signAlgorithm"])
		require.EqualValues(t, "http://dummy.com/userinfo", d["issuer1"].(map[string]any)["userInfoUri"])
		require.EqualValues(t, "sub", d["issuer1"].(map[string]any)["externalIdFieldName"])
		require.Equal(t, true, req["forcePkce"])
		require.Equal(t, "clientId", req["defaultAudience"])
		require.Equal(t, "confidential", req["clientType"])
		require.Equal(t, true, req["forceDpop"])
	}, response))

	id, secret, err := mgmt.ThirdPartyApplication().CreateApplication(context.Background(), &descope.ThirdPartyApplicationRequest{
		ID:              "id1",
		Name:            "abc",
		Description:     "desc",
		Logo:            "logo",
		LoginPageURL:    "http://dummy.com",
		ForcePkce:       true,
		DefaultAudience: "clientId",
		ClientType:      "confidential",
		ForceDpop:       true,
		JWTBearerSettings: &descope.JWTBearerSettings{
			Issuers: map[string]*descope.IssuerSettings{
				"issuer1": {
					JWKsURI:             "http://dummy.com/jwks",
					SignAlgorithm:       "RS256",
					UserInfoURI:         "http://dummy.com/userinfo",
					ExternalIDFieldName: "sub",
				},
			},
		},
	})
	require.NoError(t, err)
	require.Equal(t, "qux", id)
	require.Equal(t, "secret", secret)
}

func TestThirdPartyApplicationCreateError(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoOk(nil))

	// Empty application
	id, secret, err := mgmt.ThirdPartyApplication().CreateApplication(context.Background(), nil)
	require.Error(t, err)
	require.Empty(t, id)
	require.Empty(t, secret)

	// Empty application Name
	id, secret, err = mgmt.ThirdPartyApplication().CreateApplication(context.Background(), &descope.ThirdPartyApplicationRequest{ID: "id1"})
	require.Error(t, err)
	require.Empty(t, id)
	require.Empty(t, secret)
}

func TestThirdPartyApplicationUpdateSuccess(t *testing.T) {
	response := map[string]any{"id": "qux"}
	mgmt := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		require.Equal(t, "id1", req["id"])
		require.Equal(t, "abc", req["name"])
		require.Equal(t, "desc", req["description"])
		require.Equal(t, "logo", req["logo"])
		require.Equal(t, "http://dummy.com", req["loginPageUrl"])
		require.Equal(t, []any{"http://dummy.com/callback"}, req["approvedCallbackUrls"])
		require.Equal(t, []any{map[string]any{"name": "scope1", "description": "desc1", "values": []any{"v1"}}}, req["permissionsScopes"])
		require.Equal(t, []any{map[string]any{"scope": "scope2", "description": "desc2", "claims": map[string]any{"email": "{{user.email}}"}}}, req["scopeClaimMapping"])
		d, ok := req["jwtBearerSettings"].(map[string]any)
		require.True(t, ok)
		d, ok = d["issuers"].(map[string]any)
		require.True(t, ok)
		require.Len(t, d, 1)
		require.EqualValues(t, "http://dummy.com/jwks", d["issuer1"].(map[string]any)["jwksUri"])
		require.EqualValues(t, "RS256", d["issuer1"].(map[string]any)["signAlgorithm"])
		require.EqualValues(t, "http://dummy.com/userinfo", d["issuer1"].(map[string]any)["userInfoUri"])
		require.EqualValues(t, "sub", d["issuer1"].(map[string]any)["externalIdFieldName"])
	}, response))

	err := mgmt.ThirdPartyApplication().UpdateApplication(context.Background(), &descope.ThirdPartyApplicationRequest{
		ID:                   "id1",
		Name:                 "abc",
		Description:          "desc",
		Logo:                 "logo",
		LoginPageURL:         "http://dummy.com",
		ApprovedCallbackUrls: []string{"http://dummy.com/callback"},
		PermissionsScopes:    []*descope.ThirdPartyApplicationScope{{Name: "scope1", Description: "desc1", Values: []string{"v1"}}},
		ScopeClaimMapping:    []*descope.ThirdPartyApplicationScopeClaimMapping{{Scope: "scope2", Description: "desc2", Claims: map[string]string{"email": "{{user.email}}"}}},
		JWTBearerSettings: &descope.JWTBearerSettings{
			Issuers: map[string]*descope.IssuerSettings{
				"issuer1": {
					JWKsURI:             "http://dummy.com/jwks",
					SignAlgorithm:       "RS256",
					UserInfoURI:         "http://dummy.com/userinfo",
					ExternalIDFieldName: "sub",
				},
			},
		},
	})
	require.NoError(t, err)
}

func TestThirdPartyApplicationUpdateError(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoOk(nil))

	// Empty application
	err := mgmt.ThirdPartyApplication().UpdateApplication(context.Background(), nil)
	require.Error(t, err)

	// Empty application ID
	err = mgmt.ThirdPartyApplication().UpdateApplication(context.Background(), &descope.ThirdPartyApplicationRequest{})
	require.Error(t, err)

	// Empty application Name
	err = mgmt.ThirdPartyApplication().UpdateApplication(context.Background(), &descope.ThirdPartyApplicationRequest{ID: "id1"})
	require.Error(t, err)
}

func TestThirdPartyApplicationPatchSuccess(t *testing.T) {
	response := map[string]any{"id": "qux"}
	mgmt := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		require.Equal(t, "id1", req["id"])
		require.Equal(t, "desc", req["description"])
		require.Equal(t, []any{"http://dummy.com/callback"}, req["approvedCallbackUrls"])
		require.Equal(t, []any{map[string]any{"scope": "scope2", "description": "desc2", "claims": map[string]any{"email": "{{user.email}}"}}}, req["scopeClaimMapping"])
	}, response))

	description := "desc"
	callbackUrls := []string{"http://dummy.com/callback"}
	scopeClaimMapping := []*descope.ThirdPartyApplicationScopeClaimMapping{{Scope: "scope2", Description: "desc2", Claims: map[string]string{"email": "{{user.email}}"}}}
	err := mgmt.ThirdPartyApplication().PatchApplication(context.Background(), &descope.PatchThirdPartyApplicationRequest{
		ID:                   "id1",
		Description:          &description,
		ApprovedCallbackUrls: &callbackUrls,
		ScopeClaimMapping:    &scopeClaimMapping,
	})
	require.NoError(t, err)
}

func TestThirdPartyApplicationPatchError(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoOk(nil))

	// Empty application
	err := mgmt.ThirdPartyApplication().PatchApplication(context.Background(), nil)
	require.Error(t, err)

	// Empty application ID
	err = mgmt.ThirdPartyApplication().PatchApplication(context.Background(), &descope.PatchThirdPartyApplicationRequest{})
	require.Error(t, err)
}

func TestThirdPartyApplicationGetSecretSuccess(t *testing.T) {
	response := map[string]any{
		"cleartext": "11",
	}

	mgmt := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
	}, response))
	res, err := mgmt.ThirdPartyApplication().GetApplicationSecret(context.Background(), "id1")
	require.NoError(t, err)
	require.Equal(t, "11", res)
}

func TestThirdPartyApplicationGetSecretErrorEmpty(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoOk(nil))
	res, err := mgmt.ThirdPartyApplication().GetApplicationSecret(context.Background(), "")
	require.Error(t, err)
	require.Empty(t, res)
}

func TestThirdPartyApplicationGetSecretError(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoBadRequest(nil))
	res, err := mgmt.ThirdPartyApplication().GetApplicationSecret(context.Background(), "test")
	require.Error(t, err)
	require.Empty(t, res)
}

func TestThirdPartyApplicationRotateSecretSuccess(t *testing.T) {
	response := map[string]any{
		"cleartext": "11",
	}

	mgmt := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
	}, response))
	res, err := mgmt.ThirdPartyApplication().RotateApplicationSecret(context.Background(), "id1")
	require.NoError(t, err)
	require.Equal(t, "11", res)
}

func TestThirdPartyApplicationRotateSecretErrorEmpty(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoOk(nil))
	res, err := mgmt.ThirdPartyApplication().RotateApplicationSecret(context.Background(), "")
	require.Error(t, err)
	require.Empty(t, res)
}

func TestThirdPartyApplicationRotateSecretError(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoBadRequest(nil))
	res, err := mgmt.ThirdPartyApplication().RotateApplicationSecret(context.Background(), "test")
	require.Error(t, err)
	require.Empty(t, res)
}

func TestThirdPartyApplicationAddSecretSuccess(t *testing.T) {
	response := map[string]any{
		"meta": map[string]any{
			"id":          "secret-id",
			"name":        "my-secret",
			"status":      "active",
			"expireTime":  1234,
			"createdTime": 5678,
		},
		"cleartext": "secret-123",
	}
	mgmt := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		require.Equal(t, "id1", req["id"])
		require.Equal(t, "my-secret", req["name"])
		require.EqualValues(t, 1234, req["expireTime"])
	}, response))
	meta, cleartext, err := mgmt.ThirdPartyApplication().AddApplicationSecret(context.Background(), "id1", "my-secret", 1234)
	require.NoError(t, err)
	require.Equal(t, "secret-123", cleartext)
	require.NotNil(t, meta)
	require.Equal(t, "secret-id", meta.ID)
	require.Equal(t, "my-secret", meta.Name)
	require.Equal(t, "active", meta.Status)
	require.EqualValues(t, 1234, meta.ExpireTime)
	require.EqualValues(t, 5678, meta.CreatedTime)
}

func TestThirdPartyApplicationAddSecretErrorEmptyID(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoOk(nil))
	meta, cleartext, err := mgmt.ThirdPartyApplication().AddApplicationSecret(context.Background(), "", "my-secret", 0)
	require.Error(t, err)
	require.Nil(t, meta)
	require.Empty(t, cleartext)
}

func TestThirdPartyApplicationAddSecretErrorEmptyName(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoOk(nil))
	meta, cleartext, err := mgmt.ThirdPartyApplication().AddApplicationSecret(context.Background(), "id1", "", 0)
	require.Error(t, err)
	require.Nil(t, meta)
	require.Empty(t, cleartext)
}

func TestThirdPartyApplicationAddSecretError(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoBadRequest(nil))
	meta, cleartext, err := mgmt.ThirdPartyApplication().AddApplicationSecret(context.Background(), "id1", "my-secret", 0)
	require.Error(t, err)
	require.Nil(t, meta)
	require.Empty(t, cleartext)
}

func TestThirdPartyApplicationRevealSecretSuccess(t *testing.T) {
	response := map[string]any{"cleartext": "secret-123"}
	mgmt := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		require.Equal(t, "id1", r.URL.Query().Get("id"))
		require.Equal(t, "my-secret", r.URL.Query().Get("secretName"))
	}, response))
	res, err := mgmt.ThirdPartyApplication().RevealApplicationSecret(context.Background(), "id1", "my-secret")
	require.NoError(t, err)
	require.Equal(t, "secret-123", res)
}

func TestThirdPartyApplicationRevealSecretEmptyName(t *testing.T) {
	response := map[string]any{"cleartext": "secret-123"}
	mgmt := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		require.Equal(t, "id1", r.URL.Query().Get("id"))
		require.Empty(t, r.URL.Query().Get("secretName"))
	}, response))
	res, err := mgmt.ThirdPartyApplication().RevealApplicationSecret(context.Background(), "id1", "")
	require.NoError(t, err)
	require.Equal(t, "secret-123", res)
}

func TestThirdPartyApplicationRevealSecretErrorEmptyID(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoOk(nil))
	res, err := mgmt.ThirdPartyApplication().RevealApplicationSecret(context.Background(), "", "my-secret")
	require.Error(t, err)
	require.Empty(t, res)
}

func TestThirdPartyApplicationRevealSecretError(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoBadRequest(nil))
	res, err := mgmt.ThirdPartyApplication().RevealApplicationSecret(context.Background(), "test", "my-secret")
	require.Error(t, err)
	require.Empty(t, res)
}

func TestThirdPartyApplicationRevokeSecretSuccess(t *testing.T) {
	response := map[string]any{
		"secrets": []map[string]any{
			{"id": "secret-id", "name": "remaining", "status": "active", "expireTime": 0, "createdTime": 5678},
		},
	}
	mgmt := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		require.Equal(t, "id1", req["id"])
		require.Equal(t, "my-secret", req["name"])
	}, response))
	secrets, err := mgmt.ThirdPartyApplication().RevokeApplicationSecret(context.Background(), "id1", "my-secret")
	require.NoError(t, err)
	require.Len(t, secrets, 1)
	require.Equal(t, "secret-id", secrets[0].ID)
	require.Equal(t, "remaining", secrets[0].Name)
}

func TestThirdPartyApplicationRevokeSecretErrorEmptyID(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoOk(nil))
	secrets, err := mgmt.ThirdPartyApplication().RevokeApplicationSecret(context.Background(), "", "my-secret")
	require.Error(t, err)
	require.Nil(t, secrets)
}

func TestThirdPartyApplicationRevokeSecretError(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoBadRequest(nil))
	secrets, err := mgmt.ThirdPartyApplication().RevokeApplicationSecret(context.Background(), "test", "my-secret")
	require.Error(t, err)
	require.Nil(t, secrets)
}

func TestThirdPartyApplicationDeleteSuccess(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoOk(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		require.Equal(t, "abc", req["id"])
	}))
	err := mgmt.ThirdPartyApplication().DeleteApplication(context.Background(), "abc")
	require.NoError(t, err)
}

func TestThirdPartyApplicationDeleteError(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoOk(nil))
	err := mgmt.ThirdPartyApplication().DeleteApplication(context.Background(), "")
	require.Error(t, err)
}

func TestThirdPartyApplicationLoadSuccess(t *testing.T) {
	response := map[string]any{
		"id":           "id1",
		"name":         "abc",
		"description":  "desc",
		"logo":         "logo",
		"loginPageUrl": "http://dummy.com",
		"permissionsScopes": []map[string]any{
			{"name": "scope1", "description": "desc1"},
		},
		"scopeClaimMapping": []map[string]any{
			{"scope": "scope2", "description": "desc2"},
		},
		"jwtBearerSettings": map[string]any{
			"issuers": map[string]any{
				"issuer1": map[string]any{
					"jwksUri":             "http://dummy.com/jwks",
					"signAlgorithm":       "RS256",
					"userInfoUri":         "http://dummy.com/userinfo",
					"externalIdFieldName": "sub",
				},
			},
		},
	}

	mgmt := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
	}, response))
	res, err := mgmt.ThirdPartyApplication().LoadApplication(context.Background(), "id1")
	require.NoError(t, err)
	require.NotNil(t, res)
	require.Equal(t, "id1", res.ID)
	require.Equal(t, "abc", res.Name)
	require.Equal(t, "desc", res.Description)
	require.Equal(t, "logo", res.Logo)
	require.Equal(t, "http://dummy.com", res.LoginPageURL)
	require.Len(t, res.PermissionsScopes, 1)
	require.Equal(t, "scope1", res.PermissionsScopes[0].Name)
	require.Equal(t, "desc1", res.PermissionsScopes[0].Description)
	require.Len(t, res.ScopeClaimMapping, 1)
	require.Equal(t, "scope2", res.ScopeClaimMapping[0].Scope)
	require.Equal(t, "desc2", res.ScopeClaimMapping[0].Description)
	require.Len(t, res.JWTBearerSettings.Issuers, 1)
	require.EqualValues(t, "http://dummy.com/jwks", res.JWTBearerSettings.Issuers["issuer1"].JWKsURI)
	require.EqualValues(t, "RS256", res.JWTBearerSettings.Issuers["issuer1"].SignAlgorithm)
	require.EqualValues(t, "http://dummy.com/userinfo", res.JWTBearerSettings.Issuers["issuer1"].UserInfoURI)
	require.EqualValues(t, "sub", res.JWTBearerSettings.Issuers["issuer1"].ExternalIDFieldName)
}

func TestThirdPartyApplicationLoadError(t *testing.T) {
	// Empty ID
	mgmt := newTestMgmt(nil, helpers.DoOk(nil))
	res, err := mgmt.ThirdPartyApplication().LoadApplication(context.Background(), "")
	require.Error(t, err)
	require.Nil(t, res)

	mgmt = newTestMgmt(nil, helpers.DoBadRequest(nil))
	res, err = mgmt.ThirdPartyApplication().LoadApplication(context.Background(), "t1")
	require.Error(t, err)
	require.Nil(t, res)
}

func TestAllThirdPartyApplicationsLoadSuccess(t *testing.T) {
	response := map[string]any{
		"apps": []map[string]any{
			{
				"id":                   "id1",
				"name":                 "abc",
				"description":          "desc",
				"logo":                 "logo",
				"loginPageUrl":         "http://dummy.com",
				"approvedCallbackUrls": []any{"http://dummy.com/callback"},
				"permissionsScopes": []map[string]any{
					{"name": "scope1", "description": "desc1"},
				},
			},
			{
				"id":           "id2",
				"name":         "efg",
				"description":  "desc",
				"loginPageUrl": "http://dummy.com",
				"scopeClaimMapping": []map[string]any{
					{"scope": "scope1", "description": "desc1"},
				},
			},
		},
		"total": 2}
	mgmt := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		require.EqualValues(t, 1, req["page"])
		require.EqualValues(t, 5, req["limit"])
	}, response))
	res, total, err := mgmt.ThirdPartyApplication().LoadAllApplications(context.Background(), &descope.ThirdPartyApplicationSearchOptions{Page: 1, Limit: 5})
	require.NoError(t, err)
	require.NotNil(t, res)
	require.Equal(t, 2, total)
	require.Len(t, res, 2)
	for i := range res {
		if i == 0 {
			require.Equal(t, "id1", res[i].ID)
			require.Equal(t, "abc", res[i].Name)
			require.Equal(t, "desc", res[i].Description)
			require.Equal(t, "logo", res[i].Logo)
			require.Equal(t, "http://dummy.com", res[i].LoginPageURL)
			require.Len(t, res[i].ApprovedCallbackUrls, 1)
			require.Equal(t, "http://dummy.com/callback", res[i].ApprovedCallbackUrls[0])
			require.Len(t, res[i].PermissionsScopes, 1)
			require.Equal(t, "scope1", res[i].PermissionsScopes[0].Name)
			require.Equal(t, "desc1", res[i].PermissionsScopes[0].Description)
			require.Len(t, res[i].ScopeClaimMapping, 0)
		} else {
			require.Equal(t, "id2", res[i].ID)
			require.Equal(t, "efg", res[i].Name)
			require.Equal(t, "desc", res[i].Description)
			require.Empty(t, res[i].Logo)
			require.Equal(t, "http://dummy.com", res[i].LoginPageURL)
			require.Len(t, res[i].ApprovedCallbackUrls, 0)
			require.Len(t, res[i].PermissionsScopes, 0)
			require.Len(t, res[i].ScopeClaimMapping, 1)
			require.Equal(t, "scope1", res[i].ScopeClaimMapping[0].Scope)
			require.Equal(t, "desc1", res[i].ScopeClaimMapping[0].Description)
		}
	}
}

func TestAllThirdPartyApplicationsLoadError(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoBadRequest(nil))
	res, total, err := mgmt.ThirdPartyApplication().LoadAllApplications(context.Background(), nil)
	require.Error(t, err)
	require.Nil(t, res)
	require.Zero(t, total)
}

func TestLoadAllThirdPartyApplicationsPaginationError(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoOk(nil))
	res, total, err := mgmt.ThirdPartyApplication().LoadAllApplications(context.Background(), &descope.ThirdPartyApplicationSearchOptions{Page: -1, Limit: 5})
	require.Error(t, err)
	require.Nil(t, res)
	require.Zero(t, total)

	res, total, err = mgmt.ThirdPartyApplication().LoadAllApplications(context.Background(), &descope.ThirdPartyApplicationSearchOptions{Page: 1, Limit: -1})
	require.Error(t, err)
	require.Nil(t, res)
	require.Zero(t, total)
}

func TestSearchThirdPartyApplicationConsents(t *testing.T) {
	response := map[string]any{
		"consents": []map[string]any{
			{
				"id":     "id1",
				"appId":  "app1",
				"userId": "user1",
				"scopes": []any{"scope1"},
			},
			{
				"id":     "id2",
				"appId":  "app2",
				"userId": "user2",
			},
		},
		"total": 2,
	}
	mgmt := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
	}, response))
	res, total, err := mgmt.ThirdPartyApplication().SearchConsents(context.Background(), &descope.ThirdPartyApplicationConsentSearchOptions{
		AppID: "app1",
	})
	require.NoError(t, err)
	require.NotNil(t, res)
	require.Len(t, res, 2)
	require.Equal(t, 2, total)
	assert.EqualValues(t, "id1", res[0].ID)
	assert.EqualValues(t, "app1", res[0].AppID)
	assert.EqualValues(t, "user1", res[0].UserID)
	assert.Len(t, res[0].Scopes, 1)
	assert.EqualValues(t, "scope1", res[0].Scopes[0])
	assert.EqualValues(t, "id2", res[1].ID)
}

func TestSearchThirdPartyApplicationConsentsEmptyError(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoBadRequest(nil))
	res, total, err := mgmt.ThirdPartyApplication().SearchConsents(context.Background(), nil)
	require.Error(t, err)
	require.Nil(t, res)
	require.Zero(t, total)
}

func TestSearchThirdPartyApplicationConsentError(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoBadRequest(nil))
	res, total, err := mgmt.ThirdPartyApplication().SearchConsents(context.Background(), &descope.ThirdPartyApplicationConsentSearchOptions{
		AppID: "app1",
	})
	require.Error(t, err)
	require.Nil(t, res)
	require.Zero(t, total)
}

func TestCreateThirdPartyApplicationConsent(t *testing.T) {
	response := map[string]any{
		"consent": map[string]any{
			"id":           "consent1",
			"appId":        "app1",
			"userId":       "user1",
			"scopes":       []any{"read", "write"},
			"grantedBy":    "user1",
			"createdTime":  1700000000,
			"tenantId":     "tenant1",
			"ExpireTime":   1800000000,
			"modifiedTime": 1700000001,
		},
	}
	mgmt := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		require.Equal(t, "/v1/mgmt/thirdparty/consents/create", r.URL.Path)
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		assert.Equal(t, map[string]any{
			"appId":      "app1",
			"userId":     "user1",
			"scopes":     []any{"read", "write"},
			"tenantId":   "tenant1",
			"expireTime": float64(1800000000),
		}, req)
	}, response))
	res, err := mgmt.ThirdPartyApplication().CreateConsent(context.Background(), &descope.ThirdPartyApplicationConsentCreateRequest{
		AppID:      "app1",
		UserID:     "user1",
		Scopes:     []string{"read", "write"},
		TenantID:   "tenant1",
		ExpireTime: 1800000000,
	})
	require.NoError(t, err)
	require.NotNil(t, res)
	assert.Equal(t, "consent1", res.ID)
	assert.Equal(t, "app1", res.AppID)
	assert.Equal(t, "user1", res.UserID)
	assert.Equal(t, []string{"read", "write"}, res.Scopes)
	assert.Equal(t, "user1", res.GrantedBy)
	assert.EqualValues(t, 1700000000, res.CreatedTime)
	assert.Equal(t, "tenant1", res.TenantID)
	assert.EqualValues(t, 1800000000, res.ExpireTime)
	assert.EqualValues(t, 1700000001, res.ModifiedTime)
}

func TestCreateThirdPartyApplicationConsentOptionalFieldsEmpty(t *testing.T) {
	response := map[string]any{
		"consent": map[string]any{
			"id":     "consent1",
			"appId":  "app1",
			"userId": "user1",
		},
	}
	mgmt := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		assert.Equal(t, map[string]any{
			"appId":      "app1",
			"userId":     "user1",
			"scopes":     nil,
			"tenantId":   "",
			"expireTime": float64(0),
		}, req)
	}, response))
	res, err := mgmt.ThirdPartyApplication().CreateConsent(context.Background(), &descope.ThirdPartyApplicationConsentCreateRequest{
		AppID:  "app1",
		UserID: "user1",
	})
	require.NoError(t, err)
	require.NotNil(t, res)
	assert.Equal(t, "consent1", res.ID)
	assert.Empty(t, res.TenantID)
	assert.Zero(t, res.ExpireTime)
}

func TestCreateThirdPartyApplicationConsentInvalidArguments(t *testing.T) {
	for name, request := range map[string]*descope.ThirdPartyApplicationConsentCreateRequest{
		"nil request":   nil,
		"empty app id":  {UserID: "user1", Scopes: []string{"read"}},
		"empty user id": {AppID: "app1", Scopes: []string{"read"}},
	} {
		t.Run(name, func(t *testing.T) {
			mgmt := newTestMgmt(nil, helpers.DoOk(func(_ *http.Request) {
				assert.Fail(t, "request should not be sent")
			}))
			res, err := mgmt.ThirdPartyApplication().CreateConsent(context.Background(), request)
			require.ErrorIs(t, err, descope.ErrInvalidArguments)
			require.Nil(t, res)
		})
	}
}

func TestCreateThirdPartyApplicationConsentError(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoBadRequest(nil))
	res, err := mgmt.ThirdPartyApplication().CreateConsent(context.Background(), &descope.ThirdPartyApplicationConsentCreateRequest{
		AppID:  "app1",
		UserID: "user1",
		Scopes: []string{"read"},
	})
	require.Error(t, err)
	require.Nil(t, res)
}

func TestDeleteThirdPartyApplicationConsents(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoOk(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
	}))
	err := mgmt.ThirdPartyApplication().DeleteConsents(context.Background(), &descope.ThirdPartyApplicationConsentDeleteOptions{
		AppID: "app1",
	})
	require.NoError(t, err)
}

func TestDeleteThirdPartyApplicationConsentsEmptyError(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoOk(nil))
	err := mgmt.ThirdPartyApplication().DeleteConsents(context.Background(), nil)
	require.Error(t, err)
}

func TestDeleteThirdPartyApplicationConsentsError(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoBadRequest(nil))
	err := mgmt.ThirdPartyApplication().DeleteConsents(context.Background(), &descope.ThirdPartyApplicationConsentDeleteOptions{
		ConsentIDs: []string{"id1"},
	})
	require.Error(t, err)
}

func TestDeleteThirdPartyApplicationTenantConsents(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoOk(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
	}))
	err := mgmt.ThirdPartyApplication().DeleteTenantConsents(context.Background(), &descope.ThirdPartyApplicationTenantConsentDeleteOptions{
		AppID: "app1",
	})
	require.NoError(t, err)
}

func TestDeleteThirdPartyApplicationTenantConsentsEmptyError(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoOk(nil))
	err := mgmt.ThirdPartyApplication().DeleteTenantConsents(context.Background(), nil)
	require.Error(t, err)
}

func TestDeleteThirdPartyApplicationTenantConsentsError(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoBadRequest(nil))
	err := mgmt.ThirdPartyApplication().DeleteTenantConsents(context.Background(), &descope.ThirdPartyApplicationTenantConsentDeleteOptions{
		ConsentIDs: []string{"id1"},
	})
	require.Error(t, err)
}

func TestDeleteThirdPartyApplicationBatchSuccess(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoOk(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		ids, ok := req["ids"].([]any)
		require.True(t, ok)
		require.Len(t, ids, 2)
	}))
	err := mgmt.ThirdPartyApplication().DeleteApplicationBatch(context.Background(), []string{"app1", "app2"})
	require.NoError(t, err)
}

func TestDeleteThirdPartyApplicationBatchError(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoOk(nil))
	err := mgmt.ThirdPartyApplication().DeleteApplicationBatch(context.Background(), nil)
	require.Error(t, err)
}

// A rename must not carry any other field, so the app keeps its login page URL,
// client type, PKCE and DPoP settings.
func TestThirdPartyApplicationPatchSendsOnlyFieldsThatAreSet(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoOk(func(r *http.Request) {
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		require.Equal(t, map[string]any{"id": "id1", "name": "renamed"}, req)
	}))
	name := "renamed"
	err := mgmt.ThirdPartyApplication().PatchApplication(context.Background(), &descope.PatchThirdPartyApplicationRequest{
		ID:   "id1",
		Name: &name,
	})
	require.NoError(t, err)
}

func TestThirdPartyApplicationPatchSendsEveryFieldThatIsSet(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoOk(func(r *http.Request) {
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		require.Equal(t, "id1", req["id"])
		require.Equal(t, "renamed", req["name"])
		require.Equal(t, "desc", req["description"])
		require.Equal(t, "logo", req["logo"])
		require.Equal(t, "http://dummy.com/login", req["loginPageUrl"])
		require.Equal(t, []any{"http://dummy.com/callback"}, req["approvedCallbackUrls"])
		require.Equal(t, []any{map[string]any{"name": "scope1", "description": "desc1", "values": nil}}, req["permissionsScopes"])
		require.Equal(t, []any{map[string]any{"scope": "scope2", "description": "desc2", "claims": map[string]any{"email": "{{user.email}}"}}}, req["scopeClaimMapping"])
		require.Equal(t, map[string]any{"issuers": map[string]any{"http://dummy.com": map[string]any{
			"jwksUri":             "http://dummy.com/jwks",
			"signAlgorithm":       "RS256",
			"userInfoUri":         "http://dummy.com/userinfo",
			"externalIdFieldName": "sub",
		}}}, req["jwtBearerSettings"])
		require.Equal(t, map[string]any{"k1": "v1"}, req["customAttributes"])
		require.Equal(t, true, req["forcePkce"])
		require.Equal(t, "clientId", req["defaultAudience"])
		require.Equal(t, "confidential", req["clientType"])
		require.Equal(t, true, req["forceDpop"])
	}))
	name, description, logo := "renamed", "desc", "logo"
	loginPageURL, defaultAudience, clientType := "http://dummy.com/login", "clientId", "confidential"
	callbackUrls := []string{"http://dummy.com/callback"}
	permissionsScopes := []*descope.ThirdPartyApplicationScope{{Name: "scope1", Description: "desc1"}}
	scopeClaimMapping := []*descope.ThirdPartyApplicationScopeClaimMapping{{Scope: "scope2", Description: "desc2", Claims: map[string]string{"email": "{{user.email}}"}}}
	forcePkce, forceDpop := true, true
	err := mgmt.ThirdPartyApplication().PatchApplication(context.Background(), &descope.PatchThirdPartyApplicationRequest{
		ID:                   "id1",
		Name:                 &name,
		Description:          &description,
		Logo:                 &logo,
		LoginPageURL:         &loginPageURL,
		ApprovedCallbackUrls: &callbackUrls,
		PermissionsScopes:    &permissionsScopes,
		ScopeClaimMapping:    &scopeClaimMapping,
		JWTBearerSettings: &descope.JWTBearerSettings{Issuers: map[string]*descope.IssuerSettings{
			"http://dummy.com": {
				JWKsURI:             "http://dummy.com/jwks",
				SignAlgorithm:       "RS256",
				UserInfoURI:         "http://dummy.com/userinfo",
				ExternalIDFieldName: "sub",
			},
		}},
		CustomAttributes: map[string]any{"k1": "v1"},
		ForcePkce:        &forcePkce,
		DefaultAudience:  &defaultAudience,
		ClientType:       &clientType,
		ForceDpop:        &forceDpop,
	})
	require.NoError(t, err)
}

// An explicitly set zero value is still sent, so a field can be cleared on purpose.
func TestThirdPartyApplicationPatchSendsExplicitZeroValues(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoOk(func(r *http.Request) {
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		require.Equal(t, map[string]any{
			"id":           "id1",
			"loginPageUrl": "",
			"forceDpop":    false,
			"forcePkce":    false,
		}, req)
	}))
	loginPageURL := ""
	forceDpop, forcePkce := false, false
	err := mgmt.ThirdPartyApplication().PatchApplication(context.Background(), &descope.PatchThirdPartyApplicationRequest{
		ID:           "id1",
		LoginPageURL: &loginPageURL,
		ForceDpop:    &forceDpop,
		ForcePkce:    &forcePkce,
	})
	require.NoError(t, err)
}

func TestThirdPartyApplicationPatchKeepsForceDpopWhenCarried(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoOk(func(r *http.Request) {
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		require.Equal(t, true, req["forceDpop"])
		require.Equal(t, "confidential", req["clientType"])
	}))
	name, clientType := "renamed", "confidential"
	forceDpop := true
	err := mgmt.ThirdPartyApplication().PatchApplication(context.Background(), &descope.PatchThirdPartyApplicationRequest{
		ID:         "id1",
		Name:       &name,
		ClientType: &clientType,
		ForceDpop:  &forceDpop,
	})
	require.NoError(t, err)
}

func TestThirdPartyApplicationLoadReturnsForceDpop(t *testing.T) {
	response := map[string]any{
		"id":         "id1",
		"name":       "abc",
		"clientType": "confidential",
		"forceDpop":  true,
	}
	mgmt := newTestMgmt(nil, helpers.DoOkWithBody(nil, response))

	res, err := mgmt.ThirdPartyApplication().LoadApplication(context.Background(), "id1")
	require.NoError(t, err)
	require.NotNil(t, res)
	assert.Equal(t, "confidential", res.ClientType)
	assert.True(t, res.ForceDpop, "a loaded application must report that it requires DPoP")

	// Carrying the loaded values into an update keeps the requirement on.
	mgmt = newTestMgmt(nil, helpers.DoOk(func(r *http.Request) {
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		require.Equal(t, true, req["forceDpop"])
		require.Equal(t, "confidential", req["clientType"])
	}))
	require.NoError(t, mgmt.ThirdPartyApplication().UpdateApplication(context.Background(), &descope.ThirdPartyApplicationRequest{
		ID:         res.ID,
		Name:       res.Name,
		ClientType: res.ClientType,
		ForceDpop:  res.ForceDpop,
	}))
}

func TestThirdPartyApplicationAgenticAndCreatedBySentWhenSet(t *testing.T) {
	var bodies []map[string]any
	mgmt := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		bodies = append(bodies, req)
	}, map[string]any{"id": "qux", "cleartext": "secret"}))

	_, _, err := mgmt.ThirdPartyApplication().CreateApplication(context.Background(), &descope.ThirdPartyApplicationRequest{Name: "agent", Agentic: true, CreatedBy: "owner@example.com"})
	require.NoError(t, err)
	// An update that never sets them must not send them, or it would reset the stored values.
	err = mgmt.ThirdPartyApplication().UpdateApplication(context.Background(), &descope.ThirdPartyApplicationRequest{ID: "id1", Name: "agent"})
	require.NoError(t, err)

	require.Len(t, bodies, 2)
	assert.Equal(t, true, bodies[0]["agentic"])
	assert.Equal(t, "owner@example.com", bodies[0]["createdBy"])
	assert.NotContains(t, bodies[1], "agentic")
	assert.NotContains(t, bodies[1], "createdBy")
}

func TestThirdPartyApplicationPatchAgenticAndCreatedBy(t *testing.T) {
	var bodies []map[string]any
	mgmt := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		bodies = append(bodies, req)
	}, map[string]any{}))

	off, empty := false, ""
	err := mgmt.ThirdPartyApplication().PatchApplication(context.Background(), &descope.PatchThirdPartyApplicationRequest{ID: "id1", Agentic: &off, CreatedBy: &empty})
	require.NoError(t, err)
	err = mgmt.ThirdPartyApplication().PatchApplication(context.Background(), &descope.PatchThirdPartyApplicationRequest{ID: "id1"})
	require.NoError(t, err)

	require.Len(t, bodies, 2)
	assert.Equal(t, false, bodies[0]["agentic"])
	assert.Equal(t, "", bodies[0]["createdBy"])
	assert.NotContains(t, bodies[1], "agentic")
	assert.NotContains(t, bodies[1], "createdBy")
}

func TestAllThirdPartyApplicationsLoadByCreatedByAndAgentic(t *testing.T) {
	response := map[string]any{
		"apps":  []map[string]any{{"id": "id1", "name": "agent", "agentic": true, "createdBy": "Ada"}},
		"total": 1,
	}
	var body map[string]any
	mgmt := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		require.NoError(t, helpers.ReadBody(r, &body))
	}, response))

	agentic := true
	apps, total, err := mgmt.ThirdPartyApplication().LoadAllApplications(context.Background(), &descope.ThirdPartyApplicationSearchOptions{CreatedBy: "Ada", Agentic: &agentic})
	require.NoError(t, err)
	assert.Equal(t, "Ada", body["createdBy"])
	assert.Equal(t, true, body["agentic"])
	require.Equal(t, 1, total)
	require.Len(t, apps, 1)
	assert.True(t, apps[0].Agentic)
	assert.Equal(t, "Ada", apps[0].CreatedBy)

	body = nil
	_, _, err = mgmt.ThirdPartyApplication().LoadAllApplications(context.Background(), nil)
	require.NoError(t, err)
	assert.NotContains(t, body, "createdBy")
	assert.NotContains(t, body, "agentic")
}

func TestThirdPartyApplicationCreateUpdateSessionSettings(t *testing.T) {
	enableInactivity := true
	inactivityTime := int32(30)
	inactivityTimeUnit := "minutes"
	settings := &descope.ThirdPartyApplicationSessionSettings{
		Enabled:                       true,
		RefreshTokenExpiration:        7,
		RefreshTokenExpirationUnit:    "days",
		SessionTokenExpiration:        10,
		SessionTokenExpirationUnit:    "minutes",
		KeySessionTokenExpiration:     1,
		KeySessionTokenExpirationUnit: "hours",
		UserTemplateID:                "UT1",
		KeyTemplateID:                 "KT1",
		EnableInactivity:              &enableInactivity,
		InactivityTime:                &inactivityTime,
		InactivityTimeUnit:            &inactivityTimeUnit,
	}
	expected := map[string]any{
		"enabled":                       true,
		"refreshTokenExpiration":        float64(7),
		"refreshTokenExpirationUnit":    "days",
		"sessionTokenExpiration":        float64(10),
		"sessionTokenExpirationUnit":    "minutes",
		"keySessionTokenExpiration":     float64(1),
		"keySessionTokenExpirationUnit": "hours",
		"userTemplateId":                "UT1",
		"keyTemplateId":                 "KT1",
		"enableInactivity":              true,
		"inactivityTime":                float64(30),
		"inactivityTimeUnit":            "minutes",
	}

	var bodies []map[string]any
	mgmt := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		bodies = append(bodies, req)
	}, map[string]any{"id": "qux", "cleartext": "secret"}))

	_, _, err := mgmt.ThirdPartyApplication().CreateApplication(context.Background(), &descope.ThirdPartyApplicationRequest{Name: "abc", SessionSettings: settings})
	require.NoError(t, err)
	require.NoError(t, mgmt.ThirdPartyApplication().UpdateApplication(context.Background(), &descope.ThirdPartyApplicationRequest{ID: "id1", Name: "abc", SessionSettings: settings}))
	require.NoError(t, mgmt.ThirdPartyApplication().UpdateApplication(context.Background(), &descope.ThirdPartyApplicationRequest{ID: "id1", Name: "abc"}))

	require.Len(t, bodies, 3)
	assert.Equal(t, expected, bodies[0]["sessionSettings"])
	assert.Equal(t, expected, bodies[1]["sessionSettings"])
	assert.NotContains(t, bodies[2], "sessionSettings")
}

func TestThirdPartyApplicationPatchSessionSettings(t *testing.T) {
	var bodies []map[string]any
	mgmt := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		bodies = append(bodies, req)
	}, map[string]any{"id": "qux"}))

	require.NoError(t, mgmt.ThirdPartyApplication().PatchApplication(context.Background(), &descope.PatchThirdPartyApplicationRequest{
		ID:              "id1",
		SessionSettings: &descope.ThirdPartyApplicationSessionSettings{Enabled: true, SessionTokenExpiration: 5, SessionTokenExpirationUnit: "minutes"},
	}))
	description := "desc"
	require.NoError(t, mgmt.ThirdPartyApplication().PatchApplication(context.Background(), &descope.PatchThirdPartyApplicationRequest{ID: "id1", Description: &description}))

	require.Len(t, bodies, 2)
	assert.Equal(t, map[string]any{"enabled": true, "sessionTokenExpiration": float64(5), "sessionTokenExpirationUnit": "minutes"}, bodies[0]["sessionSettings"])
	assert.NotContains(t, bodies[1], "sessionSettings")
}

func TestThirdPartyApplicationLoadReturnsSessionSettings(t *testing.T) {
	response := map[string]any{
		"id":   "id1",
		"name": "abc",
		"sessionSettings": map[string]any{
			"enabled":                    true,
			"refreshTokenExpiration":     7,
			"refreshTokenExpirationUnit": "days",
			"userTemplateId":             "UT1",
			"enableInactivity":           false,
		},
	}
	mgmt := newTestMgmt(nil, helpers.DoOkWithBody(nil, response))

	res, err := mgmt.ThirdPartyApplication().LoadApplication(context.Background(), "id1")
	require.NoError(t, err)
	require.NotNil(t, res.SessionSettings)
	assert.True(t, res.SessionSettings.Enabled)
	assert.EqualValues(t, 7, res.SessionSettings.RefreshTokenExpiration)
	assert.Equal(t, "days", res.SessionSettings.RefreshTokenExpirationUnit)
	assert.Equal(t, "UT1", res.SessionSettings.UserTemplateID)
	require.NotNil(t, res.SessionSettings.EnableInactivity)
	assert.False(t, *res.SessionSettings.EnableInactivity)
	assert.Nil(t, res.SessionSettings.InactivityTime)
}

func TestThirdPartyApplicationCreateUpdateTokenHookSettings(t *testing.T) {
	settings := &descope.ThirdPartyApplicationTokenHookSettings{
		FlowID:    "token-hook",
		Grants:    []string{"client_credentials", "refresh_token"},
		TimeoutMs: 3000,
		FailOpen:  true,
	}
	expected := map[string]any{
		"flowId":    "token-hook",
		"grants":    []any{"client_credentials", "refresh_token"},
		"timeoutMs": float64(3000),
		"failOpen":  true,
	}

	var bodies []map[string]any
	mgmt := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		bodies = append(bodies, req)
	}, map[string]any{"id": "qux", "cleartext": "secret"}))

	_, _, err := mgmt.ThirdPartyApplication().CreateApplication(context.Background(), &descope.ThirdPartyApplicationRequest{Name: "abc", TokenHookSettings: settings})
	require.NoError(t, err)
	require.NoError(t, mgmt.ThirdPartyApplication().UpdateApplication(context.Background(), &descope.ThirdPartyApplicationRequest{ID: "id1", Name: "abc", TokenHookSettings: settings}))
	require.NoError(t, mgmt.ThirdPartyApplication().UpdateApplication(context.Background(), &descope.ThirdPartyApplicationRequest{ID: "id1", Name: "abc"}))

	require.Len(t, bodies, 3)
	assert.Equal(t, expected, bodies[0]["tokenHookSettings"])
	assert.Equal(t, expected, bodies[1]["tokenHookSettings"])
	assert.NotContains(t, bodies[2], "tokenHookSettings")
}

func TestThirdPartyApplicationPatchTokenHookSettings(t *testing.T) {
	var bodies []map[string]any
	mgmt := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		bodies = append(bodies, req)
	}, map[string]any{"id": "qux"}))

	require.NoError(t, mgmt.ThirdPartyApplication().PatchApplication(context.Background(), &descope.PatchThirdPartyApplicationRequest{
		ID:                "id1",
		TokenHookSettings: &descope.ThirdPartyApplicationTokenHookSettings{FlowID: "token-hook", Grants: []string{"jwt_bearer"}},
	}))
	// An empty FlowID removes the hook, so the field is still sent.
	require.NoError(t, mgmt.ThirdPartyApplication().PatchApplication(context.Background(), &descope.PatchThirdPartyApplicationRequest{
		ID:                "id1",
		TokenHookSettings: &descope.ThirdPartyApplicationTokenHookSettings{},
	}))
	description := "desc"
	require.NoError(t, mgmt.ThirdPartyApplication().PatchApplication(context.Background(), &descope.PatchThirdPartyApplicationRequest{ID: "id1", Description: &description}))

	require.Len(t, bodies, 3)
	assert.Equal(t, map[string]any{"flowId": "token-hook", "grants": []any{"jwt_bearer"}}, bodies[0]["tokenHookSettings"])
	assert.Equal(t, map[string]any{}, bodies[1]["tokenHookSettings"])
	assert.NotContains(t, bodies[2], "tokenHookSettings")
}

func TestThirdPartyApplicationLoadReturnsTokenHookSettings(t *testing.T) {
	response := map[string]any{
		"id":   "id1",
		"name": "abc",
		"tokenHookSettings": map[string]any{
			"flowId":    "token-hook",
			"grants":    []string{"client_credentials", "token_exchange"},
			"timeoutMs": 1500,
			"failOpen":  true,
		},
	}
	mgmt := newTestMgmt(nil, helpers.DoOkWithBody(nil, response))

	res, err := mgmt.ThirdPartyApplication().LoadApplication(context.Background(), "id1")
	require.NoError(t, err)
	require.NotNil(t, res.TokenHookSettings)
	assert.Equal(t, "token-hook", res.TokenHookSettings.FlowID)
	assert.Equal(t, []string{"client_credentials", "token_exchange"}, res.TokenHookSettings.Grants)
	assert.EqualValues(t, 1500, res.TokenHookSettings.TimeoutMs)
	assert.True(t, res.TokenHookSettings.FailOpen)

	mgmt = newTestMgmt(nil, helpers.DoOkWithBody(nil, map[string]any{"id": "id2", "name": "abc"}))
	res, err = mgmt.ThirdPartyApplication().LoadApplication(context.Background(), "id2")
	require.NoError(t, err)
	assert.Nil(t, res.TokenHookSettings)
}

func TestThirdPartyApplicationCreateRequestError(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoBadRequest(nil))
	id, secret, err := mgmt.ThirdPartyApplication().CreateApplication(context.Background(), &descope.ThirdPartyApplicationRequest{Name: "abc"})
	require.Error(t, err)
	require.Empty(t, id)
	require.Empty(t, secret)
}

// A response body that is valid JSON but not the expected object makes every response decode fail.
func TestThirdPartyApplicationMalformedResponse(t *testing.T) {
	ctx := context.Background()
	mgmt := newTestMgmt(nil, helpers.DoOkWithBody(nil, "not an object"))
	tpa := mgmt.ThirdPartyApplication()

	_, _, err := tpa.CreateApplication(ctx, &descope.ThirdPartyApplicationRequest{Name: "abc"})
	require.Error(t, err)
	_, err = tpa.LoadApplication(ctx, "id1")
	require.Error(t, err)
	_, _, err = tpa.LoadAllApplications(ctx, nil)
	require.Error(t, err)
	_, err = tpa.GetApplicationSecret(ctx, "id1")
	require.Error(t, err)
	_, _, err = tpa.AddApplicationSecret(ctx, "id1", "name", 0)
	require.Error(t, err)
	_, err = tpa.RevealApplicationSecret(ctx, "id1", "name")
	require.Error(t, err)
	_, err = tpa.RevokeApplicationSecret(ctx, "id1", "name")
	require.Error(t, err)
	_, err = tpa.RotateApplicationSecret(ctx, "id1")
	require.Error(t, err)
	_, err = tpa.CreateConsent(ctx, &descope.ThirdPartyApplicationConsentCreateRequest{AppID: "app1", UserID: "user1"})
	require.Error(t, err)
	_, _, err = tpa.SearchConsents(ctx, &descope.ThirdPartyApplicationConsentSearchOptions{})
	require.Error(t, err)
}
