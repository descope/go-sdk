package mgmt

import (
	"context"
	"net/http"
	"testing"

	"github.com/descope/go-sdk/descope"
	"github.com/descope/go-sdk/descope/internal/utils"
	"github.com/descope/go-sdk/descope/tests/helpers"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestTenantCreateSuccess(t *testing.T) {
	response := map[string]any{"id": "qux"}
	mgmt := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		require.Equal(t, "", req["id"])
		require.Equal(t, "abc", req["name"])
		selfProvisioningDomains := req["selfProvisioningDomains"].([]any)
		require.Len(t, selfProvisioningDomains, 2)
		require.Equal(t, "foo", selfProvisioningDomains[0])
		require.Equal(t, "bar", selfProvisioningDomains[1])
		require.Equal(t, "pid", req["parent"])
		require.Equal(t, string(descope.RoleInheritanceNone), req["roleInheritance"])
		customAttributes := req["customAttributes"].(map[string]any)
		assert.EqualValues(t, map[string]any{"k1": "v1"}, customAttributes)
		require.True(t, req["enforceSSO"].(bool))
		require.EqualValues(t, []any{"aaaa"}, req["enforceSSOExclusions"].([]any))
		require.True(t, req["disabled"].(bool))
		require.EqualValues(t, []any{"app1"}, req["federatedAppIds"].([]any))
	}, response))

	id, err := mgmt.Tenant().Create(context.Background(), &descope.TenantRequest{Name: "abc", SelfProvisioningDomains: []string{"foo", "bar"}, CustomAttributes: map[string]any{"k1": "v1"}, Disabled: true, EnforceSSO: true, ParentTenantID: "pid", RoleInheritance: descope.RoleInheritanceNone, EnforceSSOExclusions: []string{"aaaa"}, FederatedAppIDs: []string{"app1"}})
	require.NoError(t, err)
	require.Equal(t, "qux", id)
}

func TestTenantCreateError(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoOk(nil))
	id, err := mgmt.Tenant().Create(context.Background(), &descope.TenantRequest{})
	require.Error(t, err)
	require.Empty(t, id)
}

func TestTenantCreateWithIDSuccess(t *testing.T) {
	response := map[string]any{"id": "qux"}
	mgmt := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		require.Equal(t, "123", req["id"])
		require.Equal(t, "abc", req["name"])
		selfProvisioningDomains := req["selfProvisioningDomains"].([]any)
		require.Len(t, selfProvisioningDomains, 2)
		require.Equal(t, "foo", selfProvisioningDomains[0])
		require.Equal(t, "bar", selfProvisioningDomains[1])
		customAttributes := req["customAttributes"].(map[string]any)
		assert.EqualValues(t, map[string]any{"k1": "v1"}, customAttributes)
	}, response))
	err := mgmt.Tenant().CreateWithID(context.Background(), "123", &descope.TenantRequest{Name: "abc", SelfProvisioningDomains: []string{"foo", "bar"}, CustomAttributes: map[string]any{"k1": "v1"}})
	require.NoError(t, err)
}

func TestTenantCreateWithIDError(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoOk(nil))
	err := mgmt.Tenant().CreateWithID(context.Background(), "", &descope.TenantRequest{Name: "abc"})
	require.Error(t, err)
	err = mgmt.Tenant().CreateWithID(context.Background(), "123", &descope.TenantRequest{})
	require.Error(t, err)
}

func TestTenantUpdateSuccess(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoOk(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		require.Equal(t, "123", req["id"])
		require.Equal(t, "abc", req["name"])
		selfProvisioningDomains := req["selfProvisioningDomains"].([]any)
		require.Len(t, selfProvisioningDomains, 2)
		require.Equal(t, "foo", selfProvisioningDomains[0])
		require.Equal(t, "bar", selfProvisioningDomains[1])
		customAttributes := req["customAttributes"].(map[string]any)
		assert.EqualValues(t, map[string]any{"k1": "v1"}, customAttributes)
		require.True(t, req["enforceSSO"].(bool))
		require.EqualValues(t, []any{"aaaa"}, req["enforceSSOExclusions"].([]any))
		require.True(t, req["disabled"].(bool))
		require.Equal(t, string(descope.RoleInheritanceUserOnly), req["roleInheritance"])
		require.EqualValues(t, []any{"app1"}, req["federatedAppIds"].([]any))
	}))
	err := mgmt.Tenant().Update(context.Background(), "123", &descope.TenantRequest{Name: "abc", SelfProvisioningDomains: []string{"foo", "bar"}, CustomAttributes: map[string]any{"k1": "v1"}, Disabled: true, EnforceSSO: true, RoleInheritance: descope.RoleInheritanceUserOnly, EnforceSSOExclusions: []string{"aaaa"}, FederatedAppIDs: []string{"app1"}})
	require.NoError(t, err)
}

func TestTenantUpdateError(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoOk(nil))
	err := mgmt.Tenant().Update(context.Background(), "", &descope.TenantRequest{Name: "abc"})
	require.Error(t, err)
	err = mgmt.Tenant().Update(context.Background(), "123", &descope.TenantRequest{})
	require.Error(t, err)
}

func TestTenantPatchSuccess(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoOk(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		require.Equal(t, "123", req["id"])
		require.Equal(t, "abc", req["name"])
		require.True(t, req["disabled"].(bool))
		_, ok := req["selfProvisioningDomains"]
		require.False(t, ok)
		_, ok = req["customAttributes"]
		require.False(t, ok)
		_, ok = req["authType"]
		require.False(t, ok)
		_, ok = req["enforceSSO"]
		require.False(t, ok)
		_, ok = req["enforceSSOExclusions"]
		require.False(t, ok)
		_, ok = req["federatedAppIds"]
		require.False(t, ok)
		_, ok = req["roleInheritance"]
		require.False(t, ok)
	}))
	name := "abc"
	disabled := true
	err := mgmt.Tenant().Patch(context.Background(), &descope.PatchTenantRequest{ID: "123", Name: &name, Disabled: &disabled})
	require.NoError(t, err)
}

func TestTenantPatchSuccessAllFields(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoOk(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		require.Equal(t, "123", req["id"])
		require.Equal(t, "abc", req["name"])
		require.EqualValues(t, []any{"foo", "bar"}, req["selfProvisioningDomains"].([]any))
		customAttributes := req["customAttributes"].(map[string]any)
		assert.EqualValues(t, map[string]any{"k1": "v1"}, customAttributes)
		require.Equal(t, "saml", req["authType"])
		require.True(t, req["disabled"].(bool))
		require.True(t, req["enforceSSO"].(bool))
		require.EqualValues(t, []any{"aaaa"}, req["enforceSSOExclusions"].([]any))
		require.EqualValues(t, []any{"app1", "app2"}, req["federatedAppIds"].([]any))
		require.Equal(t, string(descope.RoleInheritanceUserOnly), req["roleInheritance"])
	}))
	name := "abc"
	domains := []string{"foo", "bar"}
	authType := "saml"
	disabled := true
	enforceSSO := true
	exclusions := []string{"aaaa"}
	appIDs := []string{"app1", "app2"}
	roleInheritance := descope.RoleInheritanceUserOnly
	err := mgmt.Tenant().Patch(context.Background(), &descope.PatchTenantRequest{
		ID:                      "123",
		Name:                    &name,
		SelfProvisioningDomains: &domains,
		CustomAttributes:        map[string]any{"k1": "v1"},
		AuthType:                &authType,
		Disabled:                &disabled,
		EnforceSSO:              &enforceSSO,
		EnforceSSOExclusions:    &exclusions,
		FederatedAppIDs:         &appIDs,
		RoleInheritance:         &roleInheritance,
	})
	require.NoError(t, err)
}

func TestTenantPatchError(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoOk(nil))
	err := mgmt.Tenant().Patch(context.Background(), nil)
	require.Error(t, err)
	err = mgmt.Tenant().Patch(context.Background(), &descope.PatchTenantRequest{})
	require.Error(t, err)
}

func TestTenantDeleteSuccess(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoOk(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		require.Equal(t, "abc", req["id"])
		require.Equal(t, true, req["cascade"])
	}))
	err := mgmt.Tenant().Delete(context.Background(), "abc", true)
	require.NoError(t, err)
}

func TestTenantDeleteError(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoOk(nil))
	err := mgmt.Tenant().Delete(context.Background(), "", false)
	require.Error(t, err)
}

func TestAllTenantsLoadSuccess(t *testing.T) {
	response := map[string]any{
		"tenants": []map[string]any{{
			"id":                      "t1",
			"name":                    "abc",
			"selfProvisioningDomains": []string{"domain.com"},
			"createdTime":             int32(1726067547),
			"disabled":                true,
			"enforceSSO":              true,
		}}}
	mgmt := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
	}, response))
	res, err := mgmt.Tenant().LoadAll(context.Background())
	require.NoError(t, err)
	require.NotNil(t, res)
	require.Len(t, res, 1)
	require.Equal(t, "t1", res[0].ID)
	require.Equal(t, "abc", res[0].Name)
	require.Len(t, res[0].SelfProvisioningDomains, 1)
	require.Equal(t, "domain.com", res[0].SelfProvisioningDomains[0])
	require.Equal(t, int32(1726067547), res[0].CreatedTime)
	require.True(t, res[0].Disabled)
	require.True(t, res[0].EnforceSSO)

}

func TestAllTenantsLoadError(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoBadRequest(nil))
	res, err := mgmt.Tenant().LoadAll(context.Background())
	require.Error(t, err)
	require.Nil(t, res)
}

func TestSearchTenantsSuccess(t *testing.T) {
	m := map[string]any{"k1": "v1"}
	response := map[string]any{
		"tenants": []map[string]any{{
			"id":                      "t1",
			"name":                    "abc",
			"selfProvisioningDomains": []string{"domain.com"},
			"enforceSSO":              true,
		}}}
	mgmt := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		require.EqualValues(t, []any{"id1"}, req["tenantIds"])
		require.EqualValues(t, []any{"nm1"}, req["tenantNames"])
		require.EqualValues(t, []any{"spdn1"}, req["tenantSelfProvisioningDomains"])
		customAttributes := req["customAttributes"].(map[string]any)
		assert.EqualValues(t, map[string]any{"k1": "v1"}, customAttributes)
	}, response))
	res, err := mgmt.Tenant().SearchAll(context.Background(), &descope.TenantSearchOptions{IDs: []string{"id1"}, Names: []string{"nm1"}, SelfProvisioningDomains: []string{"spdn1"}, CustomAttributes: m})
	require.NoError(t, err)
	require.NotNil(t, res)
	require.Len(t, res, 1)
	require.Equal(t, "t1", res[0].ID)
	require.Equal(t, "abc", res[0].Name)
	require.Len(t, res[0].SelfProvisioningDomains, 1)
	require.Equal(t, "domain.com", res[0].SelfProvisioningDomains[0])
	require.False(t, res[0].Disabled)
	require.True(t, res[0].EnforceSSO)
}

func TestSearchTenantsLoadError(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoBadRequest(nil))
	res, err := mgmt.Tenant().SearchAll(context.Background(), &descope.TenantSearchOptions{})
	require.Error(t, err)
	require.Nil(t, res)
}

func TestTenantLoadSuccess(t *testing.T) {
	response := map[string]any{
		"id":                      "t1",
		"name":                    "abc",
		"selfProvisioningDomains": []string{"domain.com"},
		"createdTime":             int32(1726067547),
	}
	mgmt := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
	}, response))
	res, err := mgmt.Tenant().Load(context.Background(), "t1")
	require.NoError(t, err)
	require.NotNil(t, res)
	require.Equal(t, "t1", res.ID)
	require.Equal(t, "abc", res.Name)
	require.Len(t, res.SelfProvisioningDomains, 1)
	require.Equal(t, "domain.com", res.SelfProvisioningDomains[0])
	require.Equal(t, int32(1726067547), res.CreatedTime)
}

func TestTenantLoadError(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoBadRequest(nil))
	res, err := mgmt.Tenant().Load(context.Background(), "t1")
	require.Error(t, err)
	require.Nil(t, res)
}

func TestTenantLoadNoIDError(t *testing.T) {
	response := map[string]any{
		"id":                      "t1",
		"name":                    "abc",
		"selfProvisioningDomains": []string{"domain.com"},
	}
	mgmt := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
	}, response))
	res, err := mgmt.Tenant().Load(context.Background(), "")
	require.Error(t, err)
	require.Nil(t, res)
}

func TestGetTenantSettingsSuccess(t *testing.T) {
	tenantID := "abc"
	response := map[string]any{
		"inactivityTime":             10,
		"enableInactivity":           true,
		"inactivityTimeUnit":         "minutes",
		"enabled":                    true,
		"refreshTokenExpiration":     10,
		"refreshTokenExpirationUnit": "weeks",
		"sessionTokenExpiration":     11,
		"sessionTokenExpirationUnit": "minutes",
		"JITDisabled":                true,
		"ssoSetupSuiteSettings": map[string]any{
			"enabled":          true,
			"styleId":          "style",
			"disabledFeatures": map[string]any{"roleMapping": true, "scim": false},
		},
	}
	mgmt := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		params := helpers.ReadParams(r)
		require.Equal(t, tenantID, params["id"])
	}, response))
	res, err := mgmt.Tenant().GetSettings(context.Background(), tenantID)
	require.NoError(t, err)
	assert.True(t, res.EnableInactivity)
	assert.True(t, res.SessionSettingsEnabled)
	assert.EqualValues(t, 10, res.InactivityTime)
	assert.EqualValues(t, "minutes", res.InactivityTimeUnit)
	assert.EqualValues(t, 11, res.SessionTokenExpiration)
	assert.EqualValues(t, "minutes", res.SessionTokenExpirationUnit)
	assert.EqualValues(t, 10, res.RefreshTokenExpiration)
	assert.EqualValues(t, "weeks", res.RefreshTokenExpirationUnit)
	assert.True(t, res.JITDisabled)
	require.NotNil(t, res.SSOSetupSuiteSettings)
	assert.True(t, res.SSOSetupSuiteSettings.Enabled)
	assert.Equal(t, "style", res.SSOSetupSuiteSettings.StyleID)
	require.NotNil(t, res.SSOSetupSuiteSettings.DisabledFeatures)
	assert.True(t, res.SSOSetupSuiteSettings.DisabledFeatures.RoleMapping)
	assert.False(t, res.SSOSetupSuiteSettings.DisabledFeatures.SCIM)
}

func TestGetTenantSettingsError(t *testing.T) {
	tenantID := "abc"
	mgmt := newTestMgmt(nil, helpers.DoBadRequest(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		params := helpers.ReadParams(r)
		require.Equal(t, tenantID, params["id"])
	}))
	res, err := mgmt.Tenant().GetSettings(context.Background(), tenantID)
	require.Error(t, err)
	assert.Nil(t, res)
}

func TestTenantConfigureSettingsSuccess(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoOk(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		require.Equal(t, "tenant", req["tenantId"])
		require.Equal(t, true, req["enabled"])
		require.Equal(t, true, req["enableInactivity"])
		require.Equal(t, float64(19), req["sessionTokenExpiration"])
		require.Equal(t, true, req["JITDisabled"])
		require.EqualValues(t, []any{"test"}, req["selfProvisioningDomains"])
		require.NotContains(t, req, "ssoSetupSuiteSettings")
	}))
	err := mgmt.Tenant().ConfigureSettings(context.Background(), "tenant", &descope.TenantSettings{EnableInactivity: true, SessionSettingsEnabled: true, SessionTokenExpiration: 19, SelfProvisioningDomains: []string{"test"}, JITDisabled: true})
	require.NoError(t, err)
}

func TestTenantConfigureSettingsSSOSetupSuiteSuccess(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoOk(func(r *http.Request) {
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		require.Equal(t, "tenant", req["tenantId"])
		require.Equal(t, map[string]any{
			"enabled":          true,
			"styleId":          "style",
			"disabledFeatures": map[string]any{"roleMapping": true},
		}, req["ssoSetupSuiteSettings"])
	}))
	err := mgmt.Tenant().ConfigureSettings(context.Background(), "tenant", &descope.TenantSettings{
		SSOSetupSuiteSettings: &descope.SSOSetupSuiteSettings{
			Enabled:          true,
			StyleID:          "style",
			DisabledFeatures: &descope.SSOSetupSuiteDisabledFeatures{RoleMapping: true},
		},
	})
	require.NoError(t, err)
}

func TestTenantConfigureSettingsEmptyError(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoOk(nil))
	err := mgmt.Tenant().ConfigureSettings(context.Background(), "", &descope.TenantSettings{})
	require.Error(t, err)
}

func TestTenantConfigureSettingsError(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoBadRequest(nil))
	err := mgmt.Tenant().ConfigureSettings(context.Background(), "test", &descope.TenantSettings{})
	require.Error(t, err)
}

func TestTenantGenerateSSOConfigurationLinkSuccess(t *testing.T) {
	response := map[string]any{
		"adminSSOConfigurationLink": "some link",
	}
	mgmt := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		require.Equal(t, "tenant", req["tenantId"])
		require.Equal(t, "", req["ssoId"])
		require.Equal(t, float64(60*60*24), req["expireTime"])
	}, response))
	link, err := mgmt.Tenant().GenerateSSOConfigurationLink(context.Background(), "tenant", 60*60*24, "", "", "", "")
	require.NoError(t, err)
	assert.EqualValues(t, "some link", link)
}

func TestTenantGenerateSSOConfigurationLinkSuccessWithSSOID(t *testing.T) {
	response := map[string]any{
		"adminSSOConfigurationLink": "some link",
	}
	mgmt := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		require.Equal(t, "tenant", req["tenantId"])
		require.Equal(t, "bla", req["ssoId"])
		require.Equal(t, float64(60*60*24), req["expireTime"])
		require.Equal(t, "a@a.com", req["email"])
		require.Equal(t, "template-id", req["templateId"])
	}, response))
	link, err := mgmt.Tenant().GenerateSSOConfigurationLink(context.Background(), "tenant", 60*60*24, "bla", "a@a.com", "template-id", "")
	require.NoError(t, err)
	assert.EqualValues(t, "some link", link)
}

func TestTenantGenerateSSOConfigurationLinkWithActor(t *testing.T) {
	response := map[string]any{
		"adminSSOConfigurationLink": "some link",
	}
	mgmt := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		require.Equal(t, "tenant", req["tenantId"])
		require.Equal(t, "admin-actor-1", req["actorId"])
	}, response))
	link, err := mgmt.Tenant().GenerateSSOConfigurationLink(context.Background(), "tenant", 60*60*24, "", "", "", "admin-actor-1")
	require.NoError(t, err)
	assert.EqualValues(t, "some link", link)
}

func TestTenantGenerateSSOConfigurationLinkError(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoBadRequest(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		require.Equal(t, "tenant", req["tenantId"])
		require.Equal(t, "", req["ssoId"])
		require.Equal(t, float64(60*60*24), req["expireTime"])
	}))
	link, err := mgmt.Tenant().GenerateSSOConfigurationLink(context.Background(), "tenant", 60*60*24, "", "", "", "")
	require.Error(t, err)
	assert.Empty(t, link)
}

func TestTenantGenerateSSOConfigurationLinkNoTenantID(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoBadRequest(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		require.Equal(t, "tenant", req["tenantId"])
		require.Equal(t, "ssoId", "")
		require.Equal(t, float64(60*60*24), req["expireTime"])
	}))
	link, err := mgmt.Tenant().GenerateSSOConfigurationLink(context.Background(), "", 60*60*24, "", "", "", "")
	require.ErrorIs(t, err, utils.NewInvalidArgumentError("tenantId"))
	assert.Empty(t, link)
}

func TestTenantRevokeSSOConfigurationLinkSuccess(t *testing.T) {
	response := map[string]any{}
	mgmt := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		require.Equal(t, "tenant", req["tenantId"])
		require.Equal(t, "", req["ssoId"])
	}, response))
	err := mgmt.Tenant().RevokeSSOConfigurationLink(context.Background(), "tenant", "")
	require.NoError(t, err)
}

func TestTenantRevokeSSOConfigurationLinkSuccessWithSSOID(t *testing.T) {
	response := map[string]any{}
	mgmt := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		require.Equal(t, "tenant", req["tenantId"])
		require.Equal(t, "bla", req["ssoId"])
	}, response))
	err := mgmt.Tenant().RevokeSSOConfigurationLink(context.Background(), "tenant", "bla")
	require.NoError(t, err)
}

func TestTenantRevokeSSOConfigurationLinkError(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoBadRequest(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		require.Equal(t, "tenant", req["tenantId"])
		require.Equal(t, "", req["ssoId"])
	}))
	err := mgmt.Tenant().RevokeSSOConfigurationLink(context.Background(), "tenant", "")
	require.Error(t, err)
}

func TestTenantRevokeSSOConfigurationLinkNoTenantID(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoBadRequest(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		require.Equal(t, "tenant", req["tenantId"])
		require.Equal(t, "ssoId", "")
	}))
	err := mgmt.Tenant().RevokeSSOConfigurationLink(context.Background(), "", "")
	require.ErrorIs(t, err, utils.NewInvalidArgumentError("tenantId"))
}

func TestTenantUpdateDefaultRolesSuccess(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoOk(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		require.Equal(t, "tenant", req["id"])
		roles := req["defaultRoles"].([]any)
		require.Len(t, roles, 2)
		require.Equal(t, "Role1", roles[0])
		require.Equal(t, "Role2", roles[1])
	}))
	err := mgmt.Tenant().UpdateDefaultRoles(context.Background(), "tenant", []string{"Role1", "Role2"})
	require.NoError(t, err)
}

func TestTenantUpdateDefaultRolesError(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoBadRequest(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		require.Equal(t, "tenant", req["id"])
	}))
	err := mgmt.Tenant().UpdateDefaultRoles(context.Background(), "tenant", []string{"Role1"})
	require.Error(t, err)
}

func TestTenantUpdateDefaultRolesNoTenantID(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoOk(nil))
	err := mgmt.Tenant().UpdateDefaultRoles(context.Background(), "", []string{"Role1"})
	require.ErrorIs(t, err, utils.NewInvalidArgumentError("tenantId"))
}

func TestTenantStrictIsSentOnlyWhenSet(t *testing.T) {
	ctx := context.Background()
	requireStrictSentOnlyWhenSet(t, map[string]func(m *managementService, strict bool) error{
		"create": func(m *managementService, strict bool) error {
			_, err := m.Tenant().Create(ctx, &descope.TenantRequest{Name: "t", Strict: strict})
			return err
		},
		"update": func(m *managementService, strict bool) error {
			return m.Tenant().Update(ctx, "t", &descope.TenantRequest{Name: "t", Strict: strict})
		},
		"patch": func(m *managementService, strict bool) error {
			return m.Tenant().Patch(ctx, &descope.PatchTenantRequest{ID: "t", Strict: strict})
		},
	})
}

// Strict is sent only when the caller sets it, so existing calls keep sending the same body. A batch carries it per user.
func requireStrictSentOnlyWhenSet(t *testing.T, writes map[string]func(m *managementService, strict bool) error) {
	for name, write := range writes {
		for _, strict := range []bool{true, false} {
			t.Run(name, func(t *testing.T) {
				var body map[string]any
				m := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
					require.NoError(t, helpers.ReadBody(r, &body))
				}, map[string]any{"id": "t", "user": map[string]any{}}))
				require.NoError(t, write(m, strict))
				if users, isBatch := body["users"].([]any); isBatch {
					body = users[0].(map[string]any)
				}
				value, sent := body["strict"]
				assert.Equal(t, strict, sent)
				if strict {
					assert.Equal(t, true, value)
				}
			})
		}
	}
}

func TestTenantGetDomainVerificationRecordSuccess(t *testing.T) {
	response := map[string]any{
		"domain":       "example.com",
		"txtValues":    []string{"descope-verification=abc", "descope-verification=def"},
		"verified":     true,
		"verifiedTime": 1700000000,
	}
	mgmt := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		require.Equal(t, "/v1/mgmt/tenant/domain/verification/record", r.URL.Path)
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		require.Equal(t, "tenant", req["tenantId"])
		require.Equal(t, "example.com", req["domain"])
	}, response))
	res, err := mgmt.Tenant().GetDomainVerificationRecord(context.Background(), "tenant", "example.com")
	require.NoError(t, err)
	require.NotNil(t, res)
	assert.Equal(t, "example.com", res.Domain)
	assert.Equal(t, []string{"descope-verification=abc", "descope-verification=def"}, res.TXTValues)
	assert.True(t, res.Verified)
	assert.Equal(t, int64(1700000000), res.VerifiedTime)
}

func TestTenantGetDomainVerificationRecordNotVerified(t *testing.T) {
	response := map[string]any{
		"domain":    "example.com",
		"txtValues": []string{"descope-verification=abc"},
	}
	mgmt := newTestMgmt(nil, helpers.DoOkWithBody(nil, response))
	res, err := mgmt.Tenant().GetDomainVerificationRecord(context.Background(), "tenant", "example.com")
	require.NoError(t, err)
	require.NotNil(t, res)
	assert.False(t, res.Verified)
	assert.Zero(t, res.VerifiedTime)
}

func TestTenantGetDomainVerificationRecordInvalidArgs(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoOk(nil))
	res, err := mgmt.Tenant().GetDomainVerificationRecord(context.Background(), "", "example.com")
	require.ErrorIs(t, err, descope.ErrInvalidArguments)
	assert.Nil(t, res)
	res, err = mgmt.Tenant().GetDomainVerificationRecord(context.Background(), "tenant", "")
	require.ErrorIs(t, err, descope.ErrInvalidArguments)
	assert.Nil(t, res)
}

func TestTenantGetDomainVerificationRecordError(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoBadRequest(nil))
	res, err := mgmt.Tenant().GetDomainVerificationRecord(context.Background(), "tenant", "example.com")
	require.Error(t, err)
	assert.Nil(t, res)
}

func TestTenantGetDomainVerificationRecordBadResponse(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoOkWithBody(nil, "not an object"))
	res, err := mgmt.Tenant().GetDomainVerificationRecord(context.Background(), "tenant", "example.com")
	require.Error(t, err)
	assert.Nil(t, res)
}

func TestTenantVerifyDomainSuccess(t *testing.T) {
	response := map[string]any{
		"domain":       "example.com",
		"verified":     true,
		"verifiedTime": 1700000000,
	}
	mgmt := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		require.Equal(t, "/v1/mgmt/tenant/domain/verify", r.URL.Path)
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		require.Equal(t, "tenant", req["tenantId"])
		require.Equal(t, "example.com", req["domain"])
	}, response))
	res, err := mgmt.Tenant().VerifyDomain(context.Background(), "tenant", "example.com")
	require.NoError(t, err)
	require.NotNil(t, res)
	assert.Equal(t, "example.com", res.Domain)
	assert.True(t, res.Verified)
	assert.Equal(t, int64(1700000000), res.VerifiedTime)
}

func TestTenantVerifyDomainInvalidArgs(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoOk(nil))
	res, err := mgmt.Tenant().VerifyDomain(context.Background(), "", "example.com")
	require.ErrorIs(t, err, descope.ErrInvalidArguments)
	assert.Nil(t, res)
	res, err = mgmt.Tenant().VerifyDomain(context.Background(), "tenant", "")
	require.ErrorIs(t, err, descope.ErrInvalidArguments)
	assert.Nil(t, res)
}

func TestTenantVerifyDomainError(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoBadRequest(nil))
	res, err := mgmt.Tenant().VerifyDomain(context.Background(), "tenant", "example.com")
	require.Error(t, err)
	assert.Nil(t, res)
}

func TestTenantVerifyDomainBadResponse(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoOkWithBody(nil, "not an object"))
	res, err := mgmt.Tenant().VerifyDomain(context.Background(), "tenant", "example.com")
	require.Error(t, err)
	assert.Nil(t, res)
}
