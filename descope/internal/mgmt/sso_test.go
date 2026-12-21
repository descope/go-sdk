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

func TestGetSSOSettingsSuccess(t *testing.T) {
	tenantID := "abc"
	response := map[string]any{
		"tenantID":       tenantID,
		"idpEntityID":    "idpEntityID",
		"idpSSOURL":      "idpSSOURL",
		"idpCertificate": "idpCertificate",
		"idpMetadataURL": "idpMetadataURL",
		"spEntityId":     "spEntityId",
		"spACSUrl":       "spACSUrl",
		"spCertificate":  "spCertificate",
		"userMapping": map[string]string{
			"name":        "name",
			"email":       "email",
			"username":    "username",
			"phoneNumber": "phoneNumber",
			"group":       "group",
		},
		"groupsMapping": []map[string]any{
			{
				"role": map[string]string{
					"id":   "role.id",
					"name": "role.name",
				},
				"groups": []string{"group1"},
			},
		},
		"redirectURL": "redirectURL",
		"domain":      "lulu",
		"domains":     []string{"lulu", "kuku"},
	}
	mgmt := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		params := helpers.ReadParams(r)
		require.Equal(t, tenantID, params["tenantId"])
	}, response))
	res, err := mgmt.SSO().GetSettings(context.Background(), tenantID)
	require.NoError(t, err)
	assert.EqualValues(t, tenantID, res.TenantID)
	assert.EqualValues(t, "idpEntityID", res.IdpEntityID)
	assert.EqualValues(t, "idpSSOURL", res.IdpSSOURL)
	assert.EqualValues(t, "idpCertificate", res.IdpCertificate)
	assert.EqualValues(t, "idpMetadataURL", res.IdpMetadataURL)
	assert.EqualValues(t, "spEntityId", res.SpEntityID)
	assert.EqualValues(t, "spACSUrl", res.SpACSUrl)
	assert.EqualValues(t, "spCertificate", res.SpCertificate)
	assert.EqualValues(t, "email", res.UserMapping.Email)
	assert.EqualValues(t, "group", res.UserMapping.Group)
	assert.EqualValues(t, "name", res.UserMapping.Name)
	assert.EqualValues(t, "phoneNumber", res.UserMapping.PhoneNumber)
	assert.EqualValues(t, "username", res.UserMapping.Username)
	require.Len(t, res.GroupsMapping, 1)
	assert.EqualValues(t, []string{"group1"}, res.GroupsMapping[0].Groups)
	assert.EqualValues(t, "role.id", res.GroupsMapping[0].Role.ID)
	assert.EqualValues(t, "role.name", res.GroupsMapping[0].Role.Name)
	assert.EqualValues(t, "redirectURL", res.RedirectURL)
	assert.EqualValues(t, []string{"lulu", "kuku"}, res.Domains)
	assert.EqualValues(t, "lulu", res.Domain)
}

func TestDeleteSSOSettingsSuccess(t *testing.T) {
	tenantID := "abc"

	mgmt := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		params := helpers.ReadParams(r)
		require.Equal(t, tenantID, params["tenantId"])
		require.Empty(t, params["ssoId"])
	}, map[string]any{}))
	err := mgmt.SSO().DeleteSettings(context.Background(), tenantID, "")
	assert.NoError(t, err)
}

func TestDeleteSSOSettingsWithSSOIDSuccess(t *testing.T) {
	tenantID := "abc"
	ssoID := "somessoid"

	mgmt := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		params := helpers.ReadParams(r)
		require.Equal(t, tenantID, params["tenantId"])
		require.Equal(t, ssoID, params["ssoId"])
	}, map[string]any{}))
	err := mgmt.SSO().DeleteSettings(context.Background(), tenantID, ssoID)
	assert.NoError(t, err)
}

func TestSSOConfigureAuthTypeDisableWithSSOIDSuccess(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoOk(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		require.Equal(t, "abc", req["tenantId"])
		require.Equal(t, "none", req["authType"])
		require.Equal(t, "somessoid", req["ssoId"])
	}))
	err := mgmt.SSO().ConfigureAuthType(context.Background(), "abc", descope.SSOAuthTypeNone, "somessoid")
	require.NoError(t, err)
}

func TestSSOConfigureAuthTypeDefaultConfigSuccess(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoOk(func(r *http.Request) {
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		require.Equal(t, "abc", req["tenantId"])
		require.Equal(t, "saml", req["authType"])
		require.Empty(t, req["ssoId"])
	}))
	err := mgmt.SSO().ConfigureAuthType(context.Background(), "abc", descope.SSOAuthTypeSaml, "")
	require.NoError(t, err)
}

func TestSSOConfigureAuthTypeMissingTenantID(t *testing.T) {
	called := false
	mgmt := newTestMgmt(nil, helpers.DoOk(func(_ *http.Request) {
		called = true
	}))
	err := mgmt.SSO().ConfigureAuthType(context.Background(), "", descope.SSOAuthTypeNone, "")
	require.Error(t, err)
	require.False(t, called)
}

func TestSSOConfigureAuthTypeMissingAuthType(t *testing.T) {
	called := false
	mgmt := newTestMgmt(nil, helpers.DoOk(func(_ *http.Request) {
		called = true
	}))
	err := mgmt.SSO().ConfigureAuthType(context.Background(), "abc", "", "")
	require.Error(t, err)
	require.False(t, called)
}

func authOnlySAMLSettings(authenticationOnly *bool) *descope.SSOSAMLSettings {
	return &descope.SSOSAMLSettings{
		IdpURL:             "https://idp.example.com/sso",
		IdpEntityID:        "entity-id",
		IdpCert:            "cert",
		AuthenticationOnly: authenticationOnly,
	}
}

func TestSSOConfigureSAMLAuthenticationOnly(t *testing.T) {
	on := true
	mgmt := newTestMgmt(nil, helpers.DoOk(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		require.Equal(t, "abc", req["tenantId"])
		require.Equal(t, "somessoid", req["ssoId"])
		require.Equal(t, true, req["settings"].(map[string]any)["authenticationOnly"])
	}))
	require.NoError(t, mgmt.SSO().ConfigureSAMLSettings(context.Background(), "abc", authOnlySAMLSettings(&on), "", nil, "somessoid"))
}

// false has to reach the server as false rather than be dropped as a zero value, or the
// classification could never be cleared.
func TestSSOConfigureSAMLAuthenticationOnlyClear(t *testing.T) {
	off := false
	mgmt := newTestMgmt(nil, helpers.DoOk(func(r *http.Request) {
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		require.Equal(t, false, req["settings"].(map[string]any)["authenticationOnly"])
	}))
	require.NoError(t, mgmt.SSO().ConfigureSAMLSettings(context.Background(), "abc", authOnlySAMLSettings(&off), "", nil, "somessoid"))
}

// Left unset it must not appear at all, so an ordinary settings save keeps the stored
// classification instead of clearing it.
func TestSSOConfigureSAMLAuthenticationOnlyOmitted(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoOk(func(r *http.Request) {
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		require.NotContains(t, req["settings"].(map[string]any), "authenticationOnly")
	}))
	require.NoError(t, mgmt.SSO().ConfigureSAMLSettings(context.Background(), "abc", authOnlySAMLSettings(nil), "", nil, "somessoid"))
}

// The classification lives on the configuration's settings rows, which the tenant's default
// configuration has too, so omitting the ssoID targets the default rather than being an error.
func TestSSOConfigureSAMLAuthenticationOnlyDefaultConfig(t *testing.T) {
	on := true
	mgmt := newTestMgmt(nil, helpers.DoOk(func(r *http.Request) {
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		require.Equal(t, "abc", req["tenantId"])
		require.Empty(t, req["ssoId"])
		require.Equal(t, true, req["settings"].(map[string]any)["authenticationOnly"])
	}))
	require.NoError(t, mgmt.SSO().ConfigureSAMLSettings(context.Background(), "abc", authOnlySAMLSettings(&on), "", nil, ""))
}

func TestSSOConfigureOIDCAuthenticationOnly(t *testing.T) {
	on := true
	mgmt := newTestMgmt(nil, helpers.DoOk(func(r *http.Request) {
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		require.Equal(t, true, req["settings"].(map[string]any)["authenticationOnly"])
	}))
	require.NoError(t, mgmt.SSO().ConfigureOIDCSettings(context.Background(), "abc", &descope.SSOOIDCSettings{
		Name:               "provider",
		ClientID:           "client-id",
		AuthenticationOnly: &on,
	}, nil, "somessoid"))
}

// usePkce is optional on the wire: false has to be sent as false, and nil must not be sent at all so
// the server keeps the stored value.
func TestSSOConfigureOIDCUsePkce(t *testing.T) {
	on, off := true, false
	cases := map[string]struct {
		usePkce *bool
		want    any
	}{
		"true":  {usePkce: &on, want: true},
		"false": {usePkce: &off, want: false},
		"nil":   {usePkce: nil},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			called := false
			mgmt := newTestMgmt(nil, helpers.DoOk(func(r *http.Request) {
				called = true
				req := map[string]any{}
				require.NoError(t, helpers.ReadBody(r, &req))
				settings := req["settings"].(map[string]any)
				if tc.usePkce == nil {
					require.NotContains(t, settings, "usePkce")
				} else {
					require.Equal(t, tc.want, settings["usePkce"])
				}
			}))
			require.NoError(t, mgmt.SSO().ConfigureOIDCSettings(context.Background(), "abc", &descope.SSOOIDCSettings{
				Name:     "provider",
				ClientID: "client-id",
				UsePkce:  tc.usePkce,
			}, nil, "somessoid"))
			require.True(t, called)
		})
	}
}

// The by-metadata save is a separate endpoint with its own request map, so it needs its own proof
// that the classification travels and that omitting it keeps what is stored.
func TestSSOConfigureSAMLByMetadataAuthenticationOnly(t *testing.T) {
	on := true
	mgmt := newTestMgmt(nil, helpers.DoOk(func(r *http.Request) {
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		require.Equal(t, true, req["settings"].(map[string]any)["authenticationOnly"])
	}))
	require.NoError(t, mgmt.SSO().ConfigureSAMLSettingsByMetadata(context.Background(), "abc", &descope.SSOSAMLSettingsByMetadata{
		IdpMetadataURL:     "https://idp.example.com/metadata",
		AuthenticationOnly: &on,
	}, "", nil, "somessoid"))
}

func TestSSOConfigureSAMLByMetadataAuthenticationOnlyOmitted(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoOk(func(r *http.Request) {
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		require.NotContains(t, req["settings"].(map[string]any), "authenticationOnly")
	}))
	require.NoError(t, mgmt.SSO().ConfigureSAMLSettingsByMetadata(context.Background(), "abc", &descope.SSOSAMLSettingsByMetadata{
		IdpMetadataURL: "https://idp.example.com/metadata",
	}, "", nil, "somessoid"))
}

// The server cannot tell an empty defaultSSORoles from an omitted one, so clearing the stored roles
// needs replaceDefaultSSORoles. A server that predates the flag rejects it as an unknown field, so it
// must be sent only for an empty non-nil slice, and never for nil or a non-empty list.
func TestSSOConfigureDefaultSSORolesReplaceFlag(t *testing.T) {
	configures := map[string]func(m *managementService, roles []string) error{
		"saml": func(m *managementService, roles []string) error {
			settings := authOnlySAMLSettings(nil)
			settings.DefaultSSORoles = roles
			return m.SSO().ConfigureSAMLSettings(context.Background(), "abc", settings, "", nil, "somessoid")
		},
		"saml by metadata": func(m *managementService, roles []string) error {
			return m.SSO().ConfigureSAMLSettingsByMetadata(context.Background(), "abc", &descope.SSOSAMLSettingsByMetadata{
				IdpMetadataURL:  "https://idp.example.com/metadata",
				DefaultSSORoles: roles,
			}, "", nil, "somessoid")
		},
		"oidc": func(m *managementService, roles []string) error {
			return m.SSO().ConfigureOIDCSettings(context.Background(), "abc", &descope.SSOOIDCSettings{
				Name:            "provider",
				ClientID:        "client-id",
				DefaultSSORoles: roles,
			}, nil, "somessoid")
		},
	}
	cases := map[string]struct {
		roles       []string
		wantReplace bool
	}{
		"empty clears":       {roles: []string{}, wantReplace: true},
		"nil keeps":          {roles: nil},
		"non-empty replaces": {roles: []string{"Tenant Admin"}},
	}
	for endpoint, configure := range configures {
		for name, tc := range cases {
			t.Run(endpoint+"/"+name, func(t *testing.T) {
				called := false
				mgmt := newTestMgmt(nil, helpers.DoOk(func(r *http.Request) {
					called = true
					req := map[string]any{}
					require.NoError(t, helpers.ReadBody(r, &req))
					require.NotContains(t, req, "replaceDefaultSSORoles", "the flag belongs under settings")
					settings, ok := req["settings"].(map[string]any)
					require.True(t, ok)
					if tc.wantReplace {
						assert.Equal(t, true, settings["replaceDefaultSSORoles"])
					} else {
						assert.NotContains(t, settings, "replaceDefaultSSORoles")
					}
					if len(tc.roles) > 0 {
						assert.Equal(t, []any{"Tenant Admin"}, settings["defaultSSORoles"])
					}
					// the settings fields still travel when the OIDC settings are wrapped to carry the flag
					if endpoint == "oidc" {
						assert.Equal(t, "client-id", settings["clientId"])
					}
				}))
				require.NoError(t, configure(mgmt, tc.roles))
				require.True(t, called)
			})
		}
	}
}

// The Cross-App Access save builds its request map by hand and puts the field at the top level
// rather than under settings, so leaving it out of that map would drop it silently.
func TestSSOConfigureXAAAuthenticationOnly(t *testing.T) {
	on := true
	mgmt := newTestMgmt(nil, helpers.DoOk(func(r *http.Request) {
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		require.Equal(t, true, req["authenticationOnly"])
	}))
	require.NoError(t, mgmt.SSO().ConfigureXAASettings(context.Background(), "abc", &descope.SSOXAASettings{
		Enabled:            true,
		AuthenticationOnly: &on,
	}, "somessoid"))
}

func TestSSOConfigureXAAAuthenticationOnlyOmitted(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoOk(func(r *http.Request) {
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		require.NotContains(t, req, "authenticationOnly")
	}))
	require.NoError(t, mgmt.SSO().ConfigureXAASettings(context.Background(), "abc", &descope.SSOXAASettings{Enabled: true}, "somessoid"))
}

// The load answers for the whole configuration on the top-level field, not under Oidc, so a client
// reading the wrong one always sees false.
func TestSSOLoadSettingsDecodesAuthenticationOnly(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoOkWithBody(nil, map[string]any{
		"ssoId":              "somessoid",
		"authenticationOnly": true,
	}))
	res, err := mgmt.SSO().LoadSettings(context.Background(), "abc", "somessoid")
	require.NoError(t, err)
	require.NotNil(t, res)
	require.True(t, res.AuthenticationOnly)
}

func TestSSOLoadAllSettingsDecodesAuthenticationOnly(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoOkWithBody(nil, map[string]any{
		"SSOSettings": []map[string]any{
			{"ssoId": "verification", "authenticationOnly": true},
			{"ssoId": "workforce"},
		},
	}))
	res, err := mgmt.SSO().LoadAllSettings(context.Background(), "abc")
	require.NoError(t, err)
	require.Len(t, res, 2)
	require.True(t, res[0].AuthenticationOnly, "the classified configuration")
	require.False(t, res[1].AuthenticationOnly, "its login-enabled sibling")
}

// jitDisabled is optional on the wire on every SSO settings save: false has to be sent as false so JIT
// can be turned back on, and nil must not be sent at all so the server keeps the stored value.
func TestSSOConfigureJITDisabled(t *testing.T) {
	saves := map[string]func(mgmt *managementService, jitDisabled *bool) error{
		"saml": func(mgmt *managementService, jitDisabled *bool) error {
			return mgmt.SSO().ConfigureSAMLSettings(context.Background(), "abc", &descope.SSOSAMLSettings{
				IdpURL:      "https://idp.example.com/sso",
				IdpEntityID: "entity-id",
				IdpCert:     "cert",
				JITDisabled: jitDisabled,
			}, "", nil, "somessoid")
		},
		"saml metadata": func(mgmt *managementService, jitDisabled *bool) error {
			return mgmt.SSO().ConfigureSAMLSettingsByMetadata(context.Background(), "abc", &descope.SSOSAMLSettingsByMetadata{
				IdpMetadataURL: "https://idp.example.com/metadata",
				JITDisabled:    jitDisabled,
			}, "", nil, "somessoid")
		},
		"oidc": func(mgmt *managementService, jitDisabled *bool) error {
			return mgmt.SSO().ConfigureOIDCSettings(context.Background(), "abc", &descope.SSOOIDCSettings{
				Name:        "provider",
				ClientID:    "client-id",
				JITDisabled: jitDisabled,
			}, nil, "somessoid")
		},
	}
	on, off := true, false
	values := map[string]*bool{"true": &on, "false": &off, "nil": nil}
	for saveName, save := range saves {
		for valueName, jitDisabled := range values {
			t.Run(saveName+"/"+valueName, func(t *testing.T) {
				called := false
				mgmt := newTestMgmt(nil, helpers.DoOk(func(r *http.Request) {
					called = true
					req := map[string]any{}
					require.NoError(t, helpers.ReadBody(r, &req))
					require.Equal(t, "somessoid", req["ssoId"])
					settings := req["settings"].(map[string]any)
					if jitDisabled == nil {
						require.NotContains(t, settings, "jitDisabled")
					} else {
						require.Equal(t, *jitDisabled, settings["jitDisabled"])
					}
				}))
				require.NoError(t, save(mgmt, jitDisabled))
				require.True(t, called)
			})
		}
	}
}

// The single logout settings are optional on the wire on both SAML saves: each is sent only when set, so
// a caller that doesn't set them keeps the stored values, and false or an empty URL are sent as such.
func TestSSOConfigureSAMLSingleLogout(t *testing.T) {
	saves := map[string]func(mgmt *managementService, enabled *bool, idpURL *string) error{
		"saml": func(mgmt *managementService, enabled *bool, idpURL *string) error {
			return mgmt.SSO().ConfigureSAMLSettings(context.Background(), "abc", &descope.SSOSAMLSettings{
				IdpURL:              "https://idp.example.com/sso",
				IdpEntityID:         "entity-id",
				IdpCert:             "cert",
				SingleLogoutEnabled: enabled,
				IdpSingleLogoutURL:  idpURL,
			}, "", nil, "somessoid")
		},
		"saml metadata": func(mgmt *managementService, enabled *bool, idpURL *string) error {
			return mgmt.SSO().ConfigureSAMLSettingsByMetadata(context.Background(), "abc", &descope.SSOSAMLSettingsByMetadata{
				IdpMetadataURL:      "https://idp.example.com/metadata",
				SingleLogoutEnabled: enabled,
				IdpSingleLogoutURL:  idpURL,
			}, "", nil, "somessoid")
		},
	}
	on, off := true, false
	sloURL, empty := "https://idp.example.com/slo", ""
	cases := map[string]struct {
		enabled *bool
		idpURL  *string
	}{
		"on with url":   {&on, &sloURL},
		"off and clear": {&off, &empty},
		"nil":           {nil, nil},
	}
	for saveName, save := range saves {
		for caseName, tc := range cases {
			t.Run(saveName+"/"+caseName, func(t *testing.T) {
				called := false
				mgmt := newTestMgmt(nil, helpers.DoOk(func(r *http.Request) {
					called = true
					req := map[string]any{}
					require.NoError(t, helpers.ReadBody(r, &req))
					settings := req["settings"].(map[string]any)
					if tc.enabled == nil {
						require.NotContains(t, settings, "singleLogoutEnabled")
					} else {
						require.Equal(t, *tc.enabled, settings["singleLogoutEnabled"])
					}
					if tc.idpURL == nil {
						require.NotContains(t, settings, "idpSingleLogoutUrl")
					} else {
						require.Equal(t, *tc.idpURL, settings["idpSingleLogoutUrl"])
					}
				}))
				require.NoError(t, save(mgmt, tc.enabled, tc.idpURL))
				require.True(t, called)
			})
		}
	}
}

func TestSSOLoadSettingsDecodesSAMLSingleLogout(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoOkWithBody(nil, map[string]any{
		"ssoId": "somessoid",
		"saml": map[string]any{
			"singleLogoutEnabled": true,
			"idpSingleLogoutUrl":  "https://idp.example.com/slo",
			"spSingleLogoutUrl":   "https://api.descope.com/v1/auth/saml/slo",
		},
	}))
	res, err := mgmt.SSO().LoadSettings(context.Background(), "abc", "somessoid")
	require.NoError(t, err)
	require.NotNil(t, res.Saml)
	assert.True(t, res.Saml.SingleLogoutEnabled)
	assert.Equal(t, "https://idp.example.com/slo", res.Saml.IdpSingleLogoutURL)
	assert.Equal(t, "https://api.descope.com/v1/auth/saml/slo", res.Saml.SpSingleLogoutURL)
}

func TestSSOLoadSettingsDecodesJITDisabled(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoOkWithBody(nil, map[string]any{
		"ssoId":       "somessoid",
		"jitDisabled": true,
	}))
	res, err := mgmt.SSO().LoadSettings(context.Background(), "abc", "somessoid")
	require.NoError(t, err)
	require.NotNil(t, res)
	require.True(t, res.JITDisabled)
}

func TestSSOLoadAllSettingsDecodesJITDisabled(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoOkWithBody(nil, map[string]any{
		"SSOSettings": []map[string]any{
			{"ssoId": "invite-only", "jitDisabled": true},
			{"ssoId": "open"},
		},
	}))
	res, err := mgmt.SSO().LoadAllSettings(context.Background(), "abc")
	require.NoError(t, err)
	require.Len(t, res, 2)
	require.True(t, res[0].JITDisabled)
	require.False(t, res[1].JITDisabled)
}

// The server keeps the stored accepted audiences for an empty or omitted list, so a non-nil slice, an empty
// one included, has to go with replaceAcceptedAudiences, and nil must send neither field. Both SAML saves
// build their request map by hand, so a field left out of that map would be dropped silently.
func TestSSOConfigureSAMLAcceptedAudiences(t *testing.T) {
	saves := map[string]func(mgmt *managementService, acceptedAudiences []string) error{
		"saml": func(mgmt *managementService, acceptedAudiences []string) error {
			return mgmt.SSO().ConfigureSAMLSettings(context.Background(), "abc", &descope.SSOSAMLSettings{
				IdpURL:            "https://idp.example.com/sso",
				IdpEntityID:       "entity-id",
				IdpCert:           "cert",
				AcceptedAudiences: acceptedAudiences,
			}, "", nil, "somessoid")
		},
		"saml metadata": func(mgmt *managementService, acceptedAudiences []string) error {
			return mgmt.SSO().ConfigureSAMLSettingsByMetadata(context.Background(), "abc", &descope.SSOSAMLSettingsByMetadata{
				IdpMetadataURL:    "https://idp.example.com/metadata",
				AcceptedAudiences: acceptedAudiences,
			}, "", nil, "somessoid")
		},
	}
	cases := map[string]struct {
		acceptedAudiences []string
		wantSent          bool
		wantAudiences     []any
	}{
		"nil keeps":     {acceptedAudiences: nil},
		"list replaces": {acceptedAudiences: []string{"https://idp-audience.example.com", ""}, wantSent: true, wantAudiences: []any{"https://idp-audience.example.com", ""}},
		"empty clears":  {acceptedAudiences: []string{}, wantSent: true, wantAudiences: []any{}},
	}
	for saveName, save := range saves {
		for caseName, tc := range cases {
			t.Run(saveName+"/"+caseName, func(t *testing.T) {
				called := false
				mgmt := newTestMgmt(nil, helpers.DoOk(func(r *http.Request) {
					called = true
					req := map[string]any{}
					require.NoError(t, helpers.ReadBody(r, &req))
					require.NotContains(t, req, "acceptedAudiences", "the field belongs under settings")
					require.NotContains(t, req, "replaceAcceptedAudiences", "the flag belongs under settings")
					settings, ok := req["settings"].(map[string]any)
					require.True(t, ok)
					if !tc.wantSent {
						assert.NotContains(t, settings, "acceptedAudiences")
						assert.NotContains(t, settings, "replaceAcceptedAudiences")
						return
					}
					// an empty list must reach the server as [] and not null
					assert.Equal(t, tc.wantAudiences, settings["acceptedAudiences"])
					assert.Equal(t, true, settings["replaceAcceptedAudiences"])
				}))
				require.NoError(t, save(mgmt, tc.acceptedAudiences))
				require.True(t, called)
			})
		}
	}
}

func TestSSOLoadSettingsDecodesSAMLAcceptedAudiences(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoOkWithBody(nil, map[string]any{
		"ssoId": "somessoid",
		"saml": map[string]any{
			"spEntityId":        "https://descope.example.com/sp",
			"acceptedAudiences": []string{"https://idp-audience.example.com", ""},
		},
	}))
	res, err := mgmt.SSO().LoadSettings(context.Background(), "abc", "somessoid")
	require.NoError(t, err)
	require.NotNil(t, res.Saml)
	assert.Equal(t, []string{"https://idp-audience.example.com", ""}, res.Saml.AcceptedAudiences)
}

func TestSSOLoadAllSettingsDecodesSAMLAcceptedAudiences(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoOkWithBody(nil, map[string]any{
		"SSOSettings": []map[string]any{
			{"ssoId": "with-audiences", "saml": map[string]any{"acceptedAudiences": []string{"aud1", "aud2"}}},
			{"ssoId": "without", "saml": map[string]any{"spEntityId": "https://descope.example.com/sp"}},
		},
	}))
	res, err := mgmt.SSO().LoadAllSettings(context.Background(), "abc")
	require.NoError(t, err)
	require.Len(t, res, 2)
	require.NotNil(t, res[0].Saml)
	assert.Equal(t, []string{"aud1", "aud2"}, res[0].Saml.AcceptedAudiences)
	require.NotNil(t, res[1].Saml)
	assert.Empty(t, res[1].Saml.AcceptedAudiences)
}

func TestDeleteSSOSettingsError(t *testing.T) {
	called := false
	mgmt := newTestMgmt(nil, helpers.DoOkWithBody(func(_ *http.Request) {
		called = true
	}, map[string]any{}))
	err := mgmt.SSO().DeleteSettings(context.Background(), "", "")
	assert.Error(t, err)
	assert.False(t, called)
}

func TestNewSSOSettingsSuccess(t *testing.T) {
	tenantID := "abc"
	ssoID := "somessoid"
	displayName := "somessodisplayname"
	response := map[string]any{
		"tenant": map[string]any{
			"id":       tenantID,
			"name":     "T1",
			"authType": "saml",
			"domains":  []string{"lulu"},
		},
		"saml": map[string]any{
			"tenantID":       tenantID,
			"idpEntityID":    "idpEntityID",
			"idpSSOURL":      "idpSSOURL",
			"idpCertificate": "idpCertificate",
			"idpMetadataURL": "idpMetadataURL",
			"spEntityId":     "spEntityId",
			"spACSUrl":       "spACSUrl",
			"spCertificate":  "spCertificate",
			"attributeMapping": map[string]string{
				"name":        "name",
				"email":       "email",
				"username":    "username",
				"phoneNumber": "phoneNumber",
				"group":       "group",
			},
			"groupsMapping": []map[string]any{
				{
					"role": map[string]string{
						"id":   "role.id",
						"name": "role.name",
					},
					"groups": []string{"group1"},
				},
			},
			"redirectURL":     "redirectURL",
			"defaultSSORoles": []string{"defrole1", "defrole2"},
			"groupsPriority":  []string{"group1"},
		},
		"oidc": map[string]any{
			"name":        "myName",
			"clientId":    "abcdef",
			"authUrl":     "http://dummy.com",
			"tokenUrl":    "http://dummy.com",
			"userDataUrl": "http://dummy.com",
			"userAttrMapping": map[string]any{
				"givenName": "myGivenName",
			},
		},
		"ssoId": ssoID,
	}
	mgmt := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		require.Equal(t, tenantID, req["tenantId"])
		require.Equal(t, ssoID, req["ssoId"])
		require.Equal(t, displayName, req["displayName"])
	}, response))
	res, err := mgmt.SSO().NewSettings(context.Background(), tenantID, ssoID, displayName)
	require.NoError(t, err)
	require.NotNil(t, res.Tenant)
	assert.EqualValues(t, tenantID, res.Tenant.ID)
	assert.EqualValues(t, []string{"lulu"}, res.Tenant.Domains)

	require.NotNil(t, res.Saml)
	assert.EqualValues(t, "idpEntityID", res.Saml.IdpEntityID)
	assert.EqualValues(t, "idpSSOURL", res.Saml.IdpSSOURL)
	assert.EqualValues(t, "idpCertificate", res.Saml.IdpCertificate)
	assert.EqualValues(t, "idpMetadataURL", res.Saml.IdpMetadataURL)
	assert.EqualValues(t, "spEntityId", res.Saml.SpEntityID)
	assert.EqualValues(t, "spACSUrl", res.Saml.SpACSUrl)
	assert.EqualValues(t, "spCertificate", res.Saml.SpCertificate)
	assert.EqualValues(t, "email", res.Saml.AttributeMapping.Email)
	assert.EqualValues(t, "group", res.Saml.AttributeMapping.Group)
	assert.EqualValues(t, "name", res.Saml.AttributeMapping.Name)
	assert.EqualValues(t, "phoneNumber", res.Saml.AttributeMapping.PhoneNumber)
	require.Len(t, res.Saml.GroupsMapping, 1)
	assert.EqualValues(t, []string{"group1"}, res.Saml.GroupsMapping[0].Groups)
	assert.EqualValues(t, "role.id", res.Saml.GroupsMapping[0].Role.ID)
	assert.EqualValues(t, "role.name", res.Saml.GroupsMapping[0].Role.Name)
	assert.EqualValues(t, "redirectURL", res.Saml.RedirectURL)
	assert.EqualValues(t, []string{"defrole1", "defrole2"}, res.Saml.DefaultSSORoles)
	assert.EqualValues(t, []string{"group1"}, res.Saml.GroupsPriority)

	require.NotNil(t, res.Oidc)
	assert.EqualValues(t, "myName", res.Oidc.Name)
	assert.EqualValues(t, "abcdef", res.Oidc.ClientID)
	assert.EqualValues(t, "http://dummy.com", res.Oidc.AuthURL)
	assert.EqualValues(t, "http://dummy.com", res.Oidc.TokenURL)
	assert.EqualValues(t, "http://dummy.com", res.Oidc.UserDataURL)
	require.NotNil(t, res.Oidc.AttributeMapping)
	assert.EqualValues(t, "myGivenName", res.Oidc.AttributeMapping.GivenName)

	require.Equal(t, ssoID, res.SSOID)
}

func TestNewSSOSettingsError(t *testing.T) {
	tenantID := "abc"
	ssoID := "somessoid"
	displayName := "somessodisplayname"
	mgmt := newTestMgmt(nil, helpers.DoBadRequest(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		require.Equal(t, tenantID, req["tenantId"])
		require.Equal(t, ssoID, req["ssoId"])
		require.Equal(t, displayName, req["displayName"])
	}))
	res, err := mgmt.SSO().NewSettings(context.Background(), tenantID, ssoID, displayName)
	require.Error(t, err)
	assert.Nil(t, res)
}

func TestNewSettingsErrorMissingTenantID(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoBadRequest(func(_ *http.Request) {}))
	res, err := mgmt.SSO().NewSettings(context.Background(), "", "", "")
	require.ErrorIs(t, err, utils.NewInvalidArgumentError("tenantID"))
	assert.Nil(t, res)
}

func TestNewSettingsErrorMissingDisplayName(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoBadRequest(func(_ *http.Request) {}))
	res, err := mgmt.SSO().NewSettings(context.Background(), "aaa", "", "")
	require.ErrorIs(t, err, utils.NewInvalidArgumentError("displayName"))
	assert.Nil(t, res)
}

func TestGetSSOSettingsError(t *testing.T) {
	tenantID := "abc"
	mgmt := newTestMgmt(nil, helpers.DoBadRequest(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		params := helpers.ReadParams(r)
		require.Equal(t, tenantID, params["tenantId"])
	}))
	res, err := mgmt.SSO().GetSettings(context.Background(), tenantID)
	require.Error(t, err)
	assert.Nil(t, res)
}

func TestGetSSOSettingsErrorMissingTenantID(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoBadRequest(func(_ *http.Request) {}))
	res, err := mgmt.SSO().GetSettings(context.Background(), "")
	require.ErrorIs(t, err, utils.NewInvalidArgumentError("tenantID"))
	assert.Nil(t, res)
}

func TestSSOConfigureSettingsSuccess(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoOk(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		require.Equal(t, "abc", req["tenantId"])
		require.Equal(t, "http://idpURL", req["idpURL"])
		require.Equal(t, "mycert", req["idpCert"])
		require.Equal(t, "entity", req["entityId"])
		require.Equal(t, "https://redirect", req["redirectURL"])
		domains := req["domains"].([]any)
		require.Len(t, domains, 2)
		require.Equal(t, "domain.com", domains[0])
		require.Equal(t, "test.com", domains[1])
	}))
	err := mgmt.SSO().ConfigureSettings(context.Background(), "abc", "http://idpURL", "mycert", "entity", "https://redirect", []string{"domain.com", "test.com"})
	require.NoError(t, err)
}

func TestSSOConfigureSettingsError(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoOk(nil))
	err := mgmt.SSO().ConfigureSettings(context.Background(), "", "http://idpURL", "mycert", "entity", "", nil)
	require.Error(t, err)
	err = mgmt.SSO().ConfigureSettings(context.Background(), "abc", "", "mycert", "entity", "", nil)
	require.Error(t, err)
	err = mgmt.SSO().ConfigureSettings(context.Background(), "abc", "http://idpURL", "", "entity", "", nil)
	require.Error(t, err)
	err = mgmt.SSO().ConfigureSettings(context.Background(), "abc", "http://idpURL", "mycert", "", "", nil)
	require.Error(t, err)
}

func TestSSOConfigureMetadataSuccess(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoOk(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		require.Equal(t, "abc", req["tenantId"])
		require.Equal(t, "http://idpURL", req["idpMetadataURL"])
		require.Equal(t, "https://redirect", req["redirectURL"])
		domains := req["domains"].([]any)
		require.Len(t, domains, 2)
		require.Equal(t, "domain.com", domains[0])
		require.Equal(t, "test.com", domains[1])
	}))
	err := mgmt.SSO().ConfigureMetadata(context.Background(), "abc", "http://idpURL", "https://redirect", []string{"domain.com", "test.com"})
	require.NoError(t, err)
}

func TestSSOConfigureMetadataError(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoOk(nil))
	err := mgmt.SSO().ConfigureMetadata(context.Background(), "", "http://idpURL", "https://redirect", []string{"domain.com"})
	require.Error(t, err)
	err = mgmt.SSO().ConfigureMetadata(context.Background(), "abc", "", "https://redirect", []string{"domain.com"})
	require.Error(t, err)
}

func TestConfigureSSORedirectURLSuccess(t *testing.T) {
	url1 := "http://idpURL1"
	url2 := "http://idpURL2"
	mgmt := newTestMgmt(nil, helpers.DoOk(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		require.Equal(t, "abc", req["tenantId"])
		require.Equal(t, "ssoid", req["ssoId"])
		require.Equal(t, url1, req["samlRedirectUrl"])
		require.Equal(t, url2, req["oauthRedirectUrl"])
	}))
	err := mgmt.SSO().ConfigureSSORedirectURL(context.Background(), "abc", &url1, &url2, "ssoid")
	require.NoError(t, err)
}

func TestConfigureSSORedirectURLError(t *testing.T) {
	called := false
	mgmt := newTestMgmt(nil, helpers.DoBadRequest(func(_ *http.Request) {
		called = true
	}))
	url := "http://idpURL"

	err := mgmt.SSO().ConfigureSSORedirectURL(context.Background(), "", &url, nil, "")
	require.Error(t, err)
	err = mgmt.SSO().ConfigureSSORedirectURL(context.Background(), "abc", nil, nil, "")
	require.Error(t, err)
	assert.False(t, called)
	err = mgmt.SSO().ConfigureSSORedirectURL(context.Background(), "abc", &url, nil, "")
	require.Error(t, err)
	assert.True(t, called)
}

func TestSSOConfigureMappingSuccess(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoOk(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		require.Equal(t, "abc", req["tenantId"])
		roleMappings := req["roleMappings"].([]any)
		require.Len(t, roleMappings, 2)
		for i := range roleMappings {
			mapping := roleMappings[i].(map[string]any)
			groups := mapping["groups"].([]any)
			require.Len(t, groups, 1)
			if i == 0 {
				require.Equal(t, "x", mapping["roleName"])
				require.Equal(t, "foo", groups[0])
			} else {
				require.Equal(t, "y", mapping["roleName"])
				require.Equal(t, "bar", groups[0])
			}
		}
		require.Equal(t, "INAME", req["attributeMapping"].(map[string]any)["name"])
	}))
	err := mgmt.SSO().ConfigureMapping(context.Background(), "abc", []*descope.RoleMapping{{Groups: []string{"foo"}, Role: "x"}, {Groups: []string{"bar"}, Role: "y"}}, &descope.AttributeMapping{Name: "INAME"})
	require.NoError(t, err)
}

func TestSSOConfigureMappingError(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoOk(nil))
	err := mgmt.SSO().ConfigureMapping(context.Background(), "", nil, nil)
	require.Error(t, err)
}

func TestLoadSettingsSuccess(t *testing.T) {
	tenantID := "abc"
	response := map[string]any{
		"tenant": map[string]any{
			"id":       tenantID,
			"name":     "T1",
			"authType": "saml",
			"domains":  []string{"lulu"},
		},
		"saml": map[string]any{
			"tenantID":       tenantID,
			"idpEntityID":    "idpEntityID",
			"idpSSOURL":      "idpSSOURL",
			"idpCertificate": "idpCertificate",
			"idpMetadataURL": "idpMetadataURL",
			"spEntityId":     "spEntityId",
			"spACSUrl":       "spACSUrl",
			"spCertificate":  "spCertificate",
			"attributeMapping": map[string]string{
				"name":        "name",
				"email":       "email",
				"username":    "username",
				"phoneNumber": "phoneNumber",
				"group":       "group",
			},
			"groupsMapping": []map[string]any{
				{
					"role": map[string]string{
						"id":   "role.id",
						"name": "role.name",
					},
					"groups": []string{"group1"},
				},
			},
			"redirectURL":     "redirectURL",
			"defaultSSORoles": []string{"defrole1", "defrole2"},
			"groupsPriority":  []string{"group1"},
			"fgaMappings": map[string]any{
				"group1": map[string]any{
					"relations": []map[string]any{
						{
							"resource":           "res1",
							"relationDefinition": "rd1",
							"namespace":          "ns1",
						},
						{
							"resource":           "res2",
							"relationDefinition": "rd2",
							"namespace":          "ns2",
						},
					},
				},
				"group2": map[string]any{
					"relations": []map[string]any{
						{
							"resource":           "res3",
							"relationDefinition": "rd3",
							"namespace":          "ns3",
						},
					},
				},
			},
			"configFGATenantIDResourcePrefix": "tenant_prefix_",
			"configFGATenantIDResourceSuffix": "_tenant_suffix",
			"lastSuccessTestTime":             777,
			"disableSignRequest":              true,
		},
		"oidc": map[string]any{
			"name":        "myName",
			"clientId":    "abcdef",
			"authUrl":     "http://dummy.com",
			"tokenUrl":    "http://dummy.com",
			"userDataUrl": "http://dummy.com",
			"userAttrMapping": map[string]any{
				"givenName": "myGivenName",
			},
			"lastSuccessTestTime": 888,
			"usePkce":             true,
		},
	}
	mgmt := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		params := helpers.ReadParams(r)
		require.Equal(t, tenantID, params["tenantId"])
		require.Empty(t, params["ssoId"])
	}, response))
	res, err := mgmt.SSO().LoadSettings(context.Background(), tenantID, "")
	require.NoError(t, err)
	require.NotNil(t, res.Tenant)
	assert.EqualValues(t, tenantID, res.Tenant.ID)
	assert.EqualValues(t, []string{"lulu"}, res.Tenant.Domains)

	require.NotNil(t, res.Saml)
	assert.EqualValues(t, "idpEntityID", res.Saml.IdpEntityID)
	assert.EqualValues(t, "idpSSOURL", res.Saml.IdpSSOURL)
	assert.EqualValues(t, "idpCertificate", res.Saml.IdpCertificate)
	assert.EqualValues(t, "idpMetadataURL", res.Saml.IdpMetadataURL)
	assert.EqualValues(t, "spEntityId", res.Saml.SpEntityID)
	assert.EqualValues(t, "spACSUrl", res.Saml.SpACSUrl)
	assert.EqualValues(t, "spCertificate", res.Saml.SpCertificate)
	assert.EqualValues(t, "email", res.Saml.AttributeMapping.Email)
	assert.EqualValues(t, "group", res.Saml.AttributeMapping.Group)
	assert.EqualValues(t, "name", res.Saml.AttributeMapping.Name)
	assert.EqualValues(t, "phoneNumber", res.Saml.AttributeMapping.PhoneNumber)
	require.Len(t, res.Saml.GroupsMapping, 1)
	assert.EqualValues(t, []string{"group1"}, res.Saml.GroupsMapping[0].Groups)
	assert.EqualValues(t, "role.id", res.Saml.GroupsMapping[0].Role.ID)
	assert.EqualValues(t, "role.name", res.Saml.GroupsMapping[0].Role.Name)
	assert.EqualValues(t, "redirectURL", res.Saml.RedirectURL)
	assert.EqualValues(t, []string{"defrole1", "defrole2"}, res.Saml.DefaultSSORoles)
	assert.EqualValues(t, []string{"group1"}, res.Saml.GroupsPriority)
	assert.True(t, res.Saml.DisableSignRequest)
	assert.EqualValues(t, 2, len(res.Saml.FgaMappings))
	assert.EqualValues(t, 2, len(res.Saml.FgaMappings["group1"].Relations))
	assert.EqualValues(t, 1, len(res.Saml.FgaMappings["group2"].Relations))
	assert.EqualValues(t, "res1", res.Saml.FgaMappings["group1"].Relations[0].Resource)
	assert.EqualValues(t, "rd1", res.Saml.FgaMappings["group1"].Relations[0].RelationDefinition)
	assert.EqualValues(t, "ns1", res.Saml.FgaMappings["group1"].Relations[0].Namespace)
	assert.EqualValues(t, "res2", res.Saml.FgaMappings["group1"].Relations[1].Resource)
	assert.EqualValues(t, "rd2", res.Saml.FgaMappings["group1"].Relations[1].RelationDefinition)
	assert.EqualValues(t, "ns2", res.Saml.FgaMappings["group1"].Relations[1].Namespace)
	assert.EqualValues(t, "res3", res.Saml.FgaMappings["group2"].Relations[0].Resource)
	assert.EqualValues(t, "rd3", res.Saml.FgaMappings["group2"].Relations[0].RelationDefinition)
	assert.EqualValues(t, "ns3", res.Saml.FgaMappings["group2"].Relations[0].Namespace)
	assert.EqualValues(t, "tenant_prefix_", res.Saml.ConfigFGATenantIDResourcePrefix)
	assert.EqualValues(t, "_tenant_suffix", res.Saml.ConfigFGATenantIDResourceSuffix)
	assert.EqualValues(t, 777, res.Saml.LastSuccessTestTime)

	require.NotNil(t, res.Oidc)
	assert.EqualValues(t, "myName", res.Oidc.Name)
	assert.EqualValues(t, "abcdef", res.Oidc.ClientID)
	assert.EqualValues(t, "http://dummy.com", res.Oidc.AuthURL)
	assert.EqualValues(t, "http://dummy.com", res.Oidc.TokenURL)
	assert.EqualValues(t, "http://dummy.com", res.Oidc.UserDataURL)
	require.NotNil(t, res.Oidc.AttributeMapping)
	assert.EqualValues(t, "myGivenName", res.Oidc.AttributeMapping.GivenName)
	assert.EqualValues(t, 888, res.Oidc.LastSuccessTestTime)
	require.NotNil(t, res.Oidc.UsePkce)
	assert.True(t, *res.Oidc.UsePkce)
	require.Empty(t, res.SSOID)
}

func TestLoadSettingsWithSSOIDSuccess(t *testing.T) {
	tenantID := "abc"
	ssoID := "somessoid"
	response := map[string]any{
		"tenant": map[string]any{
			"id":       tenantID,
			"name":     "T1",
			"authType": "saml",
			"domains":  []string{"lulu"},
		},
		"saml": map[string]any{
			"tenantID":       tenantID,
			"idpEntityID":    "idpEntityID",
			"idpSSOURL":      "idpSSOURL",
			"idpCertificate": "idpCertificate",
			"idpMetadataURL": "idpMetadataURL",
			"spEntityId":     "spEntityId",
			"spACSUrl":       "spACSUrl",
			"spCertificate":  "spCertificate",
			"attributeMapping": map[string]string{
				"name":        "name",
				"email":       "email",
				"username":    "username",
				"phoneNumber": "phoneNumber",
				"group":       "group",
			},
			"groupsMapping": []map[string]any{
				{
					"role": map[string]string{
						"id":   "role.id",
						"name": "role.name",
					},
					"groups": []string{"group1"},
				},
			},
			"redirectURL": "redirectURL",
		},
		"oidc": map[string]any{
			"name":        "myName",
			"clientId":    "abcdef",
			"authUrl":     "http://dummy.com",
			"tokenUrl":    "http://dummy.com",
			"userDataUrl": "http://dummy.com",
			"userAttrMapping": map[string]any{
				"givenName": "myGivenName",
			},
		},
		"ssoId": ssoID,
	}
	mgmt := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		params := helpers.ReadParams(r)
		require.Equal(t, tenantID, params["tenantId"])
		require.Equal(t, ssoID, params["ssoId"])
	}, response))
	res, err := mgmt.SSO().LoadSettings(context.Background(), tenantID, ssoID)
	require.NoError(t, err)
	require.NotNil(t, res.Tenant)
	assert.EqualValues(t, tenantID, res.Tenant.ID)
	assert.EqualValues(t, []string{"lulu"}, res.Tenant.Domains)

	require.NotNil(t, res.Saml)
	assert.EqualValues(t, "idpEntityID", res.Saml.IdpEntityID)
	assert.EqualValues(t, "idpSSOURL", res.Saml.IdpSSOURL)
	assert.EqualValues(t, "idpCertificate", res.Saml.IdpCertificate)
	assert.EqualValues(t, "idpMetadataURL", res.Saml.IdpMetadataURL)
	assert.EqualValues(t, "spEntityId", res.Saml.SpEntityID)
	assert.EqualValues(t, "spACSUrl", res.Saml.SpACSUrl)
	assert.EqualValues(t, "spCertificate", res.Saml.SpCertificate)
	assert.EqualValues(t, "email", res.Saml.AttributeMapping.Email)
	assert.EqualValues(t, "group", res.Saml.AttributeMapping.Group)
	assert.EqualValues(t, "name", res.Saml.AttributeMapping.Name)
	assert.EqualValues(t, "phoneNumber", res.Saml.AttributeMapping.PhoneNumber)
	require.Len(t, res.Saml.GroupsMapping, 1)
	assert.EqualValues(t, []string{"group1"}, res.Saml.GroupsMapping[0].Groups)
	assert.EqualValues(t, "role.id", res.Saml.GroupsMapping[0].Role.ID)
	assert.EqualValues(t, "role.name", res.Saml.GroupsMapping[0].Role.Name)
	assert.EqualValues(t, "redirectURL", res.Saml.RedirectURL)
	assert.Nil(t, res.Saml.FgaMappings)

	require.NotNil(t, res.Oidc)
	assert.EqualValues(t, "myName", res.Oidc.Name)
	assert.EqualValues(t, "abcdef", res.Oidc.ClientID)
	assert.EqualValues(t, "http://dummy.com", res.Oidc.AuthURL)
	assert.EqualValues(t, "http://dummy.com", res.Oidc.TokenURL)
	assert.EqualValues(t, "http://dummy.com", res.Oidc.UserDataURL)
	require.NotNil(t, res.Oidc.AttributeMapping)
	assert.EqualValues(t, "myGivenName", res.Oidc.AttributeMapping.GivenName)

	require.Equal(t, ssoID, res.SSOID)
}

func TestLoadSettingsError(t *testing.T) {
	tenantID := "abc"
	mgmt := newTestMgmt(nil, helpers.DoBadRequest(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		params := helpers.ReadParams(r)
		require.Equal(t, tenantID, params["tenantId"])
	}))
	res, err := mgmt.SSO().LoadSettings(context.Background(), tenantID, "")
	require.Error(t, err)
	assert.Nil(t, res)
}

func TestLoadAllSettingsSuccess(t *testing.T) {
	tenantID := "abc"
	ssoID := "somessoid"
	response := map[string]any{
		"SSOSettings": []map[string]any{{
			"tenant": map[string]any{
				"id":       tenantID,
				"name":     "T1",
				"authType": "saml",
				"domains":  []string{"lulu"},
			},
			"saml": map[string]any{
				"tenantID":       tenantID,
				"idpEntityID":    "idpEntityID",
				"idpSSOURL":      "idpSSOURL",
				"idpCertificate": "idpCertificate",
				"idpMetadataURL": "idpMetadataURL",
				"spEntityId":     "spEntityId",
				"spACSUrl":       "spACSUrl",
				"spCertificate":  "spCertificate",
				"attributeMapping": map[string]string{
					"name":        "name",
					"email":       "email",
					"username":    "username",
					"phoneNumber": "phoneNumber",
					"group":       "group",
				},
				"groupsMapping": []map[string]any{
					{
						"role": map[string]string{
							"id":   "role.id",
							"name": "role.name",
						},
						"groups": []string{"group1"},
					},
				},
				"redirectURL": "redirectURL",
				"fgaMappings": map[string]any{
					"group1": map[string]any{
						"relations": []map[string]any{
							{
								"resource":           "res1",
								"relationDefinition": "rd1",
								"namespace":          "ns1",
							},
						},
					},
				},
				"configFGATenantIDResourcePrefix": "prefix_value_",
				"configFGATenantIDResourceSuffix": "_suffix_value",
			},
			"oidc": map[string]any{
				"name":        "myName",
				"clientId":    "abcdef",
				"authUrl":     "http://dummy.com",
				"tokenUrl":    "http://dummy.com",
				"userDataUrl": "http://dummy.com",
				"userAttrMapping": map[string]any{
					"givenName": "myGivenName",
				},
			},
			"ssoId": ssoID,
		}},
	}
	mgmt := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		params := helpers.ReadParams(r)
		require.Equal(t, tenantID, params["tenantId"])
	}, response))
	resAll, err := mgmt.SSO().LoadAllSettings(context.Background(), tenantID)
	require.NoError(t, err)
	require.Len(t, resAll, 1)
	res := resAll[0]
	require.NotNil(t, res.Tenant)
	assert.EqualValues(t, tenantID, res.Tenant.ID)
	assert.EqualValues(t, []string{"lulu"}, res.Tenant.Domains)

	require.NotNil(t, res.Saml)
	assert.EqualValues(t, "idpEntityID", res.Saml.IdpEntityID)
	assert.EqualValues(t, "idpSSOURL", res.Saml.IdpSSOURL)
	assert.EqualValues(t, "idpCertificate", res.Saml.IdpCertificate)
	assert.EqualValues(t, "idpMetadataURL", res.Saml.IdpMetadataURL)
	assert.EqualValues(t, "spEntityId", res.Saml.SpEntityID)
	assert.EqualValues(t, "spACSUrl", res.Saml.SpACSUrl)
	assert.EqualValues(t, "spCertificate", res.Saml.SpCertificate)
	assert.EqualValues(t, "email", res.Saml.AttributeMapping.Email)
	assert.EqualValues(t, "group", res.Saml.AttributeMapping.Group)
	assert.EqualValues(t, "name", res.Saml.AttributeMapping.Name)
	assert.EqualValues(t, "phoneNumber", res.Saml.AttributeMapping.PhoneNumber)
	require.Len(t, res.Saml.GroupsMapping, 1)
	assert.EqualValues(t, []string{"group1"}, res.Saml.GroupsMapping[0].Groups)
	assert.EqualValues(t, "role.id", res.Saml.GroupsMapping[0].Role.ID)
	assert.EqualValues(t, "role.name", res.Saml.GroupsMapping[0].Role.Name)
	assert.EqualValues(t, "redirectURL", res.Saml.RedirectURL)
	assert.EqualValues(t, 1, len(res.Saml.FgaMappings))
	assert.EqualValues(t, 1, len(res.Saml.FgaMappings["group1"].Relations))
	assert.EqualValues(t, "res1", res.Saml.FgaMappings["group1"].Relations[0].Resource)
	assert.EqualValues(t, "rd1", res.Saml.FgaMappings["group1"].Relations[0].RelationDefinition)
	assert.EqualValues(t, "ns1", res.Saml.FgaMappings["group1"].Relations[0].Namespace)
	assert.EqualValues(t, "prefix_value_", res.Saml.ConfigFGATenantIDResourcePrefix)
	assert.EqualValues(t, "_suffix_value", res.Saml.ConfigFGATenantIDResourceSuffix)

	require.NotNil(t, res.Oidc)
	assert.EqualValues(t, "myName", res.Oidc.Name)
	assert.EqualValues(t, "abcdef", res.Oidc.ClientID)
	assert.EqualValues(t, "http://dummy.com", res.Oidc.AuthURL)
	assert.EqualValues(t, "http://dummy.com", res.Oidc.TokenURL)
	assert.EqualValues(t, "http://dummy.com", res.Oidc.UserDataURL)
	require.NotNil(t, res.Oidc.AttributeMapping)
	assert.EqualValues(t, "myGivenName", res.Oidc.AttributeMapping.GivenName)
	require.Equal(t, ssoID, res.SSOID)
}

func TestLoadAllSettingsError(t *testing.T) {
	tenantID := "abc"
	mgmt := newTestMgmt(nil, helpers.DoBadRequest(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		params := helpers.ReadParams(r)
		require.Equal(t, tenantID, params["tenantId"])
	}))
	resAll, err := mgmt.SSO().LoadAllSettings(context.Background(), tenantID)
	require.Error(t, err)
	require.Nil(t, resAll)
}

func TestLoadAllSettingsErrorMissingTenantID(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoBadRequest(func(_ *http.Request) {}))
	res, err := mgmt.SSO().LoadAllSettings(context.Background(), "")
	require.ErrorIs(t, err, utils.NewInvalidArgumentError("tenantID"))
	assert.Nil(t, res)
}

func TestLoadSettingsErrorMissingTenantID(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoBadRequest(func(_ *http.Request) {}))
	res, err := mgmt.SSO().LoadSettings(context.Background(), "", "")
	require.ErrorIs(t, err, utils.NewInvalidArgumentError("tenantID"))
	assert.Nil(t, res)
}

func TestSSOConfigureSAMLSettingsSuccess(t *testing.T) {
	settings := &descope.SSOSAMLSettings{
		IdpURL:      "http://idpURL",
		IdpEntityID: "entity",
		IdpCert:     "mycert",
		AttributeMapping: &descope.AttributeMapping{
			GivenName: "myGivenName",
			CustomAttributes: map[string]string{
				"attr1": "val1",
			},
		},
		RoleMappings: []*descope.RoleMapping{
			{
				Groups: []string{"grp1", "grp2"},
				Role:   "role1",
			},
		},
		SpACSUrl:        "https://spacsurl.com",
		SpEntityID:      "spentityid",
		DefaultSSORoles: []string{"defrole1", "defrole2"},
		GroupsPriority:  []string{"group1"},
		FgaMappings: map[string]*descope.FGAGroupMapping{
			"group1": {
				Relations: []*descope.FGAGroupMappingRelation{
					{
						Resource:           "res1",
						RelationDefinition: "rd1",
						Namespace:          "ns1",
					},
					{
						Resource:           "res2",
						RelationDefinition: "rd2",
						Namespace:          "ns2",
					},
				},
			},
			"group2": {
				Relations: []*descope.FGAGroupMappingRelation{
					{
						Resource:           "res3",
						RelationDefinition: "rd3",
						Namespace:          "ns3",
					},
				},
			},
		},
	}
	mgmt := newTestMgmt(nil, helpers.DoOk(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		require.Equal(t, "abc", req["tenantId"])
		require.Empty(t, req["ssoId"])
		require.Equal(t, "https://redirect", req["redirectUrl"])

		domains := req["domains"].([]any)
		require.Len(t, domains, 1)
		require.Equal(t, "domain.com", domains[0])

		settings, found := req["settings"]
		require.True(t, found)
		sett, ok := settings.(map[string]any)
		require.True(t, ok)
		require.Equal(t, "http://idpURL", sett["idpUrl"])
		require.Equal(t, "mycert", sett["idpCert"])
		require.Equal(t, "entity", sett["entityId"])
		require.Equal(t, []any{"defrole1", "defrole2"}, sett["defaultSSORoles"])
		require.Equal(t, []any{"group1"}, sett["groupsPriority"])

		require.Equal(t, "https://spacsurl.com", sett["spACSUrl"])
		require.Equal(t, "spentityid", sett["spEntityId"])
		require.Equal(t, false, sett["disableSignRequest"])

		userAttrMappingMap, found := sett["attributeMapping"]
		require.True(t, found)
		userAttrMapping, ok := userAttrMappingMap.(map[string]any)
		require.True(t, ok)
		require.Equal(t, "myGivenName", userAttrMapping["givenName"])

		roleMappingMap, found := sett["roleMappings"]
		require.True(t, found)
		roleMappingInt, ok := roleMappingMap.([]any)
		require.True(t, ok)
		require.Len(t, roleMappingInt, 1)
		mappingMap, ok := roleMappingInt[0].(map[string]any)
		require.True(t, ok)
		require.Equal(t, []any{"grp1", "grp2"}, mappingMap["groups"])
		require.Equal(t, "role1", mappingMap["roleName"])

		fgaMappings, found := sett["fgaMappings"]
		require.True(t, found)
		fgaMappingsMap, ok := fgaMappings.(map[string]any)
		require.True(t, ok)
		require.Equal(t, 2, len(fgaMappingsMap))
		// Assert group1 mappings
		group1Map, ok := fgaMappingsMap["group1"].(map[string]any)
		require.True(t, ok)
		group1Relations, ok := group1Map["relations"].([]any)
		require.True(t, ok)
		require.Len(t, group1Relations, 2)
		relation1 := group1Relations[0].(map[string]any)
		require.Equal(t, "res1", relation1["resource"])
		require.Equal(t, "rd1", relation1["relationDefinition"])
		require.Equal(t, "ns1", relation1["namespace"])
		relation2 := group1Relations[1].(map[string]any)
		require.Equal(t, "res2", relation2["resource"])
		require.Equal(t, "rd2", relation2["relationDefinition"])
		require.Equal(t, "ns2", relation2["namespace"])
		// Assert group2 mappings
		group2Map, ok := fgaMappingsMap["group2"].(map[string]any)
		require.True(t, ok)
		group2Relations, ok := group2Map["relations"].([]any)
		require.True(t, ok)
		require.Len(t, group2Relations, 1)
		relation3 := group2Relations[0].(map[string]any)
		require.Equal(t, "res3", relation3["resource"])
		require.Equal(t, "rd3", relation3["relationDefinition"])
		require.Equal(t, "ns3", relation3["namespace"])
	}))
	err := mgmt.SSO().ConfigureSAMLSettings(context.Background(), "abc", settings, "https://redirect", []string{"domain.com"}, "")
	require.NoError(t, err)
}

func TestSSOConfigureSAMLSettingsDisableSignRequest(t *testing.T) {
	// The settings object is a full replacement server side, so the flag is always sent - both to opt out
	// of signing and to opt back in.
	for _, disableSignRequest := range []bool{true, false} {
		settings := &descope.SSOSAMLSettings{
			IdpURL:             "http://idpURL",
			IdpEntityID:        "entity",
			IdpCert:            "mycert",
			DisableSignRequest: disableSignRequest,
		}
		mgmt := newTestMgmt(nil, helpers.DoOk(func(r *http.Request) {
			req := map[string]any{}
			require.NoError(t, helpers.ReadBody(r, &req))
			sett, ok := req["settings"].(map[string]any)
			require.True(t, ok)
			require.Equal(t, disableSignRequest, sett["disableSignRequest"])
		}))
		require.NoError(t, mgmt.SSO().ConfigureSAMLSettings(context.Background(), "abc", settings, "", nil, ""))

		metadataSettings := &descope.SSOSAMLSettingsByMetadata{
			IdpMetadataURL:     "http://idpMetadataURL",
			DisableSignRequest: disableSignRequest,
		}
		mgmt = newTestMgmt(nil, helpers.DoOk(func(r *http.Request) {
			req := map[string]any{}
			require.NoError(t, helpers.ReadBody(r, &req))
			sett, ok := req["settings"].(map[string]any)
			require.True(t, ok)
			require.Equal(t, disableSignRequest, sett["disableSignRequest"])
		}))
		require.NoError(t, mgmt.SSO().ConfigureSAMLSettingsByMetadata(context.Background(), "abc", metadataSettings, "", nil, ""))
	}
}

func TestSSOConfigureSAMLSettingsWithSSOIDSuccess(t *testing.T) {
	ssoID := "somessoid"
	settings := &descope.SSOSAMLSettings{
		IdpURL:      "http://idpURL",
		IdpEntityID: "entity",
		IdpCert:     "mycert",
		AttributeMapping: &descope.AttributeMapping{
			GivenName: "myGivenName",
			CustomAttributes: map[string]string{
				"attr1": "val1",
			},
		},
		RoleMappings: []*descope.RoleMapping{
			{
				Groups: []string{"grp1", "grp2"},
				Role:   "role1",
			},
		},
		SpACSUrl:   "https://spacsurl.com",
		SpEntityID: "spentityid",
	}
	mgmt := newTestMgmt(nil, helpers.DoOk(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		require.Equal(t, "abc", req["tenantId"])
		require.Equal(t, ssoID, req["ssoId"])
		require.Equal(t, "https://redirect", req["redirectUrl"])

		domains := req["domains"].([]any)
		require.Len(t, domains, 1)
		require.Equal(t, "domain.com", domains[0])

		settings, found := req["settings"]
		require.True(t, found)
		sett, ok := settings.(map[string]any)
		require.True(t, ok)
		require.Equal(t, "http://idpURL", sett["idpUrl"])
		require.Equal(t, "mycert", sett["idpCert"])
		require.Equal(t, "entity", sett["entityId"])

		require.Equal(t, "https://spacsurl.com", sett["spACSUrl"])
		require.Equal(t, "spentityid", sett["spEntityId"])

		userAttrMappingMap, found := sett["attributeMapping"]
		require.True(t, found)
		userAttrMapping, ok := userAttrMappingMap.(map[string]any)
		require.True(t, ok)
		require.Equal(t, "myGivenName", userAttrMapping["givenName"])

		roleMappingMap, found := sett["roleMappings"]
		require.True(t, found)
		roleMappingInt, ok := roleMappingMap.([]any)
		require.True(t, ok)
		require.Len(t, roleMappingInt, 1)
		mappingMap, ok := roleMappingInt[0].(map[string]any)
		require.True(t, ok)
		require.Equal(t, []any{"grp1", "grp2"}, mappingMap["groups"])
		require.Equal(t, "role1", mappingMap["roleName"])

		_, found = sett["fgaMappings"]
		require.False(t, found)
	}))
	err := mgmt.SSO().ConfigureSAMLSettings(context.Background(), "abc", settings, "https://redirect", []string{"domain.com"}, ssoID)
	require.NoError(t, err)
}

func TestSSOConfigureIgnoreDomainVerification(t *testing.T) {
	for _, ignore := range []bool{true, false} {
		assertBody := func(r *http.Request) {
			req := map[string]any{}
			require.NoError(t, helpers.ReadBody(r, &req))
			if ignore {
				require.Equal(t, true, req["ignoreDomainVerification"])
			} else {
				require.NotContains(t, req, "ignoreDomainVerification")
			}
			settings, ok := req["settings"].(map[string]any)
			require.True(t, ok)
			require.NotContains(t, settings, "ignoreDomainVerification")
			require.NotContains(t, settings, "IgnoreDomainVerification")
		}
		mgmt := newTestMgmt(nil, helpers.DoOk(assertBody))
		err := mgmt.SSO().ConfigureSAMLSettings(context.Background(), "tenant", &descope.SSOSAMLSettings{IdpURL: "url", IdpCert: "cert", IdpEntityID: "entity", IgnoreDomainVerification: ignore}, "", []string{"example.com"}, "")
		require.NoError(t, err)
		err = mgmt.SSO().ConfigureSAMLSettingsByMetadata(context.Background(), "tenant", &descope.SSOSAMLSettingsByMetadata{IdpMetadataURL: "url", IgnoreDomainVerification: ignore}, "", []string{"example.com"}, "")
		require.NoError(t, err)
		err = mgmt.SSO().ConfigureOIDCSettings(context.Background(), "tenant", &descope.SSOOIDCSettings{Name: "oidc", IgnoreDomainVerification: ignore}, []string{"example.com"}, "")
		require.NoError(t, err)
	}
}

func TestSSOConfigureSAMLSettingsError(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoOk(nil))
	err := mgmt.SSO().ConfigureSAMLSettings(context.Background(), "", nil, "", []string{}, "")
	require.Error(t, err)
	err = mgmt.SSO().ConfigureSAMLSettings(context.Background(), "abc", nil, "", []string{}, "")
	require.Error(t, err)

	settings := &descope.SSOSAMLSettings{}
	err = mgmt.SSO().ConfigureSAMLSettings(context.Background(), "abc", settings, "", []string{}, "")
	require.Error(t, err)

	settings.IdpURL = "http://idpURL"
	err = mgmt.SSO().ConfigureSAMLSettings(context.Background(), "abc", settings, "", []string{}, "")
	require.Error(t, err)

	settings.IdpCert = "mycert"
	err = mgmt.SSO().ConfigureSAMLSettings(context.Background(), "abc", settings, "", []string{}, "")
	require.Error(t, err)
}

func TestSSOConfigureSAMLSettingsByMetadataSuccess(t *testing.T) {
	settings := &descope.SSOSAMLSettingsByMetadata{
		IdpMetadataURL: "http://idpURL",
		IdpEntityID:    "https://idp.example.com/entity",
		AttributeMapping: &descope.AttributeMapping{
			GivenName: "myGivenName",
			CustomAttributes: map[string]string{
				"attr1": "val1",
			},
		},
		RoleMappings: []*descope.RoleMapping{
			{
				Groups: []string{"grp1", "grp2"},
				Role:   "role1",
			},
		},
		SpACSUrl:        "https://spacsurl.com",
		SpEntityID:      "spentityid",
		DefaultSSORoles: []string{"defrole1", "defrole2"},
		GroupsPriority:  []string{"group1"},
		FgaMappings: map[string]*descope.FGAGroupMapping{
			"group1": {
				Relations: []*descope.FGAGroupMappingRelation{
					{
						Resource:           "res1",
						RelationDefinition: "rd1",
						Namespace:          "ns1",
					},
				},
			},
		},
	}
	mgmt := newTestMgmt(nil, helpers.DoOk(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		require.Equal(t, "abc", req["tenantId"])
		require.Empty(t, req["ssoId"])
		require.Equal(t, "https://redirect", req["redirectUrl"])

		domains := req["domains"].([]any)
		require.Len(t, domains, 1)
		require.Equal(t, "domain.com", domains[0])

		settings, found := req["settings"]
		require.True(t, found)
		sett, ok := settings.(map[string]any)
		require.True(t, ok)
		require.Equal(t, "http://idpURL", sett["idpMetadataUrl"])
		require.Equal(t, "https://idp.example.com/entity", sett["entityId"])

		require.Equal(t, "https://spacsurl.com", sett["spACSUrl"])
		require.Equal(t, "spentityid", sett["spEntityId"])
		require.Equal(t, []any{"defrole1", "defrole2"}, sett["defaultSSORoles"])
		require.Equal(t, []any{"group1"}, sett["groupsPriority"])

		userAttrMappingMap, found := sett["attributeMapping"]
		require.True(t, found)
		userAttrMapping, ok := userAttrMappingMap.(map[string]any)
		require.True(t, ok)
		require.Equal(t, "myGivenName", userAttrMapping["givenName"])

		roleMappingMap, found := sett["roleMappings"]
		require.True(t, found)
		roleMappingInt, ok := roleMappingMap.([]any)
		require.True(t, ok)
		require.Len(t, roleMappingInt, 1)
		mappingMap, ok := roleMappingInt[0].(map[string]any)
		require.True(t, ok)
		require.Equal(t, []any{"grp1", "grp2"}, mappingMap["groups"])
		require.Equal(t, "role1", mappingMap["roleName"])

		fgaMappings, found := sett["fgaMappings"]
		require.True(t, found)
		fgaMappingsMap, ok := fgaMappings.(map[string]any)
		require.True(t, ok)
		require.Equal(t, 1, len(fgaMappingsMap))
		group1Map, ok := fgaMappingsMap["group1"].(map[string]any)
		require.True(t, ok)
		group1Relations, ok := group1Map["relations"].([]any)
		require.True(t, ok)
		require.Len(t, group1Relations, 1)
		relation1 := group1Relations[0].(map[string]any)
		require.Equal(t, "res1", relation1["resource"])
		require.Equal(t, "rd1", relation1["relationDefinition"])
		require.Equal(t, "ns1", relation1["namespace"])
	}))
	err := mgmt.SSO().ConfigureSAMLSettingsByMetadata(context.Background(), "abc", settings, "https://redirect", []string{"domain.com"}, "")
	require.NoError(t, err)
}

func TestSSOConfigureSAMLSettingsByMetadataWithSSOIDSuccess(t *testing.T) {
	ssoID := "somessoid"
	settings := &descope.SSOSAMLSettingsByMetadata{
		IdpMetadataURL: "http://idpURL",
		AttributeMapping: &descope.AttributeMapping{
			GivenName: "myGivenName",
			CustomAttributes: map[string]string{
				"attr1": "val1",
			},
		},
		RoleMappings: []*descope.RoleMapping{
			{
				Groups: []string{"grp1", "grp2"},
				Role:   "role1",
			},
		},
		SpACSUrl:   "https://spacsurl.com",
		SpEntityID: "spentityid",
	}
	mgmt := newTestMgmt(nil, helpers.DoOk(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		require.Equal(t, "abc", req["tenantId"])
		require.Equal(t, ssoID, req["ssoId"])
		require.Equal(t, "https://redirect", req["redirectUrl"])

		domains := req["domains"].([]any)
		require.Len(t, domains, 1)
		require.Equal(t, "domain.com", domains[0])

		settings, found := req["settings"]
		require.True(t, found)
		sett, ok := settings.(map[string]any)
		require.True(t, ok)
		require.Equal(t, "http://idpURL", sett["idpMetadataUrl"])

		require.Equal(t, "https://spacsurl.com", sett["spACSUrl"])
		require.Equal(t, "spentityid", sett["spEntityId"])

		userAttrMappingMap, found := sett["attributeMapping"]
		require.True(t, found)
		userAttrMapping, ok := userAttrMappingMap.(map[string]any)
		require.True(t, ok)
		require.Equal(t, "myGivenName", userAttrMapping["givenName"])

		roleMappingMap, found := sett["roleMappings"]
		require.True(t, found)
		roleMappingInt, ok := roleMappingMap.([]any)
		require.True(t, ok)
		require.Len(t, roleMappingInt, 1)
		mappingMap, ok := roleMappingInt[0].(map[string]any)
		require.True(t, ok)
		require.Equal(t, []any{"grp1", "grp2"}, mappingMap["groups"])
		require.Equal(t, "role1", mappingMap["roleName"])

		_, found = sett["fgaMappings"]
		require.False(t, found)
	}))
	err := mgmt.SSO().ConfigureSAMLSettingsByMetadata(context.Background(), "abc", settings, "https://redirect", []string{"domain.com"}, ssoID)
	require.NoError(t, err)
}

func TestSSOConfigureSAMLSettingsByMetadataError(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoOk(nil))
	err := mgmt.SSO().ConfigureSAMLSettingsByMetadata(context.Background(), "", nil, "https://redirect", []string{"domain.com"}, "")
	require.Error(t, err)

	err = mgmt.SSO().ConfigureSAMLSettingsByMetadata(context.Background(), "abc", nil, "https://redirect", []string{"domain.com"}, "")
	require.Error(t, err)

	settings := &descope.SSOSAMLSettingsByMetadata{}
	err = mgmt.SSO().ConfigureSAMLSettingsByMetadata(context.Background(), "abc", settings, "https://redirect", []string{"domain.com"}, "")
	require.Error(t, err)
}

func TestSSOConfigureOIDCSettingsSuccess(t *testing.T) {
	oidcSettings := &descope.SSOOIDCSettings{
		Name:        "name",
		ClientID:    "clientId",
		AuthURL:     "http://dummy.com",
		TokenURL:    "http://dummy.com",
		UserDataURL: "http://dummy.com",
		RedirectURL: "https://redirect",
		AttributeMapping: &descope.OIDCAttributeMapping{
			GivenName: "myGivenName",
		},
		GroupsMapping: []*descope.GroupsMapping{
			{
				Role: &descope.RoleItem{
					ID:   "role.id",
					Name: "role.name",
				},
				Groups: []string{"grp1", "grp2"},
			},
		},
		DefaultSSORoles: []string{"defrole1", "defrole2"},
		GroupsPriority:  []string{"group1"},
		FgaMappings: map[string]*descope.FGAGroupMapping{
			"aa": {
				Relations: []*descope.FGAGroupMappingRelation{},
			},
		},
	}
	mgmt := newTestMgmt(nil, helpers.DoOk(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		require.Equal(t, "abc", req["tenantId"])
		require.Empty(t, req["ssoId"])

		domains := req["domains"].([]any)
		require.Len(t, domains, 1)
		require.Equal(t, "domain.com", domains[0])

		settings, found := req["settings"]
		require.True(t, found)
		sett, ok := settings.(map[string]any)
		require.True(t, ok)
		require.Equal(t, "name", sett["name"])
		require.Equal(t, "clientId", sett["clientId"])
		require.Equal(t, "http://dummy.com", sett["authUrl"])
		require.Equal(t, "http://dummy.com", sett["tokenUrl"])
		require.Equal(t, "http://dummy.com", sett["userDataUrl"])
		require.Equal(t, "https://redirect", sett["redirectUrl"])

		userAttrMappingInt, found := sett["userAttrMapping"]
		require.True(t, found)
		userAttrMapping, _ := userAttrMappingInt.(map[string]any)
		require.Equal(t, "myGivenName", userAttrMapping["givenName"])
		require.Equal(t, []any{"defrole1", "defrole2"}, sett["defaultSSORoles"])
		require.Equal(t, []any{"group1"}, sett["groupsPriority"])
		require.Equal(t, []any{map[string]any{"groups": []any{"grp1", "grp2"}, "role": map[string]any{"id": "role.id", "name": "role.name"}}}, sett["groupsMapping"])
		require.Equal(t, map[string]any(map[string]any{"aa": map[string]any{}}), sett["fgaMappings"])
	}))
	err := mgmt.SSO().ConfigureOIDCSettings(context.Background(), "abc", oidcSettings, []string{"domain.com"}, "")
	require.NoError(t, err)
}

func TestSSOConfigureOIDCSettingsWithSSOIDSuccess(t *testing.T) {
	ssoID := "somessoid"
	oidcSettings := &descope.SSOOIDCSettings{
		Name:        "name",
		ClientID:    "clientId",
		AuthURL:     "http://dummy.com",
		TokenURL:    "http://dummy.com",
		UserDataURL: "http://dummy.com",
		RedirectURL: "https://redirect",
		AttributeMapping: &descope.OIDCAttributeMapping{
			GivenName: "myGivenName",
		},
	}
	mgmt := newTestMgmt(nil, helpers.DoOk(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		require.Equal(t, "abc", req["tenantId"])
		require.Equal(t, ssoID, req["ssoId"])

		domains := req["domains"].([]any)
		require.Len(t, domains, 1)
		require.Equal(t, "domain.com", domains[0])

		settings, found := req["settings"]
		require.True(t, found)
		sett, ok := settings.(map[string]any)
		require.True(t, ok)
		require.Equal(t, "name", sett["name"])
		require.Equal(t, "clientId", sett["clientId"])
		require.Equal(t, "http://dummy.com", sett["authUrl"])
		require.Equal(t, "http://dummy.com", sett["tokenUrl"])
		require.Equal(t, "http://dummy.com", sett["userDataUrl"])
		require.Equal(t, "https://redirect", sett["redirectUrl"])

		userAttrMappingInt, found := sett["userAttrMapping"]
		require.True(t, found)
		userAttrMapping, _ := userAttrMappingInt.(map[string]any)
		require.Equal(t, "myGivenName", userAttrMapping["givenName"])
	}))
	err := mgmt.SSO().ConfigureOIDCSettings(context.Background(), "abc", oidcSettings, []string{"domain.com"}, ssoID)
	require.NoError(t, err)
}

func TestSSOConfigureSAMLSettingsWithConfigFGAMappingResourceIDSuccess(t *testing.T) {
	settings := &descope.SSOSAMLSettings{
		IdpURL:      "http://idpURL",
		IdpEntityID: "entity",
		IdpCert:     "mycert",
		AttributeMapping: &descope.AttributeMapping{
			GivenName: "myGivenName",
		},
		ConfigFGATenantIDResourcePrefix: "prefix_",
		ConfigFGATenantIDResourceSuffix: "_suffix",
	}
	mgmt := newTestMgmt(nil, helpers.DoOk(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		require.Equal(t, "abc", req["tenantId"])
		require.Equal(t, "https://redirect", req["redirectUrl"])

		settings, found := req["settings"]
		require.True(t, found)
		sett, ok := settings.(map[string]any)
		require.True(t, ok)
		require.Equal(t, "http://idpURL", sett["idpUrl"])
		require.Equal(t, "mycert", sett["idpCert"])
		require.Equal(t, "entity", sett["entityId"])

		configFGATenantIDResourcePrefix, found := sett["configFGATenantIDResourcePrefix"]
		require.True(t, found)
		require.Equal(t, "prefix_", configFGATenantIDResourcePrefix)
		configFGATenantIDResourceSuffix, found := sett["configFGATenantIDResourceSuffix"]
		require.True(t, found)
		require.Equal(t, "_suffix", configFGATenantIDResourceSuffix)
	}))
	err := mgmt.SSO().ConfigureSAMLSettings(context.Background(), "abc", settings, "https://redirect", []string{"domain.com"}, "")
	require.NoError(t, err)
}

func TestSSOConfigureSAMLSettingsByMetadataWithConfigFGAMappingResourceIDSuccess(t *testing.T) {
	settings := &descope.SSOSAMLSettingsByMetadata{
		IdpMetadataURL: "http://idpURL",
		AttributeMapping: &descope.AttributeMapping{
			GivenName: "myGivenName",
		},
		ConfigFGATenantIDResourcePrefix: "tenant_",
		ConfigFGATenantIDResourceSuffix: "_prod",
	}
	mgmt := newTestMgmt(nil, helpers.DoOk(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		require.Equal(t, "abc", req["tenantId"])
		require.Equal(t, "https://redirect", req["redirectUrl"])

		settings, found := req["settings"]
		require.True(t, found)
		sett, ok := settings.(map[string]any)
		require.True(t, ok)
		require.Equal(t, "http://idpURL", sett["idpMetadataUrl"])

		configFGATenantIDResourcePrefix, found := sett["configFGATenantIDResourcePrefix"]
		require.True(t, found)
		require.Equal(t, "tenant_", configFGATenantIDResourcePrefix)
		configFGATenantIDResourceSuffix, found := sett["configFGATenantIDResourceSuffix"]
		require.True(t, found)
		require.Equal(t, "_prod", configFGATenantIDResourceSuffix)
	}))
	err := mgmt.SSO().ConfigureSAMLSettingsByMetadata(context.Background(), "abc", settings, "https://redirect", []string{"domain.com"}, "")
	require.NoError(t, err)
}

func TestSSOConfigureOIDCSettingsError(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoOk(nil))
	err := mgmt.SSO().ConfigureOIDCSettings(context.Background(), "", nil, []string{}, "")
	require.Error(t, err)
	err = mgmt.SSO().ConfigureOIDCSettings(context.Background(), "abc", nil, []string{}, "")
	require.Error(t, err)
}

func TestRecalculateSSOMappingsSuccess(t *testing.T) {
	response := map[string]any{}
	mgmt := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		tenantID, found := req["tenantId"]
		require.True(t, found)
		require.Equal(t, "tenant123", tenantID)
		ssoID, found := req["ssoId"]
		require.True(t, found)
		require.Equal(t, "sso456", ssoID)
	}, response))

	err := mgmt.SSO().RecalculateSSOMappings(context.Background(), "tenant123", "sso456")
	require.NoError(t, err)
}

func TestRecalculateSSOMappingsWithoutSSOID(t *testing.T) {
	response := map[string]any{}
	mgmt := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		tenantID, found := req["tenantId"]
		require.True(t, found)
		require.Equal(t, "tenant123", tenantID)
		_, found = req["ssoId"]
		require.False(t, found) // ssoId should not be present
	}, response))

	err := mgmt.SSO().RecalculateSSOMappings(context.Background(), "tenant123", "")
	require.NoError(t, err)
}

func TestRecalculateSSOMappingsError(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoOk(nil))

	// Test with empty tenant ID
	err := mgmt.SSO().RecalculateSSOMappings(context.Background(), "", "")
	require.Error(t, err)
	require.Contains(t, err.Error(), "tenantID")
}

func TestSSOConfigureXAASettingsSuccess(t *testing.T) {
	settings := &descope.SSOXAASettings{
		Enabled: true,
		Settings: &descope.XAAJWTBearerSettings{
			Issuers: map[string]*descope.XAAIssuerSettings{
				"https://issuer.example.com": {
					JWKsURI:             "https://issuer.example.com/jwks",
					SignAlgorithm:       "RS256",
					UserInfoURI:         "https://issuer.example.com/userinfo",
					ExternalIDFieldName: "sub",
					JITDisabled:         true,
					AttributeMapping: &descope.AttributeMapping{
						GivenName: "myGivenName",
						Group:     "groups",
					},
				},
			},
			JWTBearerGrantTypeAudienceToUse: "clientId",
		},
		RoleMappings: []*descope.RoleMapping{
			{
				Groups: []string{"grp1", "grp2"},
				Role:   "role1",
			},
		},
		DefaultSSORoles:      []string{"defrole1", "defrole2"},
		GroupsPriority:       []string{"group1"},
		GroupPriorityEnabled: true,
		AllowOverrideRoles:   true,
		ProviderID:           "prov1",
		FgaMappings: map[string]*descope.FGAGroupMapping{
			"group1": {
				Relations: []*descope.FGAGroupMappingRelation{
					{
						Resource:           "res1",
						RelationDefinition: "rd1",
						Namespace:          "ns1",
					},
				},
			},
		},
	}
	mgmt := newTestMgmt(nil, helpers.DoOk(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		require.Equal(t, "/v1/mgmt/sso/xaa/settings", r.URL.Path)
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		require.Equal(t, "abc", req["tenantId"])
		require.Empty(t, req["ssoId"])
		require.Equal(t, true, req["enabled"])
		require.Equal(t, true, req["groupPriorityEnabled"])
		require.Equal(t, true, req["allowOverrideRoles"])
		require.Equal(t, "prov1", req["providerID"])
		require.Equal(t, []any{"defrole1", "defrole2"}, req["defaultSSORoles"])
		require.Equal(t, []any{"group1"}, req["groupsPriority"])

		settings, ok := req["settings"].(map[string]any)
		require.True(t, ok)
		issuers, ok := settings["issuers"].(map[string]any)
		require.True(t, ok)
		issuer, ok := issuers["https://issuer.example.com"].(map[string]any)
		require.True(t, ok)
		require.Equal(t, "https://issuer.example.com/jwks", issuer["jwksUri"])
		require.Equal(t, "RS256", issuer["signAlgorithm"])
		require.Equal(t, true, issuer["jitDisabled"])
		attrMapping, ok := issuer["attributeMapping"].(map[string]any)
		require.True(t, ok)
		require.Equal(t, "myGivenName", attrMapping["givenName"])
		require.Equal(t, "groups", attrMapping["group"])
		require.Equal(t, "clientId", settings["jwtBearerGrantTypeAudienceToUse"])

		roleMappings, ok := req["roleMappings"].([]any)
		require.True(t, ok)
		require.Len(t, roleMappings, 1)
		mapping, ok := roleMappings[0].(map[string]any)
		require.True(t, ok)
		require.Equal(t, []any{"grp1", "grp2"}, mapping["groups"])
		require.Equal(t, "role1", mapping["roleName"])

		fgaMappings, ok := req["fgaMappings"].(map[string]any)
		require.True(t, ok)
		group1, ok := fgaMappings["group1"].(map[string]any)
		require.True(t, ok)
		relations, ok := group1["relations"].([]any)
		require.True(t, ok)
		require.Len(t, relations, 1)
		relation := relations[0].(map[string]any)
		require.Equal(t, "res1", relation["resource"])
		require.Equal(t, "rd1", relation["relationDefinition"])
		require.Equal(t, "ns1", relation["namespace"])
	}))
	err := mgmt.SSO().ConfigureXAASettings(context.Background(), "abc", settings, "")
	require.NoError(t, err)
}

func TestSSOConfigureXAASettingsWithSSOIDSuccess(t *testing.T) {
	ssoID := "somessoid"
	settings := &descope.SSOXAASettings{
		Enabled: true,
		Settings: &descope.XAAJWTBearerSettings{
			Issuers: map[string]*descope.XAAIssuerSettings{
				"https://issuer.example.com": {JWKsURI: "https://issuer.example.com/jwks"},
			},
		},
	}
	mgmt := newTestMgmt(nil, helpers.DoOk(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		require.Equal(t, "abc", req["tenantId"])
		require.Equal(t, ssoID, req["ssoId"])
	}))
	err := mgmt.SSO().ConfigureXAASettings(context.Background(), "abc", settings, ssoID)
	require.NoError(t, err)
}

func TestSSOConfigureXAASettingsError(t *testing.T) {
	called := false
	mgmt := newTestMgmt(nil, helpers.DoOk(func(_ *http.Request) {
		called = true
	}))
	// Missing tenantID
	err := mgmt.SSO().ConfigureXAASettings(context.Background(), "", &descope.SSOXAASettings{}, "")
	require.Error(t, err)
	require.Contains(t, err.Error(), "tenantID")
	// Missing settings
	err = mgmt.SSO().ConfigureXAASettings(context.Background(), "abc", nil, "")
	require.Error(t, err)
	require.Contains(t, err.Error(), "settings")
	require.False(t, called)
}

func TestLoadXAASettingsSuccess(t *testing.T) {
	tenantID := "abc"
	ssoID := "somessoid"
	response := map[string]any{
		"ssoId":   ssoID,
		"enabled": true,
		"settings": map[string]any{
			"issuers": map[string]any{
				"https://issuer.example.com": map[string]any{
					"jwksUri":       "https://issuer.example.com/jwks",
					"signAlgorithm": "RS256",
					"jitDisabled":   true,
				},
			},
		},
		"groupsMapping": []map[string]any{
			{
				"role": map[string]string{
					"id":   "role.id",
					"name": "role.name",
				},
				"groups": []string{"group1"},
			},
		},
		"defaultSSORoles":      []string{"defrole1"},
		"groupsPriority":       []string{"group1"},
		"groupPriorityEnabled": true,
		"allowOverrideRoles":   true,
		"providerID":           "prov1",
		"audience":             "https://api.descope.com/v1/apps/P1",
	}
	mgmt := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		require.Equal(t, "/v1/mgmt/sso/xaa/settings", r.URL.Path)
		params := helpers.ReadParams(r)
		require.Equal(t, tenantID, params["tenantId"])
		require.Equal(t, ssoID, params["ssoId"])
	}, response))
	res, err := mgmt.SSO().LoadXAASettings(context.Background(), tenantID, ssoID)
	require.NoError(t, err)
	require.NotNil(t, res)
	assert.EqualValues(t, ssoID, res.SSOID)
	assert.True(t, res.Enabled)
	require.NotNil(t, res.Settings)
	issuer := res.Settings.Issuers["https://issuer.example.com"]
	require.NotNil(t, issuer)
	assert.EqualValues(t, "https://issuer.example.com/jwks", issuer.JWKsURI)
	assert.True(t, issuer.JITDisabled)
	require.Len(t, res.GroupsMapping, 1)
	assert.EqualValues(t, "role.id", res.GroupsMapping[0].Role.ID)
	assert.EqualValues(t, []string{"group1"}, res.GroupsMapping[0].Groups)
	assert.EqualValues(t, []string{"defrole1"}, res.DefaultSSORoles)
	assert.True(t, res.GroupPriorityEnabled)
	assert.True(t, res.AllowOverrideRoles)
	assert.EqualValues(t, "prov1", res.ProviderID)
	// Read-only, project-level: no tenant segment - the tenant travels in the aud_tenant claim.
	assert.EqualValues(t, "https://api.descope.com/v1/apps/P1", res.Audience)
}

func TestLoadXAASettingsErrorMissingTenantID(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoOk(nil))
	_, err := mgmt.SSO().LoadXAASettings(context.Background(), "", "")
	require.Error(t, err)
	require.Contains(t, err.Error(), "tenantID")
}

func TestLoadAllXAASettingsSuccess(t *testing.T) {
	tenantID := "abc"
	response := map[string]any{
		"XAASettings": []map[string]any{
			{
				"ssoId":   "sso1",
				"enabled": true,
			},
			{
				"ssoId":   "sso2",
				"enabled": false,
			},
		},
	}
	mgmt := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		require.Equal(t, "/v1/mgmt/sso/xaa/settings/all", r.URL.Path)
		params := helpers.ReadParams(r)
		require.Equal(t, tenantID, params["tenantId"])
	}, response))
	res, err := mgmt.SSO().LoadAllXAASettings(context.Background(), tenantID)
	require.NoError(t, err)
	require.Len(t, res, 2)
	assert.EqualValues(t, "sso1", res[0].SSOID)
	assert.True(t, res[0].Enabled)
	assert.EqualValues(t, "sso2", res[1].SSOID)
	assert.False(t, res[1].Enabled)
}

func TestLoadAllXAASettingsErrorMissingTenantID(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoOk(nil))
	_, err := mgmt.SSO().LoadAllXAASettings(context.Background(), "")
	require.Error(t, err)
	require.Contains(t, err.Error(), "tenantID")
}

func TestDeleteXAASettingsSuccess(t *testing.T) {
	tenantID := "abc"
	ssoID := "somessoid"
	mgmt := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		require.Equal(t, "/v1/mgmt/sso/xaa/settings", r.URL.Path)
		params := helpers.ReadParams(r)
		require.Equal(t, tenantID, params["tenantId"])
		require.Equal(t, ssoID, params["ssoId"])
	}, map[string]any{}))
	err := mgmt.SSO().DeleteXAASettings(context.Background(), tenantID, ssoID)
	require.NoError(t, err)
}

func TestDeleteXAASettingsErrorMissingTenantID(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoOk(nil))
	err := mgmt.SSO().DeleteXAASettings(context.Background(), "", "")
	require.Error(t, err)
	require.Contains(t, err.Error(), "tenantID")
}

func TestSSOConfigureDefaultFgaRelations(t *testing.T) {
	relation := &descope.FGAGroupMappingRelation{Resource: "r1", RelationDefinition: "admin", Namespace: "company"}
	configures := map[string]func(m *managementService, relations []*descope.FGAGroupMappingRelation) error{
		"saml": func(m *managementService, relations []*descope.FGAGroupMappingRelation) error {
			settings := authOnlySAMLSettings(nil)
			settings.DefaultFgaRelations = relations
			return m.SSO().ConfigureSAMLSettings(context.Background(), "abc", settings, "", nil, "somessoid")
		},
		"saml by metadata": func(m *managementService, relations []*descope.FGAGroupMappingRelation) error {
			return m.SSO().ConfigureSAMLSettingsByMetadata(context.Background(), "abc", &descope.SSOSAMLSettingsByMetadata{
				IdpMetadataURL:      "https://idp.example.com/metadata",
				DefaultFgaRelations: relations,
			}, "", nil, "somessoid")
		},
		"oidc": func(m *managementService, relations []*descope.FGAGroupMappingRelation) error {
			return m.SSO().ConfigureOIDCSettings(context.Background(), "abc", &descope.SSOOIDCSettings{
				Name:                "provider",
				ClientID:            "client-id",
				DefaultFgaRelations: relations,
			}, nil, "somessoid")
		},
		"xaa": func(m *managementService, relations []*descope.FGAGroupMappingRelation) error {
			return m.SSO().ConfigureXAASettings(context.Background(), "abc", &descope.SSOXAASettings{
				DefaultFgaRelations: relations,
			}, "somessoid")
		},
	}
	cases := map[string]struct {
		relations   []*descope.FGAGroupMappingRelation
		wantSent    bool
		wantReplace bool
	}{
		"empty clears":       {relations: []*descope.FGAGroupMappingRelation{}, wantReplace: true},
		"nil keeps":          {relations: nil},
		"non-empty replaces": {relations: []*descope.FGAGroupMappingRelation{relation}, wantSent: true},
	}
	for endpoint, configure := range configures {
		for name, tc := range cases {
			t.Run(endpoint+"/"+name, func(t *testing.T) {
				called := false
				mgmt := newTestMgmt(nil, helpers.DoOk(func(r *http.Request) {
					called = true
					req := map[string]any{}
					require.NoError(t, helpers.ReadBody(r, &req))
					target := req
					if endpoint != "xaa" {
						require.NotContains(t, req, "replaceDefaultFgaRelations", "the flag belongs under settings")
						var ok bool
						target, ok = req["settings"].(map[string]any)
						require.True(t, ok)
					}
					if tc.wantReplace {
						assert.Equal(t, true, target["replaceDefaultFgaRelations"])
					} else {
						assert.NotContains(t, target, "replaceDefaultFgaRelations")
					}
					if tc.wantSent {
						assert.Equal(t, []any{map[string]any{"resource": "r1", "relationDefinition": "admin", "namespace": "company"}}, target["defaultFgaRelations"])
					} else if tc.relations == nil {
						assert.NotContains(t, target, "defaultFgaRelations")
					}
				}))
				require.NoError(t, configure(mgmt, tc.relations))
				require.True(t, called)
			})
		}
	}
}
