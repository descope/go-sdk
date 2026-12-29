package mgmt

import (
	"context"
	"net/http"
	"testing"

	"github.com/descope/go-sdk/descope"
	"github.com/descope/go-sdk/descope/tests/helpers"
	"github.com/stretchr/testify/require"
)

func TestAccessKeyCreateSuccess(t *testing.T) {
	desc := "abc123"
	response := map[string]any{
		"cleartext": "cleartext",
		"key": map[string]any{
			"name":         "abc",
			"customClaims": map[string]any{"k1": "v1"},
			"description":  desc,
			"permittedIps": []string{"10.0.0.1"},
		}}
	mgmt := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		require.Equal(t, "abc", req["name"])
		require.Equal(t, "uid", req["userId"])
		require.EqualValues(t, 0, req["expireTime"])
		roleNames := req["roleNames"].([]any)
		require.Len(t, roleNames, 1)
		require.Equal(t, "foo", roleNames[0])
		require.Len(t, req["customClaims"], 1)
		require.Len(t, req["customAttributes"], 1)
		require.Equal(t, desc, req["description"])
		permittedIPs := req["permittedIps"].([]any)
		require.Len(t, permittedIPs, 1)
		require.Equal(t, "10.0.0.1", permittedIPs[0])
	}, response))
	cc := map[string]any{"k1": "v1"}
	ca := map[string]any{"attr1": "value1"}
	cleartext, key, err := mgmt.AccessKey().Create(context.Background(), "abc", desc, 0, []string{"foo"}, nil, "uid", cc, []string{"10.0.0.1"}, ca, nil)
	require.NoError(t, err)
	require.Equal(t, "cleartext", cleartext)
	require.Equal(t, "abc", key.Name)
	require.Len(t, key.CustomClaims, 1)
	require.Equal(t, "v1", key.CustomClaims["k1"])
	require.Equal(t, desc, key.Description)
	require.Len(t, key.PermittedIPs, 1)
	require.Equal(t, "10.0.0.1", key.PermittedIPs[0])
}

func TestAccessKeyCreateError(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoOk(nil))
	_, _, err := mgmt.AccessKey().Create(context.Background(), "", "", 0, nil, nil, "", nil, nil, nil, nil)
	require.Error(t, err)
}

func TestAccessKeyCreateWithResourceSuccess(t *testing.T) {
	response := map[string]any{
		"cleartext": "cleartext",
		"key": map[string]any{
			"id":       "ak1",
			"name":     "abc",
			"resource": map[string]any{"id": "r1", "scopes": []string{"read", "write"}},
		}}
	mgmt := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		require.Equal(t, "abc", req["name"])
		require.Equal(t, "uid", req["userId"])
		require.Len(t, req["keyTenants"].([]any), 1)
		require.EqualValues(t, map[string]any{"id": "r1", "scopes": []any{"read", "write"}}, req["resource"])
	}, response))
	resource := &descope.AccessKeyResource{ID: "r1", Scopes: []string{"read", "write"}}
	cleartext, key, err := mgmt.AccessKey().Create(context.Background(), "abc", "", 0, nil, []*descope.AssociatedTenant{{TenantID: "t1"}}, "uid", nil, nil, nil, resource)
	require.NoError(t, err)
	require.Equal(t, "cleartext", cleartext)
	require.Equal(t, "ak1", key.ID)
	require.NotNil(t, key.Resource)
	require.Equal(t, "r1", key.Resource.ID)
	require.Equal(t, []string{"read", "write"}, key.Resource.Scopes)
}

func TestAccessKeyCreateWithoutResource(t *testing.T) {
	response := map[string]any{"cleartext": "cleartext", "key": map[string]any{"id": "ak1"}}
	mgmt := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		_, ok := req["resource"]
		require.False(t, ok)
	}, response))
	_, key, err := mgmt.AccessKey().Create(context.Background(), "abc", "", 0, []string{"foo"}, nil, "", nil, nil, nil, nil)
	require.NoError(t, err)
	require.Nil(t, key.Resource)
}

func TestAccessKeyCreateWithResourceError(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoOk(func(_ *http.Request) {
		require.Fail(t, "no request should be sent")
	}))
	_, _, err := mgmt.AccessKey().Create(context.Background(), "abc", "", 0, nil, nil, "", nil, nil, nil, &descope.AccessKeyResource{Scopes: []string{"read"}})
	require.ErrorIs(t, err, descope.ErrInvalidArguments)
	_, _, err = mgmt.AccessKey().Create(context.Background(), "", "", 0, nil, nil, "", nil, nil, nil, &descope.AccessKeyResource{ID: "r1", Scopes: []string{"read"}})
	require.ErrorIs(t, err, descope.ErrInvalidArguments)
	// Remove only applies to update
	_, _, err = mgmt.AccessKey().Create(context.Background(), "abc", "", 0, nil, nil, "", nil, nil, nil, &descope.AccessKeyResource{ID: "r1", Remove: true})
	require.ErrorIs(t, err, descope.ErrInvalidArguments)
	// A resource needs at least one scope, as on update
	for _, scopes := range [][]string{nil, {}} {
		_, _, err = mgmt.AccessKey().Create(context.Background(), "abc", "", 0, nil, nil, "", nil, nil, nil, &descope.AccessKeyResource{ID: "r1", Scopes: scopes})
		require.ErrorIs(t, err, descope.ErrInvalidArguments)
	}
}

func TestAccessKeyLoadSuccess(t *testing.T) {
	response := map[string]any{
		"key": map[string]any{
			"id":           "ak1",
			"name":         "abc",
			"description":  "a123f",
			"lastUsedTime": 1798452611,
		}}
	mgmt := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		params := helpers.ReadParams(r)
		require.Equal(t, "ak1", params["id"])
	}, response))
	res, err := mgmt.AccessKey().Load(context.Background(), "ak1")
	require.NoError(t, err)
	require.NotNil(t, res)
	require.Equal(t, "abc", res.Name)
	require.Equal(t, "a123f", res.Description)
	require.EqualValues(t, 1798452611, res.LastUsedTime)
}

func TestAccessKeyLoadBadInput(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoOk(nil))
	res, err := mgmt.AccessKey().Load(context.Background(), "")
	require.Error(t, err)
	require.Nil(t, res)
}

func TestAccessKeyLoadError(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoBadRequest(nil))
	res, err := mgmt.AccessKey().Load(context.Background(), "ak1")
	require.Error(t, err)
	require.Nil(t, res)
}

func TestSearchAllAccessKeysSuccess(t *testing.T) {
	response := map[string]any{
		"keys": []map[string]any{{
			"id": "ak1",
		}},
	}
	tenantIDs := []string{"t1"}
	mgmt := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		require.EqualValues(t, tenantIDs[0], req["tenantIds"].([]any)[0])
	}, response))
	res, err := mgmt.AccessKey().SearchAll(context.Background(), &descope.AccessKeysSearchOptions{TenantIDs: tenantIDs})
	require.NoError(t, err)
	require.NotNil(t, res)
	require.Len(t, res, 1)
	require.Equal(t, "ak1", res[0].ID)
	require.Zero(t, res[0].LastUsedTime)
}

func TestSearchAllAccessKeysError(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoBadRequest(nil))
	res, err := mgmt.AccessKey().SearchAll(context.Background(), nil)
	require.Error(t, err)
	require.Nil(t, res)
}

func TestAccessKeyUpdateSuccess(t *testing.T) {
	desc := "desc"
	response := map[string]any{
		"key": map[string]any{
			"id":   "ak1",
			"name": "abc",
			"keyTenants": []map[string]any{{
				"tenantId":  "t1",
				"roleNames": []string{"role"},
			}},
			"description":  "desc",
			"permittedIps": []string{"1.2.3.4"},
		}}
	mgmt := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		require.Equal(t, "ak1", req["id"])
		require.Equal(t, "abc", req["name"])
		require.Equal(t, desc, req["description"])
		require.EqualValues(t, []any{"role"}, req["roleNames"])
		require.Len(t, req["keyTenants"].([]any), 1)
		require.EqualValues(t, "t1", req["keyTenants"].([]any)[0].(map[string]any)["tenantId"])
		require.EqualValues(t, []any{"role"}, req["keyTenants"].([]any)[0].(map[string]any)["roleNames"])
		require.EqualValues(t, map[string]any{"k1": "v1"}, req["customClaims"])
		require.EqualValues(t, []any{"1.2.3.4"}, req["permittedIps"])
		require.EqualValues(t, map[string]any{"attr1": "value1"}, req["customAttributes"])
	}, response))
	ca := map[string]any{"attr1": "value1"}
	res, err := mgmt.AccessKey().Update(context.Background(), "ak1", "abc", &desc, []string{"role"}, []*descope.AssociatedTenant{{TenantID: "t1", Roles: []string{"role"}}}, map[string]any{"k1": "v1"}, []string{"1.2.3.4"}, ca, nil)
	require.NoError(t, err)
	require.Equal(t, "ak1", res.ID)
	require.Equal(t, "abc", res.Name)
	require.Equal(t, desc, res.Description)
	require.Len(t, res.KeyTenants, 1)
	require.Equal(t, "t1", res.KeyTenants[0].TenantID)
	require.Equal(t, "role", res.KeyTenants[0].Roles[0])
	require.Len(t, res.PermittedIPs, 1)
	require.Equal(t, "1.2.3.4", res.PermittedIPs[0])
}

func TestAccessKeyUpdateWontChangeSuccess(t *testing.T) {
	response := map[string]any{
		"key": map[string]any{
			"id":   "ak1",
			"name": "abc",
			"keyTenants": []map[string]any{{
				"tenantId":  "t1",
				"roleNames": []string{"role"},
			}},
			"description": "desc",
		}}
	mgmt := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		require.Equal(t, "ak1", req["id"])
		require.Equal(t, "abc", req["name"])
		// We make sure description is not present in the request
		_, ok := req["description"]
		require.False(t, ok)
	}, response))
	res, err := mgmt.AccessKey().Update(context.Background(), "ak1", "abc", nil, nil, nil, nil, nil, nil, nil)
	require.NoError(t, err)
	require.Equal(t, "ak1", res.ID)
	require.Equal(t, "abc", res.Name)
	require.Equal(t, "desc", res.Description)
	require.Len(t, res.KeyTenants, 1)
	require.Equal(t, "t1", res.KeyTenants[0].TenantID)
	require.Equal(t, "role", res.KeyTenants[0].Roles[0])
}

func TestAccessKeyUpdateWithResourceSuccess(t *testing.T) {
	response := map[string]any{
		"key": map[string]any{
			"id":       "ak1",
			"name":     "abc",
			"resource": map[string]any{"id": "r1", "scopes": []string{"read"}},
		}}
	mgmt := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		require.Equal(t, "ak1", req["id"])
		require.Equal(t, "abc", req["name"])
		// The resource ID is optional on update, and omitted when empty
		require.EqualValues(t, map[string]any{"scopes": []any{"read"}}, req["resource"])
		_, ok := req["roleNames"]
		require.False(t, ok)
	}, response))
	res, err := mgmt.AccessKey().Update(context.Background(), "ak1", "abc", nil, nil, nil, nil, nil, nil, &descope.AccessKeyResource{Scopes: []string{"read"}})
	require.NoError(t, err)
	require.Equal(t, "ak1", res.ID)
	require.NotNil(t, res.Resource)
	require.Equal(t, "r1", res.Resource.ID)
	require.Equal(t, []string{"read"}, res.Resource.Scopes)
}

func TestAccessKeyUpdateWithoutResourceKeepsResource(t *testing.T) {
	response := map[string]any{"key": map[string]any{"id": "ak1", "name": "abc"}}
	mgmt := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		_, ok := req["resource"]
		require.False(t, ok)
	}, response))
	_, err := mgmt.AccessKey().Update(context.Background(), "ak1", "abc", nil, nil, nil, nil, nil, nil, nil)
	require.NoError(t, err)
}

func TestAccessKeyUpdateChangeResource(t *testing.T) {
	response := map[string]any{"key": map[string]any{"id": "ak1", "name": "abc", "resource": map[string]any{"id": "r2", "scopes": []string{"read", "write"}}}}
	mgmt := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		require.EqualValues(t, map[string]any{"id": "r2", "scopes": []any{"read", "write"}}, req["resource"])
	}, response))
	res, err := mgmt.AccessKey().Update(context.Background(), "ak1", "abc", nil, nil, nil, nil, nil, nil, &descope.AccessKeyResource{ID: "r2", Scopes: []string{"read", "write"}})
	require.NoError(t, err)
	require.NotNil(t, res.Resource)
	require.Equal(t, "r2", res.Resource.ID)
}

func TestAccessKeyUpdateResourceWithoutScopesError(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoOk(func(_ *http.Request) {
		require.Fail(t, "no request should be sent")
	}))
	// The scopes are not carried over from the key, so a resource ID alone, an empty selection and an empty resource
	// are all rejected before any request
	for _, resource := range []*descope.AccessKeyResource{{ID: "r2"}, {Scopes: []string{}}, {}} {
		_, err := mgmt.AccessKey().Update(context.Background(), "ak1", "abc", nil, nil, nil, nil, nil, nil, resource)
		require.ErrorIs(t, err, descope.ErrInvalidArguments)
	}
}

func TestAccessKeyUpdateRemoveResource(t *testing.T) {
	response := map[string]any{"key": map[string]any{"id": "ak1", "name": "abc"}}
	mgmt := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		require.Equal(t, map[string]any{}, req["resource"])
	}, response))
	res, err := mgmt.AccessKey().Update(context.Background(), "ak1", "abc", nil, nil, nil, nil, nil, nil, &descope.AccessKeyResource{Remove: true})
	require.NoError(t, err)
	require.Nil(t, res.Resource)
}

func TestAccessKeyUpdateRemoveResourceWithFieldsError(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoOk(func(_ *http.Request) {
		require.Fail(t, "no request should be sent")
	}))
	_, err := mgmt.AccessKey().Update(context.Background(), "ak1", "abc", nil, nil, nil, nil, nil, nil, &descope.AccessKeyResource{Remove: true, ID: "r1"})
	require.ErrorIs(t, err, descope.ErrInvalidArguments)
	_, err = mgmt.AccessKey().Update(context.Background(), "ak1", "abc", nil, nil, nil, nil, nil, nil, &descope.AccessKeyResource{Remove: true, Scopes: []string{}})
	require.ErrorIs(t, err, descope.ErrInvalidArguments)
}

func TestAccessKeyUpdateWithResourceError(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoOk(nil))
	_, err := mgmt.AccessKey().Update(context.Background(), "", "abc", nil, nil, nil, nil, nil, nil, &descope.AccessKeyResource{Scopes: []string{"read"}})
	require.ErrorIs(t, err, descope.ErrInvalidArguments)
	_, err = mgmt.AccessKey().Update(context.Background(), "ak1", "", nil, nil, nil, nil, nil, nil, &descope.AccessKeyResource{Scopes: []string{"read"}})
	require.ErrorIs(t, err, descope.ErrInvalidArguments)
}

func TestSearchAllAccessKeysWithResource(t *testing.T) {
	response := map[string]any{
		"keys": []map[string]any{
			{"id": "ak1", "resource": map[string]any{"id": "r1", "scopes": []string{"read"}}},
			{"id": "ak2"},
		},
	}
	mgmt := newTestMgmt(nil, helpers.DoOkWithBody(nil, response))
	res, err := mgmt.AccessKey().SearchAll(context.Background(), nil)
	require.NoError(t, err)
	require.Len(t, res, 2)
	require.NotNil(t, res[0].Resource)
	require.Equal(t, "r1", res[0].Resource.ID)
	require.Equal(t, []string{"read"}, res[0].Resource.Scopes)
	require.Nil(t, res[1].Resource)
}

func TestAccessKeyUpdateError(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoOk(nil))
	_, err := mgmt.AccessKey().Update(context.Background(), "", "abc", nil, nil, nil, nil, nil, nil, nil)
	require.Error(t, err)
	_, err = mgmt.AccessKey().Update(context.Background(), "ak1", "", nil, nil, nil, nil, nil, nil, nil)
	require.Error(t, err)
}

func TestAccessKeyDeactivateSuccess(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoOk(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		require.Equal(t, "ak1", req["id"])
	}))
	err := mgmt.AccessKey().Deactivate(context.Background(), "ak1")
	require.NoError(t, err)
}

func TestAccessKeyDeactivateError(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoOk(nil))
	err := mgmt.AccessKey().Deactivate(context.Background(), "")
	require.Error(t, err)
}

func TestAccessKeyActivateSuccess(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoOk(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		require.Equal(t, "ak1", req["id"])
	}))
	err := mgmt.AccessKey().Activate(context.Background(), "ak1")
	require.NoError(t, err)
}

func TestAccessKeyActivateError(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoOk(nil))
	err := mgmt.AccessKey().Activate(context.Background(), "")
	require.Error(t, err)
}

func TestAccessKeyDeleteSuccess(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoOk(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		require.Equal(t, "ak1", req["id"])
	}))
	err := mgmt.AccessKey().Delete(context.Background(), "ak1")
	require.NoError(t, err)
}

func TestAccessKeyDeleteError(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoOk(nil))
	err := mgmt.AccessKey().Delete(context.Background(), "")
	require.Error(t, err)
}

func TestAccessKeyRotateSuccess(t *testing.T) {
	response := map[string]any{
		"cleartext": "new-cleartext",
		"key": map[string]any{
			"id":   "ak1",
			"name": "abc",
		}}
	mgmt := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		require.Equal(t, "ak1", req["id"])
	}, response))
	cleartext, key, err := mgmt.AccessKey().Rotate(context.Background(), "ak1")
	require.NoError(t, err)
	require.Equal(t, "new-cleartext", cleartext)
	require.Equal(t, "ak1", key.ID)
	require.Equal(t, "abc", key.Name)
}

func TestAccessKeyRotateBadInput(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoOk(nil))
	_, _, err := mgmt.AccessKey().Rotate(context.Background(), "")
	require.Error(t, err)
}

func TestAccessKeyRotateError(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoBadRequest(nil))
	_, _, err := mgmt.AccessKey().Rotate(context.Background(), "ak1")
	require.Error(t, err)
}

func TestAccessKeyDeactivateBatchSuccess(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoOk(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		ids, ok := req["ids"].([]any)
		require.True(t, ok)
		require.Len(t, ids, 2)
	}))
	err := mgmt.AccessKey().DeactivateBatch(context.Background(), []string{"ak1", "ak2"})
	require.NoError(t, err)
}

func TestAccessKeyDeactivateBatchError(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoOk(nil))
	err := mgmt.AccessKey().DeactivateBatch(context.Background(), nil)
	require.Error(t, err)
}

func TestAccessKeyActivateBatchSuccess(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoOk(func(r *http.Request) {
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		ids, ok := req["ids"].([]any)
		require.True(t, ok)
		require.Len(t, ids, 1)
	}))
	err := mgmt.AccessKey().ActivateBatch(context.Background(), []string{"ak1"})
	require.NoError(t, err)
}

func TestAccessKeyActivateBatchError(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoOk(nil))
	err := mgmt.AccessKey().ActivateBatch(context.Background(), nil)
	require.Error(t, err)
}

func TestAccessKeyDeleteBatchSuccess(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoOk(func(r *http.Request) {
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		ids, ok := req["ids"].([]any)
		require.True(t, ok)
		require.Len(t, ids, 2)
	}))
	err := mgmt.AccessKey().DeleteBatch(context.Background(), []string{"ak1", "ak2"})
	require.NoError(t, err)
}

func TestAccessKeyDeleteBatchError(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoOk(nil))
	err := mgmt.AccessKey().DeleteBatch(context.Background(), nil)
	require.Error(t, err)
}
