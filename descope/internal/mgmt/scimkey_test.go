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

var scimKeyCreateResponse = map[string]any{
	"cleartext":     "P2:secret",
	"key":           map[string]any{"id": "k2", "name": "scim", "permittedIps": []string{"10.0.0.1"}},
	"scimUrl":       "https://api.descope.com/scim/v2",
	"revokedKeyIds": []string{"k1"},
}

func requireSCIMKeyCreateResponse(t *testing.T, res *descope.SCIMKeyCreateResponse) {
	require.Equal(t, "P2:secret", res.Cleartext)
	require.Equal(t, "k2", res.Key.ID)
	require.Equal(t, []string{"10.0.0.1"}, res.Key.PermittedIPs)
	require.Equal(t, "https://api.descope.com/scim/v2", res.SCIMURL)
	require.Equal(t, []string{"k1"}, res.RevokedKeyIDs)
}

func TestSCIMKeyCreateSuccess(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		require.Equal(t, "/v1/mgmt/scim/key/create", r.URL.Path)
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		require.Equal(t, map[string]any{
			"tenantId":     "t1",
			"ssoId":        "sso1",
			"name":         "scim",
			"description":  "desc",
			"expireTime":   float64(1900000000),
			"permittedIps": []any{"10.0.0.1"},
		}, req)
	}, scimKeyCreateResponse))
	res, err := mgmt.SCIMKey().Create(context.Background(), "t1", "sso1", "scim", "desc", 1900000000, []string{"10.0.0.1"})
	require.NoError(t, err)
	requireSCIMKeyCreateResponse(t, res)
}

func TestSCIMKeyCreateOmitsUnsetFields(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		assert.NotContains(t, req, "ssoId")
		assert.NotContains(t, req, "permittedIps")
		assert.EqualValues(t, 0, req["expireTime"])
	}, scimKeyCreateResponse))
	_, err := mgmt.SCIMKey().Create(context.Background(), "t1", "", "", "", 0, nil)
	require.NoError(t, err)
}

func TestSCIMKeyCreateError(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoOk(nil))
	_, err := mgmt.SCIMKey().Create(context.Background(), "", "", "", "", 0, nil)
	require.ErrorIs(t, err, descope.ErrInvalidArguments)

	mgmt = newTestMgmt(nil, helpers.DoBadRequest(nil))
	res, err := mgmt.SCIMKey().Create(context.Background(), "t1", "", "", "", 0, nil)
	require.Error(t, err)
	require.Nil(t, res)
}

func TestSCIMKeyRotateSuccess(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		require.Equal(t, "/v1/mgmt/scim/key/rotate", r.URL.Path)
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		require.Equal(t, map[string]any{
			"tenantId":     "t1",
			"ssoId":        "sso1",
			"name":         "scim",
			"description":  "",
			"expireTime":   float64(0),
			"revokeMode":   float64(1),
			"permittedIps": []any{"10.0.0.1"},
		}, req)
	}, scimKeyCreateResponse))
	res, err := mgmt.SCIMKey().Rotate(context.Background(), "t1", "sso1", "scim", "", 0, descope.SCIMKeyRevokeModeDeactivate, []string{"10.0.0.1"})
	require.NoError(t, err)
	requireSCIMKeyCreateResponse(t, res)
}

func TestSCIMKeyRotatePermittedIPs(t *testing.T) {
	// nil inherits the old key's IPs, so the field must be absent; an empty slice clears them
	mgmt := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		assert.NotContains(t, req, "permittedIps")
		assert.EqualValues(t, 0, req["revokeMode"])
	}, scimKeyCreateResponse))
	_, err := mgmt.SCIMKey().Rotate(context.Background(), "t1", "", "", "", 0, descope.SCIMKeyRevokeModeDelete, nil)
	require.NoError(t, err)

	mgmt = newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		require.Contains(t, req, "permittedIps")
		assert.Equal(t, []any{}, req["permittedIps"])
	}, scimKeyCreateResponse))
	_, err = mgmt.SCIMKey().Rotate(context.Background(), "t1", "", "", "", 0, descope.SCIMKeyRevokeModeDelete, []string{})
	require.NoError(t, err)
}

func TestSCIMKeyRotateError(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoOk(nil))
	_, err := mgmt.SCIMKey().Rotate(context.Background(), "", "", "", "", 0, descope.SCIMKeyRevokeModeDelete, nil)
	require.ErrorIs(t, err, descope.ErrInvalidArguments)

	mgmt = newTestMgmt(nil, helpers.DoBadRequest(nil))
	res, err := mgmt.SCIMKey().Rotate(context.Background(), "t1", "", "", "", 0, descope.SCIMKeyRevokeModeDelete, nil)
	require.Error(t, err)
	require.Nil(t, res)
}

func TestSCIMKeyUpdateSuccess(t *testing.T) {
	expireTime := int64(1900000000)
	mgmt := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		require.Equal(t, "/v1/mgmt/scim/key/update", r.URL.Path)
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		require.Equal(t, map[string]any{
			"tenantId":     "t1",
			"ssoId":        "sso1",
			"keyId":        "k1",
			"expireTime":   float64(expireTime),
			"permittedIps": []any{"10.0.0.1"},
		}, req)
	}, map[string]any{"key": map[string]any{"id": "k1", "expireTime": expireTime}}))
	res, err := mgmt.SCIMKey().Update(context.Background(), "t1", "sso1", "k1", &expireTime, []string{"10.0.0.1"})
	require.NoError(t, err)
	require.Equal(t, "k1", res.ID)
	require.EqualValues(t, expireTime, res.ExpireTime)
}

func TestSCIMKeyUpdateOptionalFields(t *testing.T) {
	// nil keeps the current value, so the field must be absent
	mgmt := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		require.Equal(t, map[string]any{"tenantId": "t1", "keyId": "k1"}, req)
	}, map[string]any{"key": map[string]any{"id": "k1"}}))
	_, err := mgmt.SCIMKey().Update(context.Background(), "t1", "", "k1", nil, nil)
	require.NoError(t, err)

	// 0 makes the key never expire and an empty slice clears its IPs, so both must be sent
	never := int64(0)
	mgmt = newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		require.Equal(t, map[string]any{"tenantId": "t1", "keyId": "k1", "expireTime": float64(0), "permittedIps": []any{}}, req)
	}, map[string]any{"key": map[string]any{"id": "k1"}}))
	_, err = mgmt.SCIMKey().Update(context.Background(), "t1", "", "k1", &never, []string{})
	require.NoError(t, err)
}

func TestSCIMKeyUpdateError(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoOk(nil))
	_, err := mgmt.SCIMKey().Update(context.Background(), "", "", "k1", nil, nil)
	require.ErrorIs(t, err, descope.ErrInvalidArguments)
	_, err = mgmt.SCIMKey().Update(context.Background(), "t1", "", "", nil, nil)
	require.ErrorIs(t, err, descope.ErrInvalidArguments)

	mgmt = newTestMgmt(nil, helpers.DoBadRequest(nil))
	res, err := mgmt.SCIMKey().Update(context.Background(), "t1", "", "k1", nil, nil)
	require.Error(t, err)
	require.Nil(t, res)
}

func TestSCIMKeyRevokeSuccess(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		require.Equal(t, "/v1/mgmt/scim/key/revoke", r.URL.Path)
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		require.Equal(t, map[string]any{"tenantId": "t1", "ssoId": "sso1", "revokeMode": float64(1)}, req)
	}, map[string]any{"revokedKeyIds": []string{"k1", "k2"}}))
	res, err := mgmt.SCIMKey().Revoke(context.Background(), "t1", "sso1", descope.SCIMKeyRevokeModeDeactivate)
	require.NoError(t, err)
	require.Equal(t, []string{"k1", "k2"}, res)
}

func TestSCIMKeyRevokeError(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoOk(nil))
	_, err := mgmt.SCIMKey().Revoke(context.Background(), "", "", descope.SCIMKeyRevokeModeDelete)
	require.ErrorIs(t, err, descope.ErrInvalidArguments)

	mgmt = newTestMgmt(nil, helpers.DoBadRequest(nil))
	res, err := mgmt.SCIMKey().Revoke(context.Background(), "t1", "", descope.SCIMKeyRevokeModeDelete)
	require.Error(t, err)
	require.Nil(t, res)
}

func TestSCIMKeyActivateSuccess(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		require.Equal(t, "/v1/mgmt/scim/key/activate", r.URL.Path)
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		require.Equal(t, map[string]any{"tenantId": "t1", "ssoId": "sso1", "keyIds": []any{"k1"}}, req)
	}, map[string]any{"activatedKeyIds": []string{"k1"}}))
	res, err := mgmt.SCIMKey().Activate(context.Background(), "t1", "sso1", []string{"k1"})
	require.NoError(t, err)
	require.Equal(t, []string{"k1"}, res)
}

func TestSCIMKeyActivateError(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoOk(nil))
	_, err := mgmt.SCIMKey().Activate(context.Background(), "", "", []string{"k1"})
	require.ErrorIs(t, err, descope.ErrInvalidArguments)
	_, err = mgmt.SCIMKey().Activate(context.Background(), "t1", "", nil)
	require.ErrorIs(t, err, descope.ErrInvalidArguments)

	mgmt = newTestMgmt(nil, helpers.DoBadRequest(nil))
	res, err := mgmt.SCIMKey().Activate(context.Background(), "t1", "", []string{"k1"})
	require.Error(t, err)
	require.Nil(t, res)
}

func TestSCIMKeyLoadSuccess(t *testing.T) {
	response := map[string]any{
		"keys": []map[string]any{{"key": map[string]any{"id": "k1", "status": "active"}, "ssoId": "sso1"}},
	}
	mgmt := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		require.Equal(t, http.MethodGet, r.Method)
		require.Equal(t, "/v1/mgmt/scim/key", r.URL.Path)
		require.Equal(t, map[string]string{"tenantId": "t1", "ssoId": "sso1"}, helpers.ReadParams(r))
	}, response))
	res, err := mgmt.SCIMKey().Load(context.Background(), "t1", "sso1")
	require.NoError(t, err)
	require.Len(t, res, 1)
	require.Equal(t, "k1", res[0].Key.ID)
	require.Equal(t, "active", res[0].Key.Status)
	require.Equal(t, "sso1", res[0].SSOID)

	mgmt = newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		require.Equal(t, map[string]string{"tenantId": "t1"}, helpers.ReadParams(r))
	}, response))
	_, err = mgmt.SCIMKey().Load(context.Background(), "t1", "")
	require.NoError(t, err)
}

func TestSCIMKeyLoadError(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoOk(nil))
	_, err := mgmt.SCIMKey().Load(context.Background(), "", "")
	require.ErrorIs(t, err, descope.ErrInvalidArguments)

	mgmt = newTestMgmt(nil, helpers.DoBadRequest(nil))
	res, err := mgmt.SCIMKey().Load(context.Background(), "t1", "")
	require.Error(t, err)
	require.Nil(t, res)
}

func TestSCIMKeyBadResponse(t *testing.T) {
	ctx := context.Background()
	mgmt := newTestMgmt(nil, helpers.DoOkWithBody(nil, "not an object"))
	_, err := mgmt.SCIMKey().Create(ctx, "t1", "", "", "", 0, nil)
	require.Error(t, err)
	_, err = mgmt.SCIMKey().Revoke(ctx, "t1", "", descope.SCIMKeyRevokeModeDelete)
	require.Error(t, err)
	_, err = mgmt.SCIMKey().Activate(ctx, "t1", "", []string{"k1"})
	require.Error(t, err)
	_, err = mgmt.SCIMKey().Load(ctx, "t1", "")
	require.Error(t, err)
}
