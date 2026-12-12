package mgmt

import (
	"context"
	"net/http"
	"testing"

	"github.com/descope/go-sdk/descope"
	"github.com/descope/go-sdk/descope/tests/helpers"
	"github.com/stretchr/testify/require"
)

func TestProjectExport(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		require.EqualValues(t, "split", req["format"])
	}, map[string]any{"files": map[string]any{"foo": "bar"}}))
	m, err := mgmt.Project().ExportSnapshot(context.Background(), &descope.ExportSnapshotRequest{Format: "split"})
	require.NoError(t, err)
	require.NotNil(t, m)
	require.Equal(t, "bar", m.Files["foo"])
}

func TestProjectImport(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoOk(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		files, ok := req["files"].(map[string]any)
		require.True(t, ok)
		require.Equal(t, "bar", files["foo"])
	}))
	req := &descope.ImportSnapshotRequest{Files: map[string]any{"foo": "bar"}}
	err := mgmt.Project().ImportSnapshot(context.Background(), req)
	require.NoError(t, err)
}

func TestProjectImportWithExcludes(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoOk(func(r *http.Request) {
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		excludes, ok := req["excludes"].([]any)
		require.True(t, ok)
		require.Equal(t, []any{"lists"}, excludes)
	}))
	req := &descope.ImportSnapshotRequest{
		Files:    map[string]any{"foo": "bar"},
		Excludes: []descope.SnapshotExclude{descope.SnapshotExcludeLists},
	}
	err := mgmt.Project().ImportSnapshot(context.Background(), req)
	require.NoError(t, err)
}

func TestProjectImportWithInvalidExclude(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoOk(nil))
	req := &descope.ImportSnapshotRequest{
		Files:    map[string]any{"foo": "bar"},
		Excludes: []descope.SnapshotExclude{"pikachu"},
	}
	err := mgmt.Project().ImportSnapshot(context.Background(), req)
	require.ErrorContains(t, err, "pikachu")
}

func TestProjectImportAsync(t *testing.T) {
	t.Run("sends the snapshot and returns the import ID", func(t *testing.T) {
		mgmt := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
			require.Equal(t, http.MethodPost, r.Method)
			require.Equal(t, "/v1/mgmt/project/snapshot/import/async", r.URL.Path)
			require.Equal(t, "Bearer a:key", r.Header.Get("Authorization"))
			req := map[string]any{}
			require.NoError(t, helpers.ReadBody(r, &req))
			require.Equal(t, map[string]any{"foo": "bar"}, req["files"])
			require.Equal(t, []any{"lists"}, req["excludes"])
			require.Equal(t, map[string]any{"connectors": []any{map[string]any{"id": "c1", "name": "", "type": "", "value": "secret"}}}, req["inputSecrets"])
		}, map[string]any{"importId": "imp1"}))
		req := &descope.ImportSnapshotRequest{
			Files:        map[string]any{"foo": "bar"},
			Excludes:     []descope.SnapshotExclude{descope.SnapshotExcludeLists},
			InputSecrets: &descope.SnapshotSecrets{Connectors: []*descope.SnapshotSecret{{ID: "c1", Value: "secret"}}},
		}
		res, err := mgmt.Project().ImportSnapshotAsync(context.Background(), req)
		require.NoError(t, err)
		require.Equal(t, "imp1", res.ImportID)
	})

	t.Run("rejects an unknown exclude", func(t *testing.T) {
		mgmt := newTestMgmt(nil, helpers.DoOk(nil))
		req := &descope.ImportSnapshotRequest{Files: map[string]any{"foo": "bar"}, Excludes: []descope.SnapshotExclude{"pikachu"}}
		res, err := mgmt.Project().ImportSnapshotAsync(context.Background(), req)
		require.ErrorContains(t, err, "pikachu")
		require.Nil(t, res)
	})

	t.Run("returns the server error", func(t *testing.T) {
		mgmt := newTestMgmt(nil, helpers.DoBadRequest(nil))
		res, err := mgmt.Project().ImportSnapshotAsync(context.Background(), &descope.ImportSnapshotRequest{Files: map[string]any{}})
		require.Error(t, err)
		require.Nil(t, res)
	})

	t.Run("rejects an invalid response", func(t *testing.T) {
		mgmt := newTestMgmt(nil, helpers.DoOkWithBody(nil, "not an object"))
		res, err := mgmt.Project().ImportSnapshotAsync(context.Background(), &descope.ImportSnapshotRequest{Files: map[string]any{}})
		require.ErrorIs(t, err, descope.ErrInvalidResponse)
		require.Nil(t, res)
	})
}

func TestGetImportSnapshotProcess(t *testing.T) {
	t.Run("returns the status and steps", func(t *testing.T) {
		resBody := map[string]any{
			"status": "failed",
			"error":  "boom",
			"steps": []any{
				map[string]any{"name": "validate", "status": "completed"},
				map[string]any{"name": "flows", "status": "failed", "failures": []any{map[string]any{"item": "sign-in", "error": "bad"}}},
			},
		}
		mgmt := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
			require.Equal(t, http.MethodGet, r.Method)
			require.Equal(t, "/v1/mgmt/project/snapshot/import/async/imp1", r.URL.Path)
			require.Equal(t, "Bearer a:key", r.Header.Get("Authorization"))
		}, resBody))
		res, err := mgmt.Project().GetImportSnapshotProcess(context.Background(), "imp1")
		require.NoError(t, err)
		require.Equal(t, &descope.ImportSnapshotProcess{
			Status: descope.ImportSnapshotStatusFailed,
			Error:  "boom",
			Steps: []*descope.ImportSnapshotStep{
				{Name: "validate", Status: descope.ImportSnapshotStatusCompleted},
				{Name: "flows", Status: descope.ImportSnapshotStatusFailed, Failures: []*descope.ImportSnapshotStepFailure{{Item: "sign-in", Error: "bad"}}},
			},
		}, res)
	})

	t.Run("keeps the import ID inside the route", func(t *testing.T) {
		for importID, escapedPath := range map[string]string{
			"a/b": "/v1/mgmt/project/snapshot/import/async/a%2Fb",
			"..":  "/v1/mgmt/project/snapshot/import/async/..",
		} {
			mgmt := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
				require.Equal(t, escapedPath, r.URL.EscapedPath())
			}, map[string]any{"status": "running"}))
			res, err := mgmt.Project().GetImportSnapshotProcess(context.Background(), importID)
			require.NoError(t, err)
			require.Equal(t, descope.ImportSnapshotStatusRunning, res.Status)
		}
	})

	t.Run("requires an import ID", func(t *testing.T) {
		mgmt := newTestMgmt(nil, helpers.DoOk(nil))
		res, err := mgmt.Project().GetImportSnapshotProcess(context.Background(), "")
		require.ErrorIs(t, err, descope.ErrInvalidArguments)
		require.Nil(t, res)
	})

	t.Run("returns the server error", func(t *testing.T) {
		mgmt := newTestMgmt(nil, helpers.DoBadRequest(nil))
		res, err := mgmt.Project().GetImportSnapshotProcess(context.Background(), "imp1")
		require.Error(t, err)
		require.Nil(t, res)
	})
}

func TestValidateProjectImport(t *testing.T) {
	resbody := map[string]any{
		"ok":       false,
		"failures": []any{"foo"},
		"missingSecrets": map[string]any{
			"connectors": []any{map[string]any{"id": "i"}},
		},
	}
	mgmt := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		files, ok := req["files"].(map[string]any)
		require.True(t, ok)
		require.Equal(t, "bar", files["foo"])
		secrets, ok := req["inputSecrets"].(map[string]any)
		require.True(t, ok)
		list, ok := secrets["connectors"].([]any)
		require.True(t, ok)
		require.Len(t, list, 1)
		conn, ok := list[0].(map[string]any)
		require.True(t, ok)
		require.Equal(t, "i", conn["id"])
		require.Equal(t, "v", conn["value"])

		outboundApps, ok := secrets["outboundApps"].([]any)
		require.True(t, ok)
		require.Len(t, outboundApps, 1)
		app, ok := outboundApps[0].(map[string]any)
		require.True(t, ok)
		require.Equal(t, "outbnd1", app["id"])
		require.Equal(t, "v", app["value"])
		require.Equal(t, "clientSecret", app["type"])
	}, resbody))
	req := &descope.ValidateSnapshotRequest{
		Files: map[string]any{"foo": "bar"},
		InputSecrets: &descope.SnapshotSecrets{
			Connectors:   []*descope.SnapshotSecret{{ID: "i", Name: "n", Type: "t", Value: "v"}},
			OutboundApps: []*descope.SnapshotSecret{{ID: "outbnd1", Name: "n", Type: "clientSecret", Value: "v"}},
		},
	}
	res, err := mgmt.Project().ValidateSnapshot(context.Background(), req)
	require.NoError(t, err)
	require.False(t, res.Ok)
	require.Len(t, res.Failures, 1)
	require.Equal(t, "foo", res.Failures[0])
	require.NotNil(t, res.MissingSecrets)
	require.Len(t, res.MissingSecrets.Connectors, 1)
	require.Equal(t, "i", res.MissingSecrets.Connectors[0].ID)
}

func TestProjectUpdateNameSuccess(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoOk(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		name, ok := req["name"].(string)
		require.True(t, ok)
		require.Equal(t, "foo", name)
	}))
	err := mgmt.Project().UpdateName(context.Background(), "foo")
	require.NoError(t, err)
}

func TestProjectUpdateNameError(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoBadRequest(nil))
	err := mgmt.Project().UpdateName(context.Background(), "foo")
	require.Error(t, err)
}

func TestProjectSetTagsSuccess(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoOk(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		tags, ok := req["tags"]
		require.True(t, ok)
		require.Equal(t, []any{"foo"}, tags)
	}))
	err := mgmt.Project().UpdateTags(context.Background(), []string{"foo"})
	require.NoError(t, err)
}

func TestProjectSetTagsError(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoBadRequest(nil))
	err := mgmt.Project().UpdateTags(context.Background(), []string{"foo"})
	require.Error(t, err)
}

func TestProjectCloneSuccess(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		name, ok := req["name"].(string)
		require.True(t, ok)
		require.Equal(t, "foo", name)
		env, ok := req["environment"].(string)
		require.True(t, ok)
		require.Equal(t, "production", env)
		tags, ok := req["tags"]
		require.True(t, ok)
		require.Equal(t, []any{"tag1", "tag2!"}, tags)
	}, map[string]any{"projectId": "id1", "projectName": "foo"}))
	res, err := mgmt.Project().Clone(context.Background(), "foo", "production", []string{"tag1", "tag2!"})
	require.NoError(t, err)
	require.NotNil(t, res)
	require.Equal(t, "foo", res.ProjectName)
	require.Equal(t, "id1", res.ProjectID)
}

func TestProjectCloneError(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoBadRequest(nil))
	_, err := mgmt.Project().Clone(context.Background(), "foo", "", nil)
	require.Error(t, err)
}

func TestProjectDeleteSuccess(t *testing.T) {
	m := newTestMgmt(nil, helpers.DoOk(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
	}))
	err := m.Project().Delete(context.Background())
	require.NoError(t, err)
}

func TestProjectDeleteError(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoBadRequest(nil))
	err := mgmt.Project().Delete(context.Background())
	require.Error(t, err)
}

func TestProjectListSuccess(t *testing.T) {
	m := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
	}, map[string]any{"projects": []any{map[string]any{"id": "i", "name": "n", "environment": "t", "tags": []string{"tag1", "t!"}}}}))
	res, err := m.Project().ListProjects(context.Background())
	require.NoError(t, err)
	require.NotNil(t, res)
	require.Len(t, res, 1)
	require.Equal(t, "i", res[0].ID)
	require.Equal(t, "n", res[0].Name)
	require.Equal(t, "t", res[0].Environment)
	require.Equal(t, []string{"tag1", "t!"}, res[0].Tags)
}

func TestProjectListError(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoBadRequest(nil))
	res, err := mgmt.Project().ListProjects(context.Background())
	require.Error(t, err)
	require.Nil(t, res)
}

func TestProjectRotateSignKey(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		require.Equal(t, http.MethodPost, r.Method)
		require.Equal(t, "/v1/mgmt/project/signkey/rotate", r.URL.Path)
		require.Equal(t, "Bearer a:key", r.Header.Get("Authorization"))
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		require.Equal(t, map[string]any{"algorithm": "RS384", "revokeExisting": true}, req)
	}, map[string]any{"keyId": "k1", "algorithm": "RS384", "createdTime": 1700000000}))
	res, err := mgmt.Project().RotateSignKey(context.Background(), &descope.RotateSignKeyRequest{Algorithm: "RS384", RevokeExisting: true})
	require.NoError(t, err)
	require.Equal(t, &descope.SignKey{KeyID: "k1", Algorithm: "RS384", CreatedTime: 1700000000}, res)
}

func TestProjectRotateSignKeyNilRequest(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		require.Empty(t, req)
	}, map[string]any{"keyId": "k1", "algorithm": "RS256", "createdTime": 1}))
	res, err := mgmt.Project().RotateSignKey(context.Background(), nil)
	require.NoError(t, err)
	require.Equal(t, "RS256", res.Algorithm)
}

func TestProjectRotateSignKeyError(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoBadRequest(nil))
	res, err := mgmt.Project().RotateSignKey(context.Background(), nil)
	require.Error(t, err)
	require.Nil(t, res)
}

func TestProjectCreateAdditionalSignKey(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		require.Equal(t, http.MethodPost, r.Method)
		require.Equal(t, "/v1/mgmt/project/signkey/additional/create", r.URL.Path)
		require.Equal(t, "Bearer a:key", r.Header.Get("Authorization"))
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		require.Equal(t, map[string]any{"algorithm": "ES384"}, req)
	}, map[string]any{"keyId": "k2", "algorithm": "ES384", "createdTime": 1700000001}))
	res, err := mgmt.Project().CreateAdditionalSignKey(context.Background(), "ES384")
	require.NoError(t, err)
	require.Equal(t, &descope.SignKey{KeyID: "k2", Algorithm: "ES384", CreatedTime: 1700000001}, res)
}

func TestProjectCreateAdditionalSignKeyError(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoBadRequest(nil))
	res, err := mgmt.Project().CreateAdditionalSignKey(context.Background(), "ES384")
	require.Error(t, err)
	require.Nil(t, res)

	res, err = mgmt.Project().CreateAdditionalSignKey(context.Background(), "")
	require.ErrorIs(t, err, descope.ErrInvalidArguments)
	require.Nil(t, res)
}

func TestProjectRevokeSignKey(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoOk(func(r *http.Request) {
		require.Equal(t, http.MethodPost, r.Method)
		require.Equal(t, "/v1/mgmt/project/signkey/revoke", r.URL.Path)
		require.Equal(t, "Bearer a:key", r.Header.Get("Authorization"))
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		require.Equal(t, map[string]any{"keyId": "k2"}, req)
	}))
	require.NoError(t, mgmt.Project().RevokeSignKey(context.Background(), "k2"))
}

func TestProjectRevokeSignKeyError(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoBadRequest(nil))
	require.Error(t, mgmt.Project().RevokeSignKey(context.Background(), "k2"))
	require.ErrorIs(t, mgmt.Project().RevokeSignKey(context.Background(), ""), descope.ErrInvalidArguments)
}

func TestProjectListSignKeys(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		require.Equal(t, http.MethodGet, r.Method)
		require.Equal(t, "/v1/mgmt/project/signkey/all", r.URL.Path)
		require.Equal(t, "Bearer a:key", r.Header.Get("Authorization"))
	}, map[string]any{"keys": []any{
		map[string]any{"keyId": "k3", "algorithm": "ML-DSA-44", "createdTime": 3, "pqSigning": true, "revocable": true},
		map[string]any{"keyId": "k2", "algorithm": "PS256", "createdTime": 2, "purpose": true},
		map[string]any{"keyId": "k1", "algorithm": "RS256", "createdTime": 1, "signing": true},
	}}))
	res, err := mgmt.Project().ListSignKeys(context.Background())
	require.NoError(t, err)
	require.Equal(t, []*descope.SignKey{
		{KeyID: "k3", Algorithm: "ML-DSA-44", CreatedTime: 3, PQSigning: true, Revocable: true},
		{KeyID: "k2", Algorithm: "PS256", CreatedTime: 2, Purpose: true},
		{KeyID: "k1", Algorithm: "RS256", CreatedTime: 1, Signing: true},
	}, res)
}

func TestProjectListSignKeysError(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoBadRequest(nil))
	res, err := mgmt.Project().ListSignKeys(context.Background())
	require.Error(t, err)
	require.Nil(t, res)
}

func TestProjectListSignKeysMalformedResponse(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoOkWithBody(nil, "not a key list"))
	res, err := mgmt.Project().ListSignKeys(context.Background())
	require.Error(t, err)
	require.Nil(t, res)
}

func TestProjectRotateSignKeyMalformedResponse(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoOkWithBody(nil, "not a key"))
	res, err := mgmt.Project().RotateSignKey(context.Background(), nil)
	require.Error(t, err)
	require.Nil(t, res)
}
