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

func TestLoadAllGroupsSuccess(t *testing.T) {
	tenantID := "abc"
	response := []*descope.Group{
		{
			ID:      "some-id",
			Display: "some-display",
			Members: []descope.GroupMember{
				{
					LoginID: "some-loginID",
					UserID:  "some-userID",
					Display: "some-display",
				},
			},
		},
	}
	mgmt := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		require.Equal(t, tenantID, req["tenantId"])
		// no ssoId filter given: the field must be absent so the request stays compatible with
		// backends that reject unknown fields
		_, found := req["ssoId"]
		require.False(t, found)
	}, response))
	res, err := mgmt.Group().LoadAllGroups(context.Background(), tenantID)
	require.NoError(t, err)
	assert.EqualValues(t, response, res)
}

func TestLoadAllGroupsWithSSOIDSuccess(t *testing.T) {
	tenantID := "abc"
	ssoID := "sso-config-1"
	response := []*descope.Group{
		{
			ID:      "some-id",
			Display: "some-display",
			Source:  "scim",
			SSOID:   ssoID,
		},
	}
	mgmt := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		require.Equal(t, tenantID, req["tenantId"])
		require.Equal(t, ssoID, req["ssoId"])
	}, response))
	res, err := mgmt.Group().LoadAllGroupsWithSSOID(context.Background(), tenantID, ssoID)
	require.NoError(t, err)
	assert.EqualValues(t, response, res)
}

func TestLoadAllGroupsWithSSOIDMissingArgument(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoOk(nil))
	res, err := mgmt.Group().LoadAllGroupsWithSSOID(context.Background(), "", "sso-config-1")
	require.ErrorContains(t, err, utils.NewInvalidArgumentError("tenantID").Message)
	assert.Nil(t, res)
}

func TestLoadAllGroupsMissingArgument(t *testing.T) {
	tenantID := ""
	mgmt := newTestMgmt(nil, helpers.DoOk(nil))
	res, err := mgmt.Group().LoadAllGroups(context.Background(), tenantID)
	require.ErrorContains(t, err, utils.NewInvalidArgumentError("tenantID").Message)
	assert.Nil(t, res)
}

func TestLoadAllGroupsError(t *testing.T) {
	tenantID := "abc"
	mgmt := newTestMgmt(nil, helpers.DoBadRequest(nil))
	res, err := mgmt.Group().LoadAllGroups(context.Background(), tenantID)
	require.Error(t, err)
	assert.Nil(t, res)
}

func TestLoadAllGroupsForMembersSuccess(t *testing.T) {
	tenantID := "abc"
	userIDs := []string{"one", "two"}
	loginIDs := []string{"three", "four"}
	response := []*descope.Group{
		{
			ID:      "some-id",
			Display: "some-display",
			Members: []descope.GroupMember{
				{
					LoginID: "some-loginID",
					UserID:  "some-userIDs",
					Display: "some-display",
				},
			},
		},
	}
	mgmt := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		require.Equal(t, []any{"one", "two"}, req["userIds"])
		require.Equal(t, []any{"three", "four"}, req["loginIds"])
	}, response))
	res, err := mgmt.Group().LoadAllGroupsForMembers(context.Background(), tenantID, userIDs, loginIDs)
	require.NoError(t, err)
	assert.EqualValues(t, response, res)
}

func TestLoadAllGroupsForMembersWithSSOIDSuccess(t *testing.T) {
	tenantID := "abc"
	ssoID := "sso-config-1"
	userIDs := []string{"one", "two"}
	loginIDs := []string{"three", "four"}
	response := []*descope.Group{{ID: "some-id", Display: "some-display", SSOID: ssoID}}
	mgmt := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		require.Equal(t, []any{"one", "two"}, req["userIds"])
		require.Equal(t, []any{"three", "four"}, req["loginIds"])
		require.Equal(t, ssoID, req["ssoId"])
	}, response))
	res, err := mgmt.Group().LoadAllGroupsForMembersWithSSOID(context.Background(), tenantID, userIDs, loginIDs, ssoID)
	require.NoError(t, err)
	assert.EqualValues(t, response, res)
}

func TestLoadAllGroupsForMembersMissingArgumentUserIDs(t *testing.T) {
	tenantID := "abc"
	var userIDs []string
	var loginIDs []string
	mgmt := newTestMgmt(nil, helpers.DoOk(nil))
	res, err := mgmt.Group().LoadAllGroupsForMembers(context.Background(), tenantID, userIDs, loginIDs)
	require.ErrorContains(t, err, utils.NewInvalidArgumentError("userIDs and loginIDs").Message)
	assert.Nil(t, res)
}

func TestLoadAllGroupsForMembersMissingArgumentTenantID(t *testing.T) {
	tenantID := ""
	userIDs := []string{"one", "two"}
	loginIDs := []string{"three", "four"}
	mgmt := newTestMgmt(nil, helpers.DoOk(nil))
	res, err := mgmt.Group().LoadAllGroupsForMembers(context.Background(), tenantID, userIDs, loginIDs)
	require.ErrorContains(t, err, utils.NewInvalidArgumentError("tenantID").Message)
	assert.Nil(t, res)
}

func TestLoadAllGroupsForMembersError(t *testing.T) {
	tenantID := "abc"
	userIDs := []string{"one", "two"}
	loginIDs := []string{"three", "four"}
	mgmt := newTestMgmt(nil, helpers.DoBadRequest(nil))
	res, err := mgmt.Group().LoadAllGroupsForMembers(context.Background(), tenantID, userIDs, loginIDs)
	require.Error(t, err)
	assert.Nil(t, res)
}

func TestLoadAllGroupMembersSuccess(t *testing.T) {
	tenantID := "abc"
	groupID := "abc"
	response := []*descope.Group{
		{
			ID:      "some-id",
			Display: "some-display",
			Members: []descope.GroupMember{
				{
					LoginID: "some-loginID",
					UserID:  "some-userIDs",
					Display: "some-display",
				},
			},
		},
	}
	mgmt := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		require.Equal(t, groupID, req["groupId"])
	}, response))
	res, err := mgmt.Group().LoadAllGroupMembers(context.Background(), tenantID, groupID)
	require.NoError(t, err)
	assert.EqualValues(t, response, res)
}

func TestLoadAllGroupMembersWithSSOIDSuccess(t *testing.T) {
	tenantID := "abc"
	groupID := "abc"
	ssoID := "sso-config-1"
	response := []*descope.Group{{ID: "some-id", Display: "some-display", SSOID: ssoID}}
	mgmt := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		require.Equal(t, groupID, req["groupId"])
		require.Equal(t, ssoID, req["ssoId"])
	}, response))
	res, err := mgmt.Group().LoadAllGroupMembersWithSSOID(context.Background(), tenantID, groupID, ssoID)
	require.NoError(t, err)
	assert.EqualValues(t, response, res)
}

func TestLoadAllGroupMembersMissingArgument(t *testing.T) {
	tenantID := "abc"
	groupID := ""
	mgmt := newTestMgmt(nil, helpers.DoOk(nil))
	res, err := mgmt.Group().LoadAllGroupMembers(context.Background(), tenantID, groupID)
	require.ErrorContains(t, err, utils.NewInvalidArgumentError("groupID").Message)
	assert.Nil(t, res)
}

func TestLoadAllGroupMembersMissingTenantID(t *testing.T) {
	tenantID := ""
	groupID := "abc"
	mgmt := newTestMgmt(nil, helpers.DoOk(nil))
	res, err := mgmt.Group().LoadAllGroupMembers(context.Background(), tenantID, groupID)
	require.ErrorContains(t, err, utils.NewInvalidArgumentError("tenantID").Message)
	assert.Nil(t, res)
}

func TestLoadAllGroupMembersError(t *testing.T) {
	tenantID := "abc"
	groupID := "abc"
	mgmt := newTestMgmt(nil, helpers.DoBadRequest(nil))
	res, err := mgmt.Group().LoadAllGroupMembers(context.Background(), tenantID, groupID)
	require.Error(t, err)
	assert.Nil(t, res)
}

// customGroupResponse is the body of a custom group write endpoint: the group, without its members
func customGroupResponse() map[string]any {
	return map[string]any{
		"group": map[string]any{
			"id":           "G1",
			"display":      "Engineering",
			"description":  "All engineers",
			"source":       "custom",
			"ssoId":        "",
			"roleNames":    []string{"Editor"},
			"fgaRelations": []map[string]any{{"resource": "doc1", "relationDefinition": "viewer", "namespace": "doc"}},
		},
	}
}

func assertCustomGroup(t *testing.T, group *descope.Group) {
	require.NotNil(t, group)
	assert.Equal(t, &descope.Group{
		ID:           "G1",
		Display:      "Engineering",
		Description:  "All engineers",
		Source:       "custom",
		RoleNames:    []string{"Editor"},
		FGARelations: []*descope.FGAGroupMappingRelation{{Resource: "doc1", RelationDefinition: "viewer", Namespace: "doc"}},
	}, group)
}

func TestLoadAllGroupsCustomGroup(t *testing.T) {
	// the raw body the read endpoints return for a custom group
	response := []map[string]any{{
		"id":           "G1",
		"display":      "Engineering",
		"description":  "All engineers",
		"source":       "custom",
		"ssoId":        "",
		"roleNames":    []string{"Editor"},
		"fgaRelations": []map[string]any{{"resource": "doc1", "relationDefinition": "viewer", "namespace": "doc"}},
		"members":      []map[string]any{{"loginId": "a@b.com", "userId": "U1", "display": ""}},
	}}
	mgmt := newTestMgmt(nil, helpers.DoOkWithBody(nil, response))
	res, err := mgmt.Group().LoadAllGroups(context.Background(), "t1")
	require.NoError(t, err)
	require.Len(t, res, 1)
	assert.Equal(t, []descope.GroupMember{{LoginID: "a@b.com", UserID: "U1"}}, res[0].Members)
	res[0].Members = nil
	assertCustomGroup(t, res[0])
}

func TestGroupCreateSuccess(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		require.Equal(t, "/v1/mgmt/group/create", r.URL.Path)
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		require.Equal(t, map[string]any{
			"tenantId":     "t1",
			"name":         "Engineering",
			"description":  "All engineers",
			"roleNames":    []any{"Editor"},
			"userIds":      []any{"U1"},
			"loginIds":     []any{"a@b.com"},
			"fgaRelations": []any{map[string]any{"resource": "doc1", "relationDefinition": "viewer", "namespace": "doc"}},
		}, req)
	}, customGroupResponse()))
	res, err := mgmt.Group().Create(context.Background(), "t1", &descope.GroupRequest{
		Name:         "Engineering",
		Description:  "All engineers",
		RoleNames:    []string{"Editor"},
		UserIDs:      []string{"U1"},
		LoginIDs:     []string{"a@b.com"},
		FGARelations: []*descope.FGAGroupMappingRelation{{Resource: "doc1", RelationDefinition: "viewer", Namespace: "doc"}},
	})
	require.NoError(t, err)
	assertCustomGroup(t, res)
}

func TestGroupCreateNameOnly(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		require.Equal(t, "t1", req["tenantId"])
		require.Equal(t, "Engineering", req["name"])
		require.Empty(t, req["description"])
		require.Empty(t, req["roleNames"])
		require.Empty(t, req["userIds"])
		require.Empty(t, req["loginIds"])
		require.Empty(t, req["fgaRelations"])
	}, map[string]any{"group": map[string]any{"id": "G1", "display": "Engineering", "source": "custom"}}))
	res, err := mgmt.Group().Create(context.Background(), "t1", &descope.GroupRequest{Name: "Engineering"})
	require.NoError(t, err)
	assert.Equal(t, &descope.Group{ID: "G1", Display: "Engineering", Source: "custom"}, res)
}

func TestGroupCreateInvalidArguments(t *testing.T) {
	called := false
	mgmt := newTestMgmt(nil, helpers.DoOk(func(_ *http.Request) { called = true }))
	tests := []struct {
		name     string
		tenantID string
		request  *descope.GroupRequest
		arg      string
	}{
		{name: "missing tenant", request: &descope.GroupRequest{Name: "Engineering"}, arg: "tenantID"},
		{name: "missing request", tenantID: "t1", arg: "groupRequest"},
		{name: "missing name", tenantID: "t1", request: &descope.GroupRequest{Description: "All engineers"}, arg: "groupRequest.Name"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res, err := mgmt.Group().Create(context.Background(), tt.tenantID, tt.request)
			require.ErrorIs(t, err, descope.ErrInvalidArguments)
			require.ErrorContains(t, err, utils.NewInvalidArgumentError(tt.arg).Message)
			assert.Nil(t, res)
		})
	}
	assert.False(t, called)
}

func TestGroupCreateError(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoBadRequest(nil))
	res, err := mgmt.Group().Create(context.Background(), "t1", &descope.GroupRequest{Name: "Engineering"})
	require.Error(t, err)
	assert.Nil(t, res)
}

func TestGroupCreateBadResponse(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoOkWithBody(nil, "not a group"))
	res, err := mgmt.Group().Create(context.Background(), "t1", &descope.GroupRequest{Name: "Engineering"})
	require.Error(t, err)
	assert.Nil(t, res)
}

func TestGroupUpdateSuccess(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		require.Equal(t, "/v1/mgmt/group/update", r.URL.Path)
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		// an update never sends members: the fields are not part of the update request
		require.Equal(t, map[string]any{
			"tenantId":     "t1",
			"groupId":      "G1",
			"name":         "Engineering",
			"description":  "All engineers",
			"roleNames":    []any{"Editor"},
			"fgaRelations": []any{map[string]any{"resource": "doc1", "relationDefinition": "viewer", "namespace": "doc"}},
		}, req)
	}, customGroupResponse()))
	res, err := mgmt.Group().Update(context.Background(), "t1", "G1", &descope.GroupRequest{
		Name:         "Engineering",
		Description:  "All engineers",
		RoleNames:    []string{"Editor"},
		FGARelations: []*descope.FGAGroupMappingRelation{{Resource: "doc1", RelationDefinition: "viewer", Namespace: "doc"}},
	})
	require.NoError(t, err)
	assertCustomGroup(t, res)
}

func TestGroupUpdateInvalidArguments(t *testing.T) {
	called := false
	mgmt := newTestMgmt(nil, helpers.DoOk(func(_ *http.Request) { called = true }))
	tests := []struct {
		name     string
		tenantID string
		groupID  string
		request  *descope.GroupRequest
		arg      string
	}{
		{name: "missing tenant", groupID: "G1", request: &descope.GroupRequest{Name: "Engineering"}, arg: "tenantID"},
		{name: "missing group", tenantID: "t1", request: &descope.GroupRequest{Name: "Engineering"}, arg: "groupID"},
		{name: "missing request", tenantID: "t1", groupID: "G1", arg: "groupRequest"},
		{name: "missing name", tenantID: "t1", groupID: "G1", request: &descope.GroupRequest{}, arg: "groupRequest.Name"},
		{name: "user ids", tenantID: "t1", groupID: "G1", request: &descope.GroupRequest{Name: "Engineering", UserIDs: []string{"U1"}}, arg: "groupRequest.UserIDs and groupRequest.LoginIDs"},
		{name: "login ids", tenantID: "t1", groupID: "G1", request: &descope.GroupRequest{Name: "Engineering", LoginIDs: []string{"a@b.com"}}, arg: "groupRequest.UserIDs and groupRequest.LoginIDs"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res, err := mgmt.Group().Update(context.Background(), tt.tenantID, tt.groupID, tt.request)
			require.ErrorIs(t, err, descope.ErrInvalidArguments)
			require.ErrorContains(t, err, utils.NewInvalidArgumentError(tt.arg).Message)
			assert.Nil(t, res)
		})
	}
	assert.False(t, called)
}

func TestGroupUpdateError(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoBadRequest(nil))
	res, err := mgmt.Group().Update(context.Background(), "t1", "G1", &descope.GroupRequest{Name: "Engineering"})
	require.Error(t, err)
	assert.Nil(t, res)
}

func TestGroupDeleteSuccess(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoOk(func(r *http.Request) {
		require.Equal(t, "/v1/mgmt/group/delete", r.URL.Path)
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		require.Equal(t, map[string]any{"tenantId": "t1", "groupId": "G1"}, req)
	}))
	err := mgmt.Group().Delete(context.Background(), "t1", "G1")
	require.NoError(t, err)
}

func TestGroupDeleteInvalidArguments(t *testing.T) {
	called := false
	mgmt := newTestMgmt(nil, helpers.DoOk(func(_ *http.Request) { called = true }))
	err := mgmt.Group().Delete(context.Background(), "", "G1")
	require.ErrorIs(t, err, descope.ErrInvalidArguments)
	require.ErrorContains(t, err, utils.NewInvalidArgumentError("tenantID").Message)
	err = mgmt.Group().Delete(context.Background(), "t1", "")
	require.ErrorIs(t, err, descope.ErrInvalidArguments)
	require.ErrorContains(t, err, utils.NewInvalidArgumentError("groupID").Message)
	assert.False(t, called)
}

func TestGroupDeleteError(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoBadRequest(nil))
	err := mgmt.Group().Delete(context.Background(), "t1", "G1")
	require.Error(t, err)
}

// groupMembersFuncs are the functions that change the members of a custom group, by their route
func groupMembersFuncs(mgmt *managementService) map[string]func(ctx context.Context, tenantID, groupID string, userIDs, loginIDs []string) (*descope.Group, error) {
	return map[string]func(ctx context.Context, tenantID, groupID string, userIDs, loginIDs []string) (*descope.Group, error){
		"/v1/mgmt/group/update/member/add":    mgmt.Group().AddMembers,
		"/v1/mgmt/group/update/member/remove": mgmt.Group().RemoveMembers,
	}
}

func TestGroupMembersSuccess(t *testing.T) {
	path := ""
	mgmt := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		require.Equal(t, path, r.URL.Path)
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		require.Equal(t, map[string]any{
			"tenantId": "t1",
			"groupId":  "G1",
			"userIds":  []any{"U1", "U2"},
			"loginIds": []any{"a@b.com"},
		}, req)
	}, customGroupResponse()))
	for route, f := range groupMembersFuncs(mgmt) {
		t.Run(route, func(t *testing.T) {
			path = route
			res, err := f(context.Background(), "t1", "G1", []string{"U1", "U2"}, []string{"a@b.com"})
			require.NoError(t, err)
			assertCustomGroup(t, res)
		})
	}
}

func TestGroupMembersByLoginIDsOnly(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		require.Empty(t, req["userIds"])
		require.Equal(t, []any{"a@b.com"}, req["loginIds"])
	}, customGroupResponse()))
	for route, f := range groupMembersFuncs(mgmt) {
		t.Run(route, func(t *testing.T) {
			res, err := f(context.Background(), "t1", "G1", nil, []string{"a@b.com"})
			require.NoError(t, err)
			assertCustomGroup(t, res)
		})
	}
}

func TestGroupMembersInvalidArguments(t *testing.T) {
	called := false
	mgmt := newTestMgmt(nil, helpers.DoOk(func(_ *http.Request) { called = true }))
	for route, f := range groupMembersFuncs(mgmt) {
		t.Run(route, func(t *testing.T) {
			res, err := f(context.Background(), "", "G1", []string{"U1"}, nil)
			require.ErrorIs(t, err, descope.ErrInvalidArguments)
			require.ErrorContains(t, err, utils.NewInvalidArgumentError("tenantID").Message)
			assert.Nil(t, res)
			res, err = f(context.Background(), "t1", "", []string{"U1"}, nil)
			require.ErrorIs(t, err, descope.ErrInvalidArguments)
			require.ErrorContains(t, err, utils.NewInvalidArgumentError("groupID").Message)
			assert.Nil(t, res)
			res, err = f(context.Background(), "t1", "G1", nil, []string{})
			require.ErrorIs(t, err, descope.ErrInvalidArguments)
			require.ErrorContains(t, err, utils.NewInvalidArgumentError("userIDs and loginIDs").Message)
			assert.Nil(t, res)
		})
	}
	assert.False(t, called)
}

func TestGroupMembersError(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoBadRequest(nil))
	for route, f := range groupMembersFuncs(mgmt) {
		t.Run(route, func(t *testing.T) {
			res, err := f(context.Background(), "t1", "G1", []string{"U1"}, nil)
			require.Error(t, err)
			assert.Nil(t, res)
		})
	}
}

// groupRolesFuncs are the functions that change the roles of a custom group, by their route
func groupRolesFuncs(mgmt *managementService) map[string]func(ctx context.Context, tenantID, groupID string, roleNames []string) (*descope.Group, error) {
	return map[string]func(ctx context.Context, tenantID, groupID string, roleNames []string) (*descope.Group, error){
		"/v1/mgmt/group/update/role/add":    mgmt.Group().AddRoles,
		"/v1/mgmt/group/update/role/remove": mgmt.Group().RemoveRoles,
	}
}

func TestGroupRolesSuccess(t *testing.T) {
	path := ""
	mgmt := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		require.Equal(t, path, r.URL.Path)
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		require.Equal(t, map[string]any{
			"tenantId":  "t1",
			"groupId":   "G1",
			"roleNames": []any{"Editor", "Viewer"},
		}, req)
	}, customGroupResponse()))
	for route, f := range groupRolesFuncs(mgmt) {
		t.Run(route, func(t *testing.T) {
			path = route
			res, err := f(context.Background(), "t1", "G1", []string{"Editor", "Viewer"})
			require.NoError(t, err)
			assertCustomGroup(t, res)
		})
	}
}

func TestGroupRolesInvalidArguments(t *testing.T) {
	called := false
	mgmt := newTestMgmt(nil, helpers.DoOk(func(_ *http.Request) { called = true }))
	for route, f := range groupRolesFuncs(mgmt) {
		t.Run(route, func(t *testing.T) {
			res, err := f(context.Background(), "", "G1", []string{"Editor"})
			require.ErrorIs(t, err, descope.ErrInvalidArguments)
			require.ErrorContains(t, err, utils.NewInvalidArgumentError("tenantID").Message)
			assert.Nil(t, res)
			res, err = f(context.Background(), "t1", "", []string{"Editor"})
			require.ErrorIs(t, err, descope.ErrInvalidArguments)
			require.ErrorContains(t, err, utils.NewInvalidArgumentError("groupID").Message)
			assert.Nil(t, res)
			res, err = f(context.Background(), "t1", "G1", nil)
			require.ErrorIs(t, err, descope.ErrInvalidArguments)
			require.ErrorContains(t, err, utils.NewInvalidArgumentError("roleNames").Message)
			assert.Nil(t, res)
		})
	}
	assert.False(t, called)
}

func TestGroupRolesError(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoBadRequest(nil))
	for route, f := range groupRolesFuncs(mgmt) {
		t.Run(route, func(t *testing.T) {
			res, err := f(context.Background(), "t1", "G1", []string{"Editor"})
			require.Error(t, err)
			assert.Nil(t, res)
		})
	}
}

func TestGroupImportSuccess(t *testing.T) {
	response := map[string]any{
		"results": []map[string]any{
			{"tenantId": "t1", "name": "Engineering", "groupId": "G1", "created": true},
			{"tenantId": "t1", "name": "Sales", "groupId": "G2"},
			{"tenantId": "t2", "name": "Support", "failure": "role not found"},
		},
	}
	mgmt := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		require.Equal(t, "/v1/mgmt/group/import", r.URL.Path)
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		require.Equal(t, map[string]any{
			"groups": []any{
				map[string]any{
					"tenantId":    "t1",
					"name":        "Engineering",
					"description": "All engineers",
					"roleNames":   []any{"Editor"},
					"userIds":     []any{"U1"},
					"loginIds":    []any{"a@b.com"},
				},
				// the optional fields that were not set are not sent
				map[string]any{"tenantId": "t1", "name": "Sales"},
				map[string]any{"tenantId": "t2", "name": "Support", "roleNames": []any{"Unknown"}},
			},
		}, req)
	}, response))
	res, err := mgmt.Group().ImportGroups(context.Background(), []*descope.GroupImportRequest{
		{TenantID: "t1", Name: "Engineering", Description: "All engineers", RoleNames: []string{"Editor"}, UserIDs: []string{"U1"}, LoginIDs: []string{"a@b.com"}},
		{TenantID: "t1", Name: "Sales"},
		{TenantID: "t2", Name: "Support", RoleNames: []string{"Unknown"}},
	})
	require.NoError(t, err)
	assert.Equal(t, []*descope.GroupImportResult{
		{TenantID: "t1", Name: "Engineering", GroupID: "G1", Created: true},
		{TenantID: "t1", Name: "Sales", GroupID: "G2"},
		{TenantID: "t2", Name: "Support", Failure: "role not found"},
	}, res)
}

func TestGroupImportInvalidArguments(t *testing.T) {
	called := false
	mgmt := newTestMgmt(nil, helpers.DoOk(func(_ *http.Request) { called = true }))
	for name, groups := range map[string][]*descope.GroupImportRequest{
		"no groups":    nil,
		"empty groups": {},
		"nil group":    {{TenantID: "t1", Name: "Engineering"}, nil},
	} {
		t.Run(name, func(t *testing.T) {
			res, err := mgmt.Group().ImportGroups(context.Background(), groups)
			require.ErrorIs(t, err, descope.ErrInvalidArguments)
			require.ErrorContains(t, err, utils.NewInvalidArgumentError("groups").Message)
			assert.Nil(t, res)
		})
	}
	assert.False(t, called)
}

func TestGroupImportError(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoBadRequest(nil))
	res, err := mgmt.Group().ImportGroups(context.Background(), []*descope.GroupImportRequest{{TenantID: "t1", Name: "Engineering"}})
	require.Error(t, err)
	assert.Nil(t, res)
}

func TestGroupImportBadResponse(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoOkWithBody(nil, "not results"))
	res, err := mgmt.Group().ImportGroups(context.Background(), []*descope.GroupImportRequest{{TenantID: "t1", Name: "Engineering"}})
	require.Error(t, err)
	assert.Nil(t, res)
}
