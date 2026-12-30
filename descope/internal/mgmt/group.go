package mgmt

import (
	"context"

	"github.com/descope/go-sdk/descope"
	"github.com/descope/go-sdk/descope/api"
	"github.com/descope/go-sdk/descope/internal/utils"
	"github.com/descope/go-sdk/descope/sdk"
)

type group struct {
	managementBase
}

var _ sdk.Group = &group{}

func (r *group) LoadAllGroups(ctx context.Context, tenantID string) ([]*descope.Group, error) {
	return r.LoadAllGroupsWithSSOID(ctx, tenantID, "")
}

func (r *group) LoadAllGroupsWithSSOID(ctx context.Context, tenantID, ssoID string) ([]*descope.Group, error) {
	if tenantID == "" {
		return nil, utils.NewInvalidArgumentError("tenantID")
	}
	body := map[string]any{
		"tenantId": tenantID,
	}
	addSSOIDToGroupRequest(body, ssoID)
	res, err := r.client.DoPostRequest(ctx, api.Routes.ManagementGroupLoadAllGroups(), body, nil, "")
	if err != nil {
		return nil, err
	}
	return unmarshalGroupsResponse(res)
}

func (r *group) LoadAllGroupsForMembers(ctx context.Context, tenantID string, userIDs, loginIDs []string) ([]*descope.Group, error) {
	return r.LoadAllGroupsForMembersWithSSOID(ctx, tenantID, userIDs, loginIDs, "")
}

func (r *group) LoadAllGroupsForMembersWithSSOID(ctx context.Context, tenantID string, userIDs, loginIDs []string, ssoID string) ([]*descope.Group, error) {
	if tenantID == "" {
		return nil, utils.NewInvalidArgumentError("tenantID")
	}
	if len(userIDs) == 0 && len(loginIDs) == 0 {
		return nil, utils.NewInvalidArgumentError("userIDs and loginIDs")
	}
	body := map[string]any{
		"tenantId": tenantID,
		"loginIds": loginIDs,
		"userIds":  userIDs,
	}
	addSSOIDToGroupRequest(body, ssoID)
	res, err := r.client.DoPostRequest(ctx, api.Routes.ManagementGroupLoadAllGroupsForMember(), body, nil, "")
	if err != nil {
		return nil, err
	}
	return unmarshalGroupsResponse(res)
}

func (r *group) LoadAllGroupMembers(ctx context.Context, tenantID, groupID string) ([]*descope.Group, error) {
	return r.LoadAllGroupMembersWithSSOID(ctx, tenantID, groupID, "")
}

func (r *group) LoadAllGroupMembersWithSSOID(ctx context.Context, tenantID, groupID, ssoID string) ([]*descope.Group, error) {
	if tenantID == "" {
		return nil, utils.NewInvalidArgumentError("tenantID")
	}
	if groupID == "" {
		return nil, utils.NewInvalidArgumentError("groupID")
	}
	body := map[string]any{
		"tenantId": tenantID,
		"groupId":  groupID,
	}
	addSSOIDToGroupRequest(body, ssoID)
	res, err := r.client.DoPostRequest(ctx, api.Routes.ManagementGroupLoadAllGroupMembers(), body, nil, "")
	if err != nil {
		return nil, err
	}
	return unmarshalGroupsResponse(res)
}

func (r *group) Create(ctx context.Context, tenantID string, groupRequest *descope.GroupRequest) (*descope.Group, error) {
	if tenantID == "" {
		return nil, utils.NewInvalidArgumentError("tenantID")
	}
	if groupRequest == nil {
		return nil, utils.NewInvalidArgumentError("groupRequest")
	}
	if groupRequest.Name == "" {
		return nil, utils.NewInvalidArgumentError("groupRequest.Name")
	}
	body := map[string]any{
		"tenantId":     tenantID,
		"name":         groupRequest.Name,
		"description":  groupRequest.Description,
		"roleNames":    groupRequest.RoleNames,
		"userIds":      groupRequest.UserIDs,
		"loginIds":     groupRequest.LoginIDs,
		"fgaRelations": groupRequest.FGARelations,
	}
	res, err := r.client.DoPostRequest(ctx, api.Routes.ManagementGroupCreate(), body, nil, "")
	if err != nil {
		return nil, err
	}
	return unmarshalGroupResponse(res)
}

func (r *group) Update(ctx context.Context, tenantID, groupID string, groupRequest *descope.GroupRequest) (*descope.Group, error) {
	if tenantID == "" {
		return nil, utils.NewInvalidArgumentError("tenantID")
	}
	if groupID == "" {
		return nil, utils.NewInvalidArgumentError("groupID")
	}
	if groupRequest == nil {
		return nil, utils.NewInvalidArgumentError("groupRequest")
	}
	if groupRequest.Name == "" {
		return nil, utils.NewInvalidArgumentError("groupRequest.Name")
	}
	// an update never changes the members, so fail instead of silently dropping them
	if len(groupRequest.UserIDs) > 0 || len(groupRequest.LoginIDs) > 0 {
		return nil, utils.NewInvalidArgumentError("groupRequest.UserIDs and groupRequest.LoginIDs")
	}
	body := map[string]any{
		"tenantId":     tenantID,
		"groupId":      groupID,
		"name":         groupRequest.Name,
		"description":  groupRequest.Description,
		"roleNames":    groupRequest.RoleNames,
		"fgaRelations": groupRequest.FGARelations,
	}
	res, err := r.client.DoPostRequest(ctx, api.Routes.ManagementGroupUpdate(), body, nil, "")
	if err != nil {
		return nil, err
	}
	return unmarshalGroupResponse(res)
}

func (r *group) Delete(ctx context.Context, tenantID, groupID string) error {
	if tenantID == "" {
		return utils.NewInvalidArgumentError("tenantID")
	}
	if groupID == "" {
		return utils.NewInvalidArgumentError("groupID")
	}
	body := map[string]any{
		"tenantId": tenantID,
		"groupId":  groupID,
	}
	_, err := r.client.DoPostRequest(ctx, api.Routes.ManagementGroupDelete(), body, nil, "")
	return err
}

func (r *group) AddMembers(ctx context.Context, tenantID, groupID string, userIDs, loginIDs []string) (*descope.Group, error) {
	return r.updateMembers(ctx, api.Routes.ManagementGroupAddMembers(), tenantID, groupID, userIDs, loginIDs)
}

func (r *group) RemoveMembers(ctx context.Context, tenantID, groupID string, userIDs, loginIDs []string) (*descope.Group, error) {
	return r.updateMembers(ctx, api.Routes.ManagementGroupRemoveMembers(), tenantID, groupID, userIDs, loginIDs)
}

func (r *group) updateMembers(ctx context.Context, route, tenantID, groupID string, userIDs, loginIDs []string) (*descope.Group, error) {
	if tenantID == "" {
		return nil, utils.NewInvalidArgumentError("tenantID")
	}
	if groupID == "" {
		return nil, utils.NewInvalidArgumentError("groupID")
	}
	if len(userIDs) == 0 && len(loginIDs) == 0 {
		return nil, utils.NewInvalidArgumentError("userIDs and loginIDs")
	}
	body := map[string]any{
		"tenantId": tenantID,
		"groupId":  groupID,
		"userIds":  userIDs,
		"loginIds": loginIDs,
	}
	res, err := r.client.DoPostRequest(ctx, route, body, nil, "")
	if err != nil {
		return nil, err
	}
	return unmarshalGroupResponse(res)
}

func (r *group) AddRoles(ctx context.Context, tenantID, groupID string, roleNames []string) (*descope.Group, error) {
	return r.updateRoles(ctx, api.Routes.ManagementGroupAddRoles(), tenantID, groupID, roleNames)
}

func (r *group) RemoveRoles(ctx context.Context, tenantID, groupID string, roleNames []string) (*descope.Group, error) {
	return r.updateRoles(ctx, api.Routes.ManagementGroupRemoveRoles(), tenantID, groupID, roleNames)
}

func (r *group) updateRoles(ctx context.Context, route, tenantID, groupID string, roleNames []string) (*descope.Group, error) {
	if tenantID == "" {
		return nil, utils.NewInvalidArgumentError("tenantID")
	}
	if groupID == "" {
		return nil, utils.NewInvalidArgumentError("groupID")
	}
	if len(roleNames) == 0 {
		return nil, utils.NewInvalidArgumentError("roleNames")
	}
	body := map[string]any{
		"tenantId":  tenantID,
		"groupId":   groupID,
		"roleNames": roleNames,
	}
	res, err := r.client.DoPostRequest(ctx, route, body, nil, "")
	if err != nil {
		return nil, err
	}
	return unmarshalGroupResponse(res)
}

func (r *group) ImportGroups(ctx context.Context, groups []*descope.GroupImportRequest) ([]*descope.GroupImportResult, error) {
	if len(groups) == 0 {
		return nil, utils.NewInvalidArgumentError("groups")
	}
	// the fields of each group are validated by the server, which reports a group that is not
	// valid in its own result without failing the others
	for _, g := range groups {
		if g == nil {
			return nil, utils.NewInvalidArgumentError("groups")
		}
	}
	body := map[string]any{"groups": groups}
	res, err := r.client.DoPostRequest(ctx, api.Routes.ManagementGroupImport(), body, nil, "")
	if err != nil {
		return nil, err
	}
	pres := struct {
		Results []*descope.GroupImportResult `json:"results"`
	}{}
	if err = utils.Unmarshal([]byte(res.BodyStr), &pres); err != nil {
		return nil, err
	}
	return pres.Results, nil
}

// addSSOIDToGroupRequest sets the ssoId filter only when one was given: the management gateway
// rejects unknown request fields, so omitting it keeps the unfiltered methods compatible with
// backends that predate the ssoId filter.
func addSSOIDToGroupRequest(body map[string]any, ssoID string) {
	if ssoID != "" {
		body["ssoId"] = ssoID
	}
}

func unmarshalGroupResponse(res *api.HTTPResponse) (*descope.Group, error) {
	pres := struct {
		Group *descope.Group `json:"group"`
	}{}
	if err := utils.Unmarshal([]byte(res.BodyStr), &pres); err != nil {
		return nil, err
	}
	return pres.Group, nil
}

func unmarshalGroupsResponse(res *api.HTTPResponse) ([]*descope.Group, error) {
	var groups []*descope.Group
	err := utils.Unmarshal([]byte(res.BodyStr), &groups)
	if err != nil {
		// notest
		return nil, err
	}
	return groups, nil
}
