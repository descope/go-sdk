package mgmt

import (
	"context"
	"encoding/json"
	"strconv"
	"time"

	"github.com/descope/go-sdk/descope"
	"github.com/descope/go-sdk/descope/api"
	"github.com/descope/go-sdk/descope/internal/utils"
	"github.com/descope/go-sdk/descope/sdk"
)

type user struct {
	managementBase
}

var _ sdk.User = &user{}

type createUserRequest struct {
	loginID            string
	email              string
	phone              string
	name               string
	givenName          string
	middleName         string
	familyName         string
	picture            string
	roles              []string
	tenants            []*descope.AssociatedTenant
	invite             bool
	templateID         string
	test               bool
	customAttributes   map[string]any
	verifiedEmail      *bool
	verifiedPhone      *bool
	additionalLoginIDs []string
	options            *descope.InviteOptions
	ssoAppIDs          []string
	familyAssociations []*descope.AssociatedFamily
	strict             bool
}

func (u *user) Create(ctx context.Context, loginID string, user *descope.UserRequest) (*descope.UserResponse, error) {
	if user == nil {
		user = &descope.UserRequest{}
	}
	return u.create(ctx, loginID, user.Email, user.Phone, user.Name, user.GivenName, user.MiddleName, user.FamilyName, user.Picture, user.Roles, user.Tenants, false, false, user.CustomAttributes, user.VerifiedEmail, user.VerifiedPhone, user.AdditionalLoginIDs, nil, user.SSOAppIDs, user.FamilyAssociations, user.Strict)
}

func (u *user) CreateTestUser(ctx context.Context, loginID string, user *descope.UserRequest) (*descope.UserResponse, error) {
	if user == nil {
		user = &descope.UserRequest{}
	}
	return u.create(ctx, loginID, user.Email, user.Phone, user.Name, user.GivenName, user.MiddleName, user.FamilyName, user.Picture, user.Roles, user.Tenants, false, true, user.CustomAttributes, user.VerifiedEmail, user.VerifiedPhone, user.AdditionalLoginIDs, nil, user.SSOAppIDs, user.FamilyAssociations, user.Strict)
}

func (u *user) CreateBatch(ctx context.Context, users []*descope.BatchUser) (*descope.UsersBatchResponse, error) {
	if users == nil {
		users = []*descope.BatchUser{} // notest
	}
	return u.createBatch(ctx, users, nil)
}

func (u *user) Invite(ctx context.Context, loginIDOrUserID string, user *descope.UserRequest, options *descope.InviteOptions) (*descope.UserResponse, error) {
	if user == nil {
		user = &descope.UserRequest{}
	}
	return u.create(ctx, loginIDOrUserID, user.Email, user.Phone, user.Name, user.GivenName, user.MiddleName, user.FamilyName, user.Picture, user.Roles, user.Tenants, true, false, user.CustomAttributes, user.VerifiedEmail, user.VerifiedPhone, user.AdditionalLoginIDs, options, user.SSOAppIDs, user.FamilyAssociations, user.Strict)
}

func (u *user) InviteBatch(ctx context.Context, users []*descope.BatchUser, options *descope.InviteOptions) (*descope.UsersBatchResponse, error) {
	if users == nil {
		users = []*descope.BatchUser{} // notest
	}
	return u.createBatch(ctx, users, options)
}

func (u *user) create(ctx context.Context, loginID, email, phone, displayName, givenName, middleName, familyName, picture string, roles []string, tenants []*descope.AssociatedTenant, invite, test bool, customAttributes map[string]any, verifiedEmail *bool, verifiedPhone *bool, additionalLoginIDs []string, options *descope.InviteOptions, ssoAppIDs []string, familyAssociations []*descope.AssociatedFamily, strict bool) (*descope.UserResponse, error) {
	if loginID == "" {
		return nil, utils.NewInvalidArgumentError("loginID")
	}
	var templateID string
	if options != nil {
		templateID = options.TemplateID
	}
	req := makeCreateUserRequest(&createUserRequest{
		loginID:            loginID,
		email:              email,
		phone:              phone,
		name:               displayName,
		givenName:          givenName,
		middleName:         middleName,
		familyName:         familyName,
		picture:            picture,
		roles:              roles,
		tenants:            tenants,
		invite:             invite,
		templateID:         templateID,
		test:               test,
		customAttributes:   customAttributes,
		verifiedEmail:      verifiedEmail,
		verifiedPhone:      verifiedPhone,
		additionalLoginIDs: additionalLoginIDs,
		options:            options,
		ssoAppIDs:          ssoAppIDs,
		familyAssociations: familyAssociations,
		strict:             strict,
	})

	var res *api.HTTPResponse
	var err error
	if test {
		res, err = u.client.DoPostRequest(ctx, api.Routes.ManagementTestUserCreate(), req, nil, "")
	} else {
		res, err = u.client.DoPostRequest(ctx, api.Routes.ManagementUserCreate(), req, nil, "")
	}

	if err != nil {
		return nil, err
	}
	return unmarshalUserResponse(res)
}

func (u *user) createBatch(ctx context.Context, users []*descope.BatchUser, options *descope.InviteOptions) (*descope.UsersBatchResponse, error) {
	req, err := makeCreateUsersBatchRequest(users, options)
	if err != nil {
		return nil, err
	}
	res, err := u.client.DoPostRequest(ctx, api.Routes.ManagementUserCreateBatch(), req, nil, "")
	if err != nil {
		return nil, err
	}
	return unmarshalUserBatchResponse(res)
}

func (u *user) Update(ctx context.Context, loginIDOrUserID string, user *descope.UserRequest) (*descope.UserResponse, error) {
	if loginIDOrUserID == "" {
		return nil, utils.NewInvalidArgumentError("loginIDOrUserID")
	}
	if user == nil {
		user = &descope.UserRequest{}
	}
	req := makeUpdateUserRequest(&createUserRequest{
		loginID:            loginIDOrUserID,
		email:              user.Email,
		phone:              user.Phone,
		name:               user.Name,
		givenName:          user.GivenName,
		middleName:         user.MiddleName,
		familyName:         user.FamilyName,
		picture:            user.Picture,
		roles:              user.Roles,
		tenants:            user.Tenants,
		customAttributes:   user.CustomAttributes,
		verifiedEmail:      user.VerifiedEmail,
		verifiedPhone:      user.VerifiedPhone,
		additionalLoginIDs: user.AdditionalLoginIDs,
		ssoAppIDs:          user.SSOAppIDs,
		familyAssociations: user.FamilyAssociations,
		strict:             user.Strict,
	})
	// Update replaces the user's family memberships, so always send the (possibly empty) list, like userTenants
	req["familyAssociations"] = makeAssociatedFamilyList(user.FamilyAssociations)
	res, err := u.client.DoPostRequest(ctx, api.Routes.ManagementUserUpdate(), req, nil, "")
	if err != nil {
		return nil, err
	}
	return unmarshalUserResponse(res)
}

func (u *user) Patch(ctx context.Context, loginIDOrUserID string, user *descope.PatchUserRequest) (*descope.UserResponse, error) {
	if loginIDOrUserID == "" {
		return nil, utils.NewInvalidArgumentError("loginIDOrUserID")
	}
	if user == nil {
		return nil, utils.NewInvalidArgumentError("user")
	}
	req := makePatchUserRequest(loginIDOrUserID, user)
	res, err := u.client.DoPatchRequest(ctx, api.Routes.ManagementUserPatch(), req, nil, "")
	if err != nil {
		return nil, err
	}
	return unmarshalUserResponse(res)
}

func (u *user) PatchBatch(ctx context.Context, users []*descope.PatchUserBatchRequest) (*descope.UsersBatchResponse, error) {
	if users == nil {
		users = []*descope.PatchUserBatchRequest{} // notest
	}
	req, err := makePatchUsersBatchRequest(users)
	if err != nil {
		return nil, err
	}
	res, err := u.client.DoPatchRequest(ctx, api.Routes.ManagementUserPatchBatch(), req, nil, "")
	if err != nil {
		return nil, err
	}
	return unmarshalUserBatchResponse(res)
}

func (u *user) Delete(ctx context.Context, loginIDOrUserID string) error {
	if loginIDOrUserID == "" {
		return utils.NewInvalidArgumentError("loginIDOrUserID")
	}
	return u.delete(ctx, loginIDOrUserID, "")
}

func (u *user) DeleteBatch(ctx context.Context, userIDs []string) error {
	if len(userIDs) == 0 {
		return utils.NewInvalidArgumentError("userIDs")
	}
	body := map[string]any{"userIds": userIDs}
	_, err := u.client.DoPostRequest(ctx, api.Routes.ManagementUserDeleteBatch(), body, nil, "")
	return err
}

func (u *user) GetCustomAttributes(ctx context.Context) ([]*descope.CustomAttribute, error) {
	return getCustomAttributes(ctx, u.client, api.Routes.ManagementUserCustomAttributes())
}

func (u *user) CreateCustomAttributes(ctx context.Context, attributes []*descope.CustomAttribute) ([]*descope.CustomAttribute, error) {
	return createCustomAttributes(ctx, u.client, api.Routes.ManagementUserCustomAttributeCreate(), attributes)
}

func (u *user) DeleteCustomAttributes(ctx context.Context, names []string) ([]*descope.CustomAttribute, error) {
	return deleteCustomAttributes(ctx, u.client, api.Routes.ManagementUserCustomAttributeDelete(), names)
}

func (u *user) GetFamilyScopedCustomAttributes(ctx context.Context) ([]*descope.CustomAttribute, error) {
	return getCustomAttributes(ctx, u.client, api.Routes.ManagementUserFamilyScopedCustomAttributes())
}

func (u *user) CreateFamilyScopedCustomAttributes(ctx context.Context, attributes []*descope.CustomAttribute) ([]*descope.CustomAttribute, error) {
	return createCustomAttributes(ctx, u.client, api.Routes.ManagementUserFamilyScopedCustomAttributeCreate(), attributes)
}

func (u *user) DeleteFamilyScopedCustomAttributes(ctx context.Context, names []string) ([]*descope.CustomAttribute, error) {
	return deleteCustomAttributes(ctx, u.client, api.Routes.ManagementUserFamilyScopedCustomAttributeDelete(), names)
}

// Deprecated
func (u *user) DeleteByUserID(ctx context.Context, userID string) error {
	if userID == "" {
		return utils.NewInvalidArgumentError("userID")
	}
	return u.delete(ctx, "", userID)
}

func (u *user) delete(ctx context.Context, loginID, userID string) error {
	req := map[string]any{"loginId": loginID, "userId": userID}
	_, err := u.client.DoPostRequest(ctx, api.Routes.ManagementUserDelete(), req, nil, "")
	return err
}

func (u *user) DeleteAllTestUsers(ctx context.Context) error {
	_, err := u.client.DoDeleteRequest(ctx, api.Routes.ManagementUserDeleteAllTestUsers(), nil, "")
	return err
}

func (u *user) Import(ctx context.Context, source string, users, hashes []byte, dryrun bool) (*descope.UserImportResponse, error) {
	if source == "" {
		return nil, utils.NewInvalidArgumentError("source")
	}
	req := map[string]any{
		"source": source,
		"dryrun": dryrun,
	}
	if len(users) > 0 {
		req["users"] = users
	}
	if len(hashes) > 0 {
		req["hashes"] = hashes
	}
	res, err := u.client.DoPostRequest(ctx, api.Routes.ManagementUserImport(), req, nil, "")
	if err != nil {
		return nil, err
	}
	return unmarshalUserImportResponse(res)
}

func (u *user) Load(ctx context.Context, loginIDOrUserID string) (*descope.UserResponse, error) {
	if loginIDOrUserID == "" {
		return nil, utils.NewInvalidArgumentError("loginIDOrUserID")
	}
	return u.load(ctx, loginIDOrUserID, "")
}

func (u *user) LoadUsers(ctx context.Context, userIDs []string, includeInvalidUsers bool) ([]*descope.UserResponse, int, error) {
	if len(userIDs) == 0 {
		return nil, 0, utils.NewInvalidArgumentError("userIDs")
	}
	req := map[string]any{
		"userIds":             userIDs,
		"includeInvalidUsers": includeInvalidUsers,
	}

	res, err := u.client.DoPostRequest(ctx, api.Routes.ManagementUsersLoad(), req, nil, "")
	if err != nil {
		return nil, 0, err
	}
	return unmarshalUserSearchAllResponse(res)
}

// Deprecated
func (u *user) LoadByUserID(ctx context.Context, userID string) (*descope.UserResponse, error) {
	if userID == "" {
		return nil, utils.NewInvalidArgumentError("userID")
	}
	return u.load(ctx, "", userID)
}

func (u *user) load(ctx context.Context, loginID, userID string) (*descope.UserResponse, error) {
	req := &api.HTTPRequest{
		QueryParams: map[string]string{"loginId": loginID, "userId": userID},
	}
	res, err := u.client.DoGetRequest(ctx, api.Routes.ManagementUserLoad(), req, "")
	if err != nil {
		return nil, err
	}
	return unmarshalUserResponse(res)
}

func (u *user) SearchAll(ctx context.Context, options *descope.UserSearchOptions) ([]*descope.UserResponse, int, error) {
	return u.searchAll(ctx, options, false)
}

func (u *user) SearchAllTestUsers(ctx context.Context, options *descope.UserSearchOptions) ([]*descope.UserResponse, int, error) {
	// Init empty options if non given
	if options == nil {
		options = &descope.UserSearchOptions{}
	}
	options.WithTestUsers = true
	options.TestUsersOnly = true
	return u.searchAll(ctx, options, true)
}

func (u *user) searchAll(ctx context.Context, options *descope.UserSearchOptions, useTestEndpoint bool) ([]*descope.UserResponse, int, error) {
	// Init empty options if non given
	if options == nil {
		options = &descope.UserSearchOptions{}
	}

	// Make sure limit is non-negative
	if options.Limit < 0 {
		return nil, 0, utils.NewInvalidArgumentError("limit")
	}

	// Make sure page is non-negative
	if options.Page < 0 {
		return nil, 0, utils.NewInvalidArgumentError("page")
	}

	req := makeSearchAllRequest(options)

	var res *api.HTTPResponse
	var err error
	if useTestEndpoint {
		res, err = u.client.DoPostRequest(ctx, api.Routes.ManagementTestUserSearchAll(), req, nil, "")
	} else {
		res, err = u.client.DoPostRequest(ctx, api.Routes.ManagementUserSearchAll(), req, nil, "")
	}
	if err != nil {
		return nil, 0, err
	}
	return unmarshalUserSearchAllResponse(res)
}

func (u *user) Activate(ctx context.Context, loginIDOrUserID string) (*descope.UserResponse, error) {
	return u.updateStatus(ctx, loginIDOrUserID, "enabled")
}

func (u *user) Deactivate(ctx context.Context, loginIDOrUserID string) (*descope.UserResponse, error) {
	return u.updateStatus(ctx, loginIDOrUserID, "disabled")
}

func (u *user) updateStatus(ctx context.Context, loginIDOrUserID string, status string) (*descope.UserResponse, error) {
	if loginIDOrUserID == "" {
		return nil, utils.NewInvalidArgumentError("loginIDOrUserID")
	}
	req := map[string]any{"loginId": loginIDOrUserID, "status": status}
	res, err := u.client.DoPostRequest(ctx, api.Routes.ManagementUserUpdateStatus(), req, nil, "")
	if err != nil {
		return nil, err
	}
	return unmarshalUserResponse(res)
}

func (u *user) UpdateLoginID(ctx context.Context, loginID, newLoginID string) (*descope.UserResponse, error) {
	if loginID == "" {
		return nil, utils.NewInvalidArgumentError("loginID")
	}
	req := map[string]any{"loginId": loginID, "newLoginId": newLoginID}
	res, err := u.client.DoPostRequest(ctx, api.Routes.ManagementUserUpdateLoginID(), req, nil, "")
	if err != nil {
		return nil, err
	}
	return unmarshalUserResponse(res)
}

func (u *user) UpdateEmail(ctx context.Context, loginIDOrUserID, email string, isVerified bool, failOnConflict bool) (*descope.UserResponse, error) {
	if loginIDOrUserID == "" {
		return nil, utils.NewInvalidArgumentError("loginIDOrUserID")
	}
	req := map[string]any{"loginId": loginIDOrUserID, "email": email, "verified": isVerified, "failOnConflict": failOnConflict}
	res, err := u.client.DoPostRequest(ctx, api.Routes.ManagementUserUpdateEmail(), req, nil, "")
	if err != nil {
		return nil, err
	}
	return unmarshalUserResponse(res)
}

func (u *user) UpdatePhone(ctx context.Context, loginIDOrUserID, phone string, isVerified bool, failOnConflict bool) (*descope.UserResponse, error) {
	if loginIDOrUserID == "" {
		return nil, utils.NewInvalidArgumentError("loginIDOrUserID")
	}
	req := map[string]any{"loginId": loginIDOrUserID, "phone": phone, "verified": isVerified, "failOnConflict": failOnConflict}
	res, err := u.client.DoPostRequest(ctx, api.Routes.ManagementUserUpdatePhone(), req, nil, "")
	if err != nil {
		return nil, err
	}
	return unmarshalUserResponse(res)
}

func (u *user) UpdateRecoveryEmail(ctx context.Context, loginIDOrUserID, recoveryEmail string, isVerified bool) (*descope.UserResponse, error) {
	if loginIDOrUserID == "" {
		return nil, utils.NewInvalidArgumentError("loginIDOrUserID")
	}
	req := map[string]any{"loginId": loginIDOrUserID, "recoveryEmail": recoveryEmail, "verified": isVerified}
	res, err := u.client.DoPostRequest(ctx, api.Routes.ManagementUserUpdateRecoveryEmail(), req, nil, "")
	if err != nil {
		return nil, err
	}
	return unmarshalUserResponse(res)
}

func (u *user) UpdateRecoveryPhone(ctx context.Context, loginIDOrUserID, recoveryPhone string, isVerified bool) (*descope.UserResponse, error) {
	if loginIDOrUserID == "" {
		return nil, utils.NewInvalidArgumentError("loginIDOrUserID")
	}
	req := map[string]any{"loginId": loginIDOrUserID, "recoveryPhone": recoveryPhone, "verified": isVerified}
	res, err := u.client.DoPostRequest(ctx, api.Routes.ManagementUserUpdateRecoveryPhone(), req, nil, "")
	if err != nil {
		return nil, err
	}
	return unmarshalUserResponse(res)
}

func (u *user) UpdateDisplayName(ctx context.Context, loginIDOrUserID, displayName string) (*descope.UserResponse, error) {
	if loginIDOrUserID == "" {
		return nil, utils.NewInvalidArgumentError("loginIDOrUserID")
	}
	req := map[string]any{"loginId": loginIDOrUserID, "displayName": displayName}
	res, err := u.client.DoPostRequest(ctx, api.Routes.ManagementUserUpdateDisplayName(), req, nil, "")
	if err != nil {
		return nil, err
	}
	return unmarshalUserResponse(res)
}

func (u *user) UpdateUserNames(ctx context.Context, loginIDOrUserID, givenName, middleName, familyName string) (*descope.UserResponse, error) {
	if loginIDOrUserID == "" {
		return nil, utils.NewInvalidArgumentError("loginIDOrUserID")
	}
	req := map[string]any{"loginId": loginIDOrUserID, "givenName": givenName, "middleName": middleName, "familyName": familyName}
	res, err := u.client.DoPostRequest(ctx, api.Routes.ManagementUserUpdateDisplayName(), req, nil, "")
	if err != nil {
		return nil, err
	}
	return unmarshalUserResponse(res)
}

func (u *user) UpdatePicture(ctx context.Context, loginIDOrUserID, picture string) (*descope.UserResponse, error) {
	if loginIDOrUserID == "" {
		return nil, utils.NewInvalidArgumentError("loginIDOrUserID")
	}
	req := map[string]any{"loginId": loginIDOrUserID, "picture": picture}
	res, err := u.client.DoPostRequest(ctx, api.Routes.ManagementUserUpdatePicture(), req, nil, "")
	if err != nil {
		return nil, err
	}
	return unmarshalUserResponse(res)
}

func (u *user) UpdateCustomAttribute(ctx context.Context, loginIDOrUserID, key string, value any) (*descope.UserResponse, error) {
	if loginIDOrUserID == "" {
		return nil, utils.NewInvalidArgumentError("loginIDOrUserID")
	}
	if key == "" {
		return nil, utils.NewInvalidArgumentError("key")
	}
	req := map[string]any{"loginId": loginIDOrUserID, "attributeKey": key, "attributeValue": value}
	res, err := u.client.DoPostRequest(ctx, api.Routes.ManagementUserUpdateCustomAttribute(), req, nil, "")
	if err != nil {
		return nil, err
	}
	return unmarshalUserResponse(res)
}

func (u *user) SetRoles(ctx context.Context, loginIDOrUserID string, roles []string) (*descope.UserResponse, error) {
	if loginIDOrUserID == "" {
		return nil, utils.NewInvalidArgumentError("loginIDOrUserID")
	}
	req := makeUpdateUserRolesRequest(loginIDOrUserID, "", roles)
	res, err := u.client.DoPostRequest(ctx, api.Routes.ManagementUserSetRole(), req, nil, "")
	if err != nil {
		return nil, err
	}
	return unmarshalUserResponse(res)
}

func (u *user) AddRoles(ctx context.Context, loginIDOrUserID string, roles []string) (*descope.UserResponse, error) {
	if loginIDOrUserID == "" {
		return nil, utils.NewInvalidArgumentError("loginIDOrUserID")
	}
	req := makeUpdateUserRolesRequest(loginIDOrUserID, "", roles)
	res, err := u.client.DoPostRequest(ctx, api.Routes.ManagementUserAddRole(), req, nil, "")
	if err != nil {
		return nil, err
	}
	return unmarshalUserResponse(res)
}

func (u *user) RemoveRoles(ctx context.Context, loginIDOrUserID string, roles []string) (*descope.UserResponse, error) {
	if loginIDOrUserID == "" {
		return nil, utils.NewInvalidArgumentError("loginIDOrUserID")
	}
	req := makeUpdateUserRolesRequest(loginIDOrUserID, "", roles)
	res, err := u.client.DoPostRequest(ctx, api.Routes.ManagementUserRemoveRole(), req, nil, "")
	if err != nil {
		return nil, err
	}
	return unmarshalUserResponse(res)
}

func (u *user) AddSSOApps(ctx context.Context, loginIDOrUserID string, ssoAppIDs []string) (*descope.UserResponse, error) {
	if loginIDOrUserID == "" {
		return nil, utils.NewInvalidArgumentError("loginIDOrUserID")
	}
	req := makeUpdateUserSSOAppsRequest(loginIDOrUserID, ssoAppIDs)
	res, err := u.client.DoPostRequest(ctx, api.Routes.ManagementUserAddSSOApps(), req, nil, "")
	if err != nil {
		return nil, err
	}
	return unmarshalUserResponse(res)
}

func (u *user) SetSSOApps(ctx context.Context, loginIDOrUserID string, ssoAppIDs []string) (*descope.UserResponse, error) {
	if loginIDOrUserID == "" {
		return nil, utils.NewInvalidArgumentError("loginIDOrUserID")
	}
	req := makeUpdateUserSSOAppsRequest(loginIDOrUserID, ssoAppIDs)
	res, err := u.client.DoPostRequest(ctx, api.Routes.ManagementUserSetSSOApps(), req, nil, "")
	if err != nil {
		return nil, err
	}
	return unmarshalUserResponse(res)
}

func (u *user) RemoveSSOApps(ctx context.Context, loginIDOrUserID string, ssoAppIDs []string) (*descope.UserResponse, error) {
	if loginIDOrUserID == "" {
		return nil, utils.NewInvalidArgumentError("loginIDOrUserID")
	}
	req := makeUpdateUserSSOAppsRequest(loginIDOrUserID, ssoAppIDs)
	res, err := u.client.DoPostRequest(ctx, api.Routes.ManagementUserRemoveSSOApps(), req, nil, "")
	if err != nil {
		return nil, err
	}
	return unmarshalUserResponse(res)
}

func (u *user) AddTenant(ctx context.Context, loginIDOrUserID string, tenantID string) (*descope.UserResponse, error) {
	if loginIDOrUserID == "" {
		return nil, utils.NewInvalidArgumentError("loginIDOrUserID")
	}
	req := makeUpdateUserTenantRequest(loginIDOrUserID, tenantID)
	res, err := u.client.DoPostRequest(ctx, api.Routes.ManagementUserAddTenant(), req, nil, "")
	if err != nil {
		return nil, err
	}
	return unmarshalUserResponse(res)
}

func (u *user) RemoveTenant(ctx context.Context, loginIDOrUserID string, tenantID string) (*descope.UserResponse, error) {
	if loginIDOrUserID == "" {
		return nil, utils.NewInvalidArgumentError("loginIDOrUserID")
	}
	req := makeUpdateUserTenantRequest(loginIDOrUserID, tenantID)
	res, err := u.client.DoPostRequest(ctx, api.Routes.ManagementUserRemoveTenant(), req, nil, "")
	if err != nil {
		return nil, err
	}
	return unmarshalUserResponse(res)
}

func (u *user) AddFamilies(ctx context.Context, loginIDOrUserID string, familyAssociations []*descope.AssociatedFamily) (*descope.UserResponse, error) {
	if loginIDOrUserID == "" {
		return nil, utils.NewInvalidArgumentError("loginIDOrUserID")
	}
	if len(familyAssociations) == 0 {
		return nil, utils.NewInvalidArgumentError("familyAssociations")
	}
	req := map[string]any{
		"loginId":            loginIDOrUserID,
		"familyAssociations": makeAssociatedFamilyList(familyAssociations),
	}
	res, err := u.client.DoPostRequest(ctx, api.Routes.ManagementUserAddFamilies(), req, nil, "")
	if err != nil {
		return nil, err
	}
	return unmarshalUserResponse(res)
}

func (u *user) RemoveFamilies(ctx context.Context, loginIDOrUserID string, familyIDs []string) (*descope.UserResponse, error) {
	if loginIDOrUserID == "" {
		return nil, utils.NewInvalidArgumentError("loginIDOrUserID")
	}
	if len(familyIDs) == 0 {
		return nil, utils.NewInvalidArgumentError("familyIDs")
	}
	req := map[string]any{
		"loginId":   loginIDOrUserID,
		"familyIds": familyIDs,
	}
	res, err := u.client.DoPostRequest(ctx, api.Routes.ManagementUserRemoveFamilies(), req, nil, "")
	if err != nil {
		return nil, err
	}
	return unmarshalUserResponse(res)
}

func (u *user) SetTenantRoles(ctx context.Context, loginIDOrUserID string, tenantID string, roles []string) (*descope.UserResponse, error) {
	if loginIDOrUserID == "" {
		return nil, utils.NewInvalidArgumentError("loginIDOrUserID")
	}
	req := makeUpdateUserRolesRequest(loginIDOrUserID, tenantID, roles)
	res, err := u.client.DoPostRequest(ctx, api.Routes.ManagementUserSetRole(), req, nil, "")
	if err != nil {
		return nil, err
	}
	return unmarshalUserResponse(res)
}

func (u *user) AddTenantRoles(ctx context.Context, loginIDOrUserID string, tenantID string, roles []string) (*descope.UserResponse, error) {
	if loginIDOrUserID == "" {
		return nil, utils.NewInvalidArgumentError("loginIDOrUserID")
	}
	req := makeUpdateUserRolesRequest(loginIDOrUserID, tenantID, roles)
	res, err := u.client.DoPostRequest(ctx, api.Routes.ManagementUserAddRole(), req, nil, "")
	if err != nil {
		return nil, err
	}
	return unmarshalUserResponse(res)
}

func (u *user) RemoveTenantRoles(ctx context.Context, loginIDOrUserID string, tenantID string, roles []string) (*descope.UserResponse, error) {
	if loginIDOrUserID == "" {
		return nil, utils.NewInvalidArgumentError("loginIDOrUserID")
	}
	req := makeUpdateUserRolesRequest(loginIDOrUserID, tenantID, roles)
	res, err := u.client.DoPostRequest(ctx, api.Routes.ManagementUserRemoveRole(), req, nil, "")
	if err != nil {
		return nil, err
	}
	return unmarshalUserResponse(res)
}

func (u *user) SetTemporaryPassword(ctx context.Context, loginID string, password string) error {
	if loginID == "" {
		return utils.NewInvalidArgumentError("loginID")
	}
	if password == "" {
		return utils.NewInvalidArgumentError("password")
	}

	req := makeSetPasswordRequest(loginID, password, false)
	_, err := u.client.DoPostRequest(ctx, api.Routes.ManagementUserSetTemporaryPassword(), req, nil, "")
	return err
}
func (u *user) SetActivePassword(ctx context.Context, loginID string, password string) error {
	if loginID == "" {
		return utils.NewInvalidArgumentError("loginID")
	}
	if password == "" {
		return utils.NewInvalidArgumentError("password")
	}

	req := makeSetPasswordRequest(loginID, password, true)
	_, err := u.client.DoPostRequest(ctx, api.Routes.ManagementUserSetActivePassword(), req, nil, "")
	return err
}

/* Deprecated */
func (u *user) SetPassword(ctx context.Context, loginID string, password string) error {
	if loginID == "" {
		return utils.NewInvalidArgumentError("loginID")
	}
	if password == "" {
		return utils.NewInvalidArgumentError("password")
	}

	req := makeSetPasswordRequest(loginID, password, false)
	_, err := u.client.DoPostRequest(ctx, api.Routes.ManagementUserSetPassword(), req, nil, "")
	return err
}

func (u *user) ExpirePassword(ctx context.Context, loginID string) error {
	if loginID == "" {
		return utils.NewInvalidArgumentError("loginID")
	}

	req := map[string]any{"loginId": loginID}
	_, err := u.client.DoPostRequest(ctx, api.Routes.ManagementUserExpirePassword(), req, nil, "")
	return err
}

func (u *user) RemoveAllPasskeys(ctx context.Context, loginID string) error {
	if loginID == "" {
		return utils.NewInvalidArgumentError("loginID")
	}

	req := map[string]any{"loginId": loginID}
	_, err := u.client.DoPostRequest(ctx, api.Routes.ManagementUserRemoveAllPasskeys(), req, nil, "")
	return err
}

func (u *user) RemovePasskey(ctx context.Context, loginID, credentialID string) error {
	if loginID == "" {
		return utils.NewInvalidArgumentError("loginID")
	}
	if credentialID == "" {
		return utils.NewInvalidArgumentError("credentialID")
	}

	req := map[string]any{"loginId": loginID, "credentialId": credentialID}
	_, err := u.client.DoPostRequest(ctx, api.Routes.ManagementUserRemovePasskey(), req, nil, "")
	return err
}

type userPasskeyRaw struct {
	ID          string `json:"id,omitempty"`
	RpID        string `json:"rpId,omitempty"`
	Kind        string `json:"kind,omitempty"`
	DisplayName string `json:"displayName,omitempty"`
	CreatedTime int32  `json:"createdTime,omitempty"`
}

func (u *user) ListPasskeys(ctx context.Context, loginID string) ([]*descope.UserPasskey, error) {
	if loginID == "" {
		return nil, utils.NewInvalidArgumentError("loginID")
	}

	req := map[string]any{"loginId": loginID}
	res, err := u.client.DoPostRequest(ctx, api.Routes.ManagementUserListPasskeys(), req, nil, "")
	if err != nil {
		return nil, err
	}

	outRaw := struct {
		Passkeys []*userPasskeyRaw `json:"passkeys"`
	}{}
	if err := utils.Unmarshal([]byte(res.BodyStr), &outRaw); err != nil {
		return nil, err
	}

	passkeys := []*descope.UserPasskey{}
	for _, p := range outRaw.Passkeys {
		passkey := &descope.UserPasskey{
			ID:          p.ID,
			RPID:        p.RpID,
			Kind:        p.Kind,
			DisplayName: p.DisplayName,
			CreatedTime: time.Unix(int64(p.CreatedTime), 0).UTC(),
		}
		passkeys = append(passkeys, passkey)
	}

	return passkeys, nil
}

type userLastTenantRaw struct {
	AppID        string      `json:"appId,omitempty"`
	TenantID     string      `json:"tenantId,omitempty"`
	ModifiedTime json.Number `json:"modifiedTime,omitempty"`
}

func (u *user) ListLastTenants(ctx context.Context, loginID string) ([]*descope.UserLastTenant, error) {
	if loginID == "" {
		return nil, utils.NewInvalidArgumentError("loginID")
	}

	req := map[string]any{"loginId": loginID}
	res, err := u.client.DoPostRequest(ctx, api.Routes.ManagementUserListLastTenants(), req, nil, "")
	if err != nil {
		return nil, err
	}

	outRaw := struct {
		LastTenants []*userLastTenantRaw `json:"lastTenants"`
	}{}
	if err := utils.Unmarshal([]byte(res.BodyStr), &outRaw); err != nil {
		return nil, err
	}

	lastTenants := []*descope.UserLastTenant{}
	for _, t := range outRaw.LastTenants {
		modifiedTime, _ := t.ModifiedTime.Int64()
		lastTenants = append(lastTenants, &descope.UserLastTenant{
			AppID:        t.AppID,
			TenantID:     t.TenantID,
			ModifiedTime: time.Unix(modifiedTime, 0).UTC(),
		})
	}

	return lastTenants, nil
}

func (u *user) SetLastTenant(ctx context.Context, loginID, appID, tenantID string) error {
	if loginID == "" {
		return utils.NewInvalidArgumentError("loginID")
	}
	if appID == "" {
		return utils.NewInvalidArgumentError("appID")
	}
	if tenantID == "" {
		return utils.NewInvalidArgumentError("tenantID")
	}

	req := map[string]any{"loginId": loginID, "appId": appID, "tenantId": tenantID}
	_, err := u.client.DoPostRequest(ctx, api.Routes.ManagementUserSetLastTenant(), req, nil, "")
	return err
}

func (u *user) DeleteLastTenant(ctx context.Context, loginID, appID string) error {
	if loginID == "" {
		return utils.NewInvalidArgumentError("loginID")
	}

	req := map[string]any{"loginId": loginID, "appId": appID}
	_, err := u.client.DoPostRequest(ctx, api.Routes.ManagementUserDeleteLastTenant(), req, nil, "")
	return err
}

func (u *user) RemoveTOTPSeed(ctx context.Context, loginID string) error {
	if loginID == "" {
		return utils.NewInvalidArgumentError("loginID")
	}

	req := map[string]any{"loginId": loginID}
	_, err := u.client.DoPostRequest(ctx, api.Routes.ManagementUserRemoveTOTPSeed(), req, nil, "")
	return err
}

func (u *user) RemoveRecoveryCodes(ctx context.Context, loginIDOrUserID string) error {
	if loginIDOrUserID == "" {
		return utils.NewInvalidArgumentError("loginIDOrUserID")
	}

	req := map[string]any{"loginId": loginIDOrUserID}
	_, err := u.client.DoPostRequest(ctx, api.Routes.ManagementUserRemoveRecoveryCodes(), req, nil, "")
	return err
}

type userTrustedDeviceRaw struct {
	ID                    string `json:"id,omitempty"`
	Name                  string `json:"name,omitempty"`
	DeviceType            string `json:"deviceType,omitempty"`
	LastLoginUnixTimeUTC  string `json:"lastLoginTime,omitempty"`  // UTC Unix time format, i.e. the number of seconds elapsed since January 1, 1970 UTC until the last login
	ExpirationUnixTimeUTC string `json:"expirationTime,omitempty"` // UTC Unix time format, i.e. the number of seconds elapsed since January 1, 1970 UTC until the expiration
	LastLocation          string `json:"lastLocation,omitempty"`
}

func (u *user) ListTrustedDevices(ctx context.Context, loginIDsOrUserIDs []string) ([]*descope.UserTrustedDevice, error) {
	// Validate input
	if len(loginIDsOrUserIDs) == 0 {
		return nil, utils.NewInvalidArgumentError("loginIDsOrUserIDs")
	}
	for i, id := range loginIDsOrUserIDs {
		if id == "" {
			return nil, utils.NewInvalidArgumentError("loginIDsOrUserIDs[" + strconv.Itoa(i) + "] is empty")
		}
	}
	// Make request
	req := map[string]any{"identifiers": loginIDsOrUserIDs}
	res, err := u.client.DoPostRequest(ctx, api.Routes.ManagementUserListTrustedDevices(), req, nil, "")
	if err != nil {
		return nil, err
	}
	// Unmarshal response
	outRaw := struct {
		Devices []*userTrustedDeviceRaw `json:"devices"`
	}{}
	if err := utils.Unmarshal([]byte(res.BodyStr), &outRaw); err != nil {
		return nil, err
	}
	// Convert from raw timestamps to time.Time
	out := make([]*descope.UserTrustedDevice, len(outRaw.Devices))
	for i, d := range outRaw.Devices {
		lastLoginTimeInt, err := strconv.Atoi(d.LastLoginUnixTimeUTC)
		if err != nil {
			// notest
			return nil, err
		}
		expirationTimeInt, err := strconv.Atoi(d.ExpirationUnixTimeUTC)
		if err != nil {
			// notest
			return nil, err
		}
		out[i] = &descope.UserTrustedDevice{
			ID:             d.ID,
			Name:           d.Name,
			DeviceType:     d.DeviceType,
			LastLoginTime:  time.Unix(int64(lastLoginTimeInt), 0).UTC(),
			ExpirationTime: time.Unix(int64(expirationTimeInt), 0).UTC(),
			LastLocation:   d.LastLocation,
		}
	}
	return out, nil
}

func (u *user) RemoveTrustedDevices(ctx context.Context, loginIDOrUserID string, deviceIDs []string) error {
	if loginIDOrUserID == "" {
		return utils.NewInvalidArgumentError("loginIDOrUserID")
	}
	if len(deviceIDs) == 0 {
		return utils.NewInvalidArgumentError("deviceIDs")
	}
	for i, id := range deviceIDs {
		if id == "" {
			return utils.NewInvalidArgumentError("deviceIDs[" + strconv.Itoa(i) + "] is empty")
		}
	}
	req := map[string]any{
		"identifier": loginIDOrUserID,
		"deviceIds":  deviceIDs,
	}
	_, err := u.client.DoPostRequest(ctx, api.Routes.ManagementUserRemoveTrustedDevices(), req, nil, "")
	return err
}

func (u *user) GetProviderToken(ctx context.Context, loginID, provider string) (*descope.ProviderTokenResponse, error) {
	return u.GetProviderTokenWithOptions(ctx, loginID, provider, nil)
}

func (u *user) GetProviderTokenWithOptions(ctx context.Context, loginID, provider string, options *descope.ProviderTokenOptions) (*descope.ProviderTokenResponse, error) {
	if loginID == "" {
		return nil, utils.NewInvalidArgumentError("loginID")
	}
	if provider == "" {
		return nil, utils.NewInvalidArgumentError("provider")
	}
	if options == nil {
		options = &descope.ProviderTokenOptions{}
	}
	req := &api.HTTPRequest{
		QueryParams: map[string]string{
			"loginId":          loginID,
			"provider":         provider,
			"withRefreshToken": strconv.FormatBool(options.WithRefreshToken),
			"forceRefresh":     strconv.FormatBool(options.ForceRefresh),
		},
	}
	res, err := u.client.DoGetRequest(ctx, api.Routes.ManagementUserGetProviderToken(), req, "")
	if err != nil {
		return nil, err
	}

	return unmarshalProviderTokenResponse(res)
}

func (u *user) LogoutUser(ctx context.Context, loginID string, sessionTypes ...string) error {
	if len(loginID) == 0 {
		return utils.NewInvalidArgumentError("loginID")
	}
	return u.logoutUser(ctx, "", loginID, sessionTypes...)
}

func (u *user) LogoutUserByUserID(ctx context.Context, userID string, sessionTypes ...string) error {
	if len(userID) == 0 {
		return utils.NewInvalidArgumentError("userID")
	}
	return u.logoutUser(ctx, userID, "", sessionTypes...)
}

func (u *user) logoutUser(ctx context.Context, userID string, loginID string, sessionTypes ...string) error {
	_, err := u.client.DoPostRequest(ctx, api.Routes.ManagementUserLogoutAllDevices(), map[string]any{"userId": userID, "loginId": loginID, "sessionTypes": sessionTypes}, nil, "")
	return err
}

type logoutSessionRangeRaw struct {
	ID           string   `json:"id,omitempty"`
	After        string   `json:"after,omitempty"`
	Before       string   `json:"before,omitempty"`
	SessionTypes []string `json:"sessionTypes,omitempty"`
}

func (r *logoutSessionRangeRaw) toLogoutSessionRange() (*descope.LogoutSessionRange, error) {
	out := &descope.LogoutSessionRange{ID: r.ID, SessionTypes: r.SessionTypes}
	if r.After != "" {
		after, err := time.Parse(time.RFC3339, r.After)
		if err != nil {
			return nil, err
		}
		out.After = after
	}
	if r.Before != "" {
		before, err := time.Parse(time.RFC3339, r.Before)
		if err != nil {
			return nil, err
		}
		out.Before = before
	}
	return out, nil
}

func (u *user) LogoutSessionsCreatedBetween(ctx context.Context, before *time.Time, after *time.Time, sessionTypes ...string) (*descope.LogoutSessionRange, error) {
	if before == nil && after == nil {
		return nil, utils.NewInvalidArgumentError("before or after")
	}
	req := map[string]any{}
	if before != nil {
		req["sessionsCreatedBefore"] = before.UTC().Format(time.RFC3339)
	}
	if after != nil {
		req["sessionsCreatedAfter"] = after.UTC().Format(time.RFC3339)
	}
	if len(sessionTypes) > 0 {
		req["sessionTypes"] = sessionTypes
	}
	res, err := u.client.DoPostRequest(ctx, api.Routes.ManagementUserLogoutSessions(), req, nil, "")
	if err != nil {
		return nil, err
	}
	raw := &logoutSessionRangeRaw{}
	if err := utils.Unmarshal([]byte(res.BodyStr), raw); err != nil {
		// notest
		return nil, err
	}
	return raw.toLogoutSessionRange()
}

func (u *user) ListLogoutSessionRanges(ctx context.Context) ([]*descope.LogoutSessionRange, error) {
	res, err := u.client.DoPostRequest(ctx, api.Routes.ManagementUserLogoutSessionsList(), map[string]any{}, nil, "")
	if err != nil {
		return nil, err
	}
	outRaw := struct {
		Ranges []*logoutSessionRangeRaw `json:"ranges"`
	}{}
	if err := utils.Unmarshal([]byte(res.BodyStr), &outRaw); err != nil {
		// notest
		return nil, err
	}
	out := make([]*descope.LogoutSessionRange, len(outRaw.Ranges))
	for i, r := range outRaw.Ranges {
		lr, err := r.toLogoutSessionRange()
		if err != nil {
			return nil, err
		}
		out[i] = lr
	}
	return out, nil
}

func (u *user) DeleteLogoutSessionRange(ctx context.Context, id string) error {
	if id == "" {
		return utils.NewInvalidArgumentError("id")
	}
	_, err := u.client.DoPostRequest(ctx, api.Routes.ManagementUserLogoutSessionsDelete(), map[string]any{"id": id}, nil, "")
	return err
}

func (u *user) GenerateOTPForTestUser(ctx context.Context, method descope.DeliveryMethod, loginID string, loginOptions *descope.LoginOptions) (code string, err error) {
	if loginID == "" {
		return "", utils.NewInvalidArgumentError("loginID")
	}
	req := makeGenerateOTPForTestUserRequestBody(method, loginID, loginOptions)
	res, err := u.client.DoPostRequest(ctx, api.Routes.ManagementUserGenerateOTPForTest(), req, nil, "")
	if err != nil {
		return "", err
	}
	return unmarshalGenerateOTPForTestResponse(res)
}

func (u *user) GenerateMagicLinkForTestUser(ctx context.Context, method descope.DeliveryMethod, loginID, URI string, loginOptions *descope.LoginOptions) (link string, err error) {
	if loginID == "" {
		return "", utils.NewInvalidArgumentError("loginID")
	}
	req := makeGenerateMagicLinkForTestUserRequestBody(method, loginID, URI, loginOptions)
	res, err := u.client.DoPostRequest(ctx, api.Routes.ManagementUserGenerateMagicLinkForTest(), req, nil, "")
	if err != nil {
		return "", err
	}
	link, _, err = unmarshalGenerateLinkForTestResponse(res)
	return link, err
}

func (u *user) GenerateEnchantedLinkForTestUser(ctx context.Context, loginID, URI string, loginOptions *descope.LoginOptions) (link, pendingRef string, err error) {
	if loginID == "" {
		return "", "", utils.NewInvalidArgumentError("loginID")
	}
	req := makeGenerateEnchantedLinkForTestUserRequestBody(loginID, URI, loginOptions)
	res, err := u.client.DoPostRequest(ctx, api.Routes.ManagementUserGenerateEnchantedLinkForTest(), req, nil, "")
	if err != nil {
		return "", "", err
	}
	return unmarshalGenerateLinkForTestResponse(res)
}

type embeddedLinkRes struct {
	Token string `json:"token"`
}

func (u *user) GenerateEmbeddedLink(ctx context.Context, loginID string, customClaims map[string]any, timeout int64) (string, error) {
	if loginID == "" {
		return "", utils.NewInvalidArgumentError("loginID")
	}
	res, err := u.client.DoPostRequest(ctx, api.Routes.ManagementGenerateSigninEmbeddedLink(), map[string]any{
		"loginId":      loginID,
		"customClaims": customClaims,
		"timeout":      timeout,
	}, nil, "")
	if err != nil {
		return "", err
	}
	tRes := &embeddedLinkRes{}
	err = utils.Unmarshal([]byte(res.BodyStr), tRes)
	if err != nil {
		return "", err //notest
	}
	return tRes.Token, nil
}

func (u *user) GenerateEmbeddedLinkSignUp(ctx context.Context, loginID string, user *descope.MgmtUserRequest, loginOptions *descope.EmbeddedLinkLoginOptions) (string, error) {
	if loginID == "" {
		return "", utils.NewInvalidArgumentError("loginID")
	}

	if loginOptions == nil {
		loginOptions = &descope.EmbeddedLinkLoginOptions{}
	}

	if user == nil {
		user = &descope.MgmtUserRequest{}
	}

	arb := &map[string]any{
		"loginId":       loginID,
		"user":          &user.User,
		"emailVerified": user.EmailVerified,
		"phoneVerified": user.PhoneVerified,
		"loginOptions":  loginOptions.LoginOptions,
		"timeout":       loginOptions.Timeout,
	}
	res, err := u.client.DoPostRequest(ctx, api.Routes.ManagementGenerateSignUpEmbeddedLink(), arb, nil, "")
	if err != nil {
		return "", err
	}
	tRes := &embeddedLinkRes{}
	err = utils.Unmarshal([]byte(res.BodyStr), tRes)
	if err != nil {
		return "", err //notest
	}
	return tRes.Token, nil
}

func (u *user) History(ctx context.Context, userIDs []string) ([]*descope.UserHistoryResponse, error) {
	if userIDs == nil {
		return nil, utils.NewInvalidArgumentError("userIDs")
	}
	res, err := u.client.DoPostRequest(ctx, api.Routes.ManagementUserHistory(), userIDs, nil, "")
	if err != nil {
		return nil, err
	}
	tRes := []*descope.UserHistoryResponse{}
	err = utils.Unmarshal([]byte(res.BodyStr), &tRes)
	if err != nil {
		return nil, err //notest
	}
	return tRes, nil
}

func makeCreateUserRequest(createReq *createUserRequest) map[string]any {
	req := makeUpdateUserRequest(createReq)
	req["invite"] = createReq.invite
	if len(createReq.templateID) > 0 {
		req["templateId"] = createReq.templateID
	}
	req["additionalLoginIds"] = createReq.additionalLoginIDs
	if createReq.test {
		req["test"] = true
	}
	if options := createReq.options; options != nil {
		if len(options.InviteURL) > 0 {
			req["inviteUrl"] = options.InviteURL
		}
		if options.SendMail != nil {
			req["sendMail"] = *options.SendMail
		}
		if options.SendSMS != nil {
			req["sendSMS"] = *options.SendSMS
		}
		if options.TemplateOptions != nil {
			req["templateOptions"] = options.TemplateOptions
		}
		if len(options.Locale) > 0 {
			req["locale"] = options.Locale
		}
	}
	return req
}

func makeCreateUsersBatchRequest(users []*descope.BatchUser, options *descope.InviteOptions) (map[string]any, error) {
	var usersReq []map[string]any
	for _, u := range users {
		user := makeUpdateUserRequest(&createUserRequest{
			loginID:            u.LoginID,
			email:              u.Email,
			phone:              u.Phone,
			name:               u.Name,
			givenName:          u.GivenName,
			middleName:         u.MiddleName,
			familyName:         u.FamilyName,
			picture:            u.Picture,
			roles:              u.Roles,
			tenants:            u.Tenants,
			customAttributes:   u.CustomAttributes,
			verifiedEmail:      u.VerifiedEmail,
			verifiedPhone:      u.VerifiedPhone,
			additionalLoginIDs: u.AdditionalLoginIDs,
			ssoAppIDs:          u.SSOAppIDs,
			familyAssociations: u.FamilyAssociations,
			strict:             u.Strict,
		})
		if u.Password != nil {
			if cleartext := u.Password.Cleartext; cleartext != "" {
				user["password"] = u.Password.Cleartext
			}
			if hashed := u.Password.Hashed; hashed != nil {
				b, err := utils.Marshal(hashed)
				if err != nil {
					return nil, err
				}
				var m map[string]any
				if err := utils.Unmarshal(b, &m); err != nil {
					return nil, err
				}
				user["hashedPassword"] = m
			}
		}
		if u.Seed != nil {
			user["seed"] = u.Seed
		}
		if u.Status != "" {
			user["status"] = u.Status
		}
		usersReq = append(usersReq, user)
	}
	req := map[string]any{
		"users": usersReq,
	}
	if options != nil {
		req["invite"] = true
		if len(options.InviteURL) > 0 {
			req["inviteUrl"] = options.InviteURL
		}
		if options.SendMail != nil {
			req["sendMail"] = *options.SendMail
		}
		if options.SendSMS != nil {
			req["sendSMS"] = *options.SendSMS
		}
		if options.TemplateOptions != nil {
			req["templateOptions"] = options.TemplateOptions
		}
		if len(options.TemplateID) > 0 {
			req["templateId"] = options.TemplateID
		}
		if len(options.Locale) > 0 {
			req["locale"] = options.Locale
		}
	}

	return req, nil
}

func makeUpdateUserRequest(req *createUserRequest) map[string]any {
	res := map[string]any{
		"loginId":            req.loginID,
		"email":              req.email,
		"phone":              req.phone,
		"displayName":        req.name,
		"givenName":          req.givenName,
		"middleName":         req.middleName,
		"familyName":         req.familyName,
		"roleNames":          req.roles,
		"userTenants":        makeAssociatedTenantList(req.tenants),
		"customAttributes":   req.customAttributes,
		"picture":            req.picture,
		"additionalLoginIds": req.additionalLoginIDs,
	}
	if req.verifiedEmail != nil {
		res["verifiedEmail"] = *req.verifiedEmail
	}
	if req.verifiedPhone != nil {
		res["verifiedPhone"] = *req.verifiedPhone
	}
	res["ssoAppIDs"] = req.ssoAppIDs
	if len(req.familyAssociations) > 0 {
		res["familyAssociations"] = makeAssociatedFamilyList(req.familyAssociations)
	}
	if req.strict {
		res["strict"] = true
	}
	return res
}

func makePatchUserRequest(loginID string, req *descope.PatchUserRequest) map[string]any {
	res := map[string]any{
		"loginId": loginID,
	}
	if req.Name != nil {
		res["name"] = *req.Name
	}
	if req.GivenName != nil {
		res["givenName"] = *req.GivenName
	}
	if req.MiddleName != nil {
		res["middleName"] = *req.MiddleName
	}
	if req.FamilyName != nil {
		res["familyName"] = *req.FamilyName
	}
	if req.Phone != nil {
		res["phone"] = *req.Phone
	}
	if req.Email != nil {
		res["email"] = *req.Email
	}
	if req.Roles != nil {
		res["roleNames"] = *req.Roles
	}
	if req.Tenants != nil {
		res["userTenants"] = makeAssociatedTenantList(*req.Tenants)
	}
	if req.CustomAttributes != nil {
		res["customAttributes"] = req.CustomAttributes
	}
	if req.Strict {
		res["strict"] = true
	}
	if req.Picture != nil {
		res["picture"] = *req.Picture
	}
	if req.VerifiedEmail != nil {
		res["verifiedEmail"] = *req.VerifiedEmail
	}
	if req.VerifiedPhone != nil {
		res["verifiedPhone"] = *req.VerifiedPhone
	}
	if req.SSOAppIDs != nil {
		res["ssoAppIds"] = *req.SSOAppIDs
	}
	if req.SCIM != nil {
		res["scim"] = *req.SCIM
	}
	if req.Status != nil {
		res["status"] = *req.Status
	}
	if req.AdditionalLoginIDs != nil {
		res["additionalLoginIds"] = *req.AdditionalLoginIDs
	}
	if req.FamilyAssociations != nil {
		res["familyAssociations"] = makeAssociatedFamilyList(*req.FamilyAssociations)
	}
	return res
}

func makePatchUsersBatchRequest(users []*descope.PatchUserBatchRequest) (map[string]any, error) {
	usersReq := make([]map[string]any, 0)
	for _, u := range users {
		if u.PatchUserRequest == nil {
			// notest
			u.PatchUserRequest = &descope.PatchUserRequest{}
		}
		user := makePatchUserRequest(u.LoginID, u.PatchUserRequest)
		usersReq = append(usersReq, user)
	}
	req := map[string]any{
		"users": usersReq,
	}
	return req, nil
}

func makeUpdateUserTenantRequest(loginID, tenantID string) map[string]any {
	return map[string]any{
		"loginId":  loginID,
		"tenantId": tenantID,
	}
}

func makeUpdateUserRolesRequest(loginID, tenantID string, roles []string) map[string]any {
	return map[string]any{
		"loginId":   loginID,
		"tenantId":  tenantID,
		"roleNames": roles,
	}
}

func makeUpdateUserSSOAppsRequest(loginID string, ssoAppIDs []string) map[string]any {
	return map[string]any{
		"loginId":   loginID,
		"ssoAppIds": ssoAppIDs,
	}
}

func makeSetPasswordRequest(loginID string, password string, setActive bool) map[string]any {
	return map[string]any{
		"loginId":   loginID,
		"password":  password,
		"setActive": setActive,
	}
}

func makeSearchAllRequest(options *descope.UserSearchOptions) map[string]any {
	req := map[string]any{
		"tenantIds":         options.TenantIDs,
		"roleNames":         options.Roles,
		"limit":             options.Limit,
		"page":              options.Page,
		"sort":              options.Sort,
		"text":              options.Text,
		"loginIds":          options.LoginIDs,
		"testUsersOnly":     options.TestUsersOnly,
		"withTestUser":      options.WithTestUsers,
		"customAttributes":  options.CustomAttributes,
		"statuses":          options.Statuses,
		"emails":            options.Emails,
		"phones":            options.Phones,
		"ssoAppIds":         options.SSOAppIDs,
		"fromCreatedTime":   options.FromCreatedTime,
		"toCreatedTime":     options.ToCreatedTime,
		"fromModifiedTime":  options.FromModifiedTime,
		"toModifiedTime":    options.ToModifiedTime,
		"userIds":           options.UserIDs,
		"tenantRoleIds":     options.TenantRoleIDs,
		"tenantRoleNames":   options.TenantRoleNames,
		"includeSubTenants": options.IncludeSubTenants,
	}
	if len(options.FamilyIDs) > 0 {
		req["familyIds"] = options.FamilyIDs
	}
	if options.Dependent != nil {
		req["dependent"] = *options.Dependent
	}
	if len(options.LockReasons) > 0 {
		req["lockReasons"] = options.LockReasons
	}
	if len(options.TempLockReasons) > 0 {
		req["tempLockReasons"] = options.TempLockReasons
	}
	if options.StatusTenantID != "" {
		req["statusTenantId"] = options.StatusTenantID
	}
	return req
}

func unmarshalUserResponse(res *api.HTTPResponse) (*descope.UserResponse, error) {
	ures := struct {
		User *descope.UserResponse
	}{}
	err := utils.Unmarshal([]byte(res.BodyStr), &ures)
	if err != nil {
		return nil, err
	}
	return ures.User, nil
}

func unmarshalUserImportResponse(res *api.HTTPResponse) (*descope.UserImportResponse, error) {
	resBody := &descope.UserImportResponse{}
	err := utils.Unmarshal([]byte(res.BodyStr), &resBody)
	if err != nil {
		return nil, err
	}
	return resBody, nil
}

func unmarshalUserBatchResponse(res *api.HTTPResponse) (*descope.UsersBatchResponse, error) {
	ures := &descope.UsersBatchResponse{}
	err := utils.Unmarshal([]byte(res.BodyStr), ures)
	if err != nil {
		return nil, err
	}
	return ures, err
}

func unmarshalUserSearchAllResponse(res *api.HTTPResponse) ([]*descope.UserResponse, int, error) {
	ures := struct {
		Users []*descope.UserResponse
		Total int
	}{}
	err := utils.Unmarshal([]byte(res.BodyStr), &ures)
	if err != nil {
		return nil, 0, err
	}
	return ures.Users, ures.Total, nil
}

func unmarshalProviderTokenResponse(res *api.HTTPResponse) (*descope.ProviderTokenResponse, error) {
	resBody := &descope.ProviderTokenResponse{}
	err := utils.Unmarshal([]byte(res.BodyStr), &resBody)
	if err != nil {
		return nil, err
	}
	return resBody, nil
}

type generateForTestUserRequestBody struct {
	LoginID      string                `json:"loginId,omitempty"`
	LoginOptions *descope.LoginOptions `json:"loginOptions,omitempty"`
}

type generateOTPForTestUserRequestBody struct {
	*generateForTestUserRequestBody `json:",inline"`
	DeliveryMethod                  string `json:"deliveryMethod,omitempty"`
}

type generateMagicLinkForTestUserRequestBody struct {
	*generateForTestUserRequestBody `json:",inline"`
	DeliveryMethod                  string `json:"deliveryMethod,omitempty"`
	URI                             string `json:"URI,omitempty"`
}

type generateEnchantedLinkForTestUserRequestBody struct {
	*generateForTestUserRequestBody `json:",inline"`
	URI                             string `json:"URI,omitempty"`
}

func makeGenerateOTPForTestUserRequestBody(method descope.DeliveryMethod, loginID string, loginOptions *descope.LoginOptions) *generateOTPForTestUserRequestBody {
	return &generateOTPForTestUserRequestBody{
		generateForTestUserRequestBody: &generateForTestUserRequestBody{
			LoginID:      loginID,
			LoginOptions: loginOptions,
		},
		DeliveryMethod: string(method),
	}
}

func makeGenerateMagicLinkForTestUserRequestBody(method descope.DeliveryMethod, loginID, URI string, loginOptions *descope.LoginOptions) *generateMagicLinkForTestUserRequestBody {
	return &generateMagicLinkForTestUserRequestBody{
		generateForTestUserRequestBody: &generateForTestUserRequestBody{
			LoginID:      loginID,
			LoginOptions: loginOptions,
		},
		DeliveryMethod: string(method),
		URI:            URI,
	}
}

func makeGenerateEnchantedLinkForTestUserRequestBody(loginID, URI string, loginOptions *descope.LoginOptions) *generateEnchantedLinkForTestUserRequestBody {
	return &generateEnchantedLinkForTestUserRequestBody{
		generateForTestUserRequestBody: &generateForTestUserRequestBody{
			LoginID:      loginID,
			LoginOptions: loginOptions,
		},
		URI: URI,
	}
}

type GenerateOTPForTestResponse struct {
	LoginID string `json:"loginId,omitempty"`
	Code    string `json:"code,omitempty"`
}

type GenerateLinkForTestResponse struct {
	LoginID    string `json:"loginId,omitempty"`
	Link       string `json:"link,omitempty"`
	PendingRef string `json:"pendingRef,omitempty"`
}

func unmarshalGenerateOTPForTestResponse(res *api.HTTPResponse) (string, error) {
	resBody := &GenerateOTPForTestResponse{}
	err := utils.Unmarshal([]byte(res.BodyStr), &resBody)
	if err != nil {
		return "", err
	}
	return resBody.Code, nil
}

func unmarshalGenerateLinkForTestResponse(res *api.HTTPResponse) (string, string, error) {
	resBody := &GenerateLinkForTestResponse{}
	err := utils.Unmarshal([]byte(res.BodyStr), &resBody)
	if err != nil {
		return "", "", err
	}
	return resBody.Link, resBody.PendingRef, nil
}
