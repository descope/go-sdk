package mgmt

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/descope/go-sdk/descope"
	"github.com/descope/go-sdk/descope/internal/utils"
	"github.com/descope/go-sdk/descope/tests/helpers"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestUserCreateSuccess(t *testing.T) {
	response := map[string]any{
		"user": map[string]any{
			"email":     "a@b.c",
			"ssoAppIds": []string{"app1"},
		}}
	ca := map[string]any{"ak": "av"}
	i := 0
	m := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		require.NotNil(t, r.URL)
		require.Equal(t, "/v1/mgmt/user/create", r.URL.Path)
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		require.Equal(t, "abc", req["loginId"])
		require.Equal(t, "foo@bar.com", req["email"])
		roleNames := req["roleNames"].([]any)
		require.Len(t, roleNames, 1)
		require.Equal(t, "foo", roleNames[0])
		require.Nil(t, req["test"])
		assert.EqualValues(t, []any{"app1"}, req["ssoAppIDs"])
		assert.EqualValues(t, ca, req["customAttributes"])

		if i == 2 {
			assert.True(t, true, req["sendSMS"])
			assert.EqualValues(t, false, req["sendMail"])
			assert.EqualValues(t, "tid", req["templateId"])
		} else {
			assert.Nil(t, req["sendSMS"])
			assert.Nil(t, req["sendMail"])
		}
		i++
	}, response))
	user := &descope.UserRequest{}
	user.Email = "foo@bar.com"
	user.Roles = []string{"foo"}
	user.CustomAttributes = ca
	user.SSOAppIDs = append(user.SSOAppIDs, "app1")
	res, err := m.User().Create(context.Background(), "abc", user)
	require.NoError(t, err)
	require.NotNil(t, res)
	require.Equal(t, "a@b.c", res.Email)
	require.Equal(t, []string{"app1"}, res.SSOAppIDs)

	res, err = m.User().Invite(context.Background(), "abc", user, nil)
	require.NoError(t, err)
	require.NotNil(t, res)
	require.Equal(t, "a@b.c", res.Email)
	require.Equal(t, []string{"app1"}, res.SSOAppIDs)

	sendSMS := true
	sendMail := false
	res, err = m.User().Invite(context.Background(), "abc", user, &descope.InviteOptions{TemplateID: "tid", InviteURL: "https://some.domain.com", SendSMS: &sendSMS, SendMail: &sendMail})
	require.NoError(t, err)
	require.NotNil(t, res)
	require.Equal(t, "a@b.c", res.Email)
}

func TestUserCreateSuccessWithOptions(t *testing.T) {
	response := map[string]any{
		"user": map[string]any{
			"email": "a@b.c",
		}}
	ca := map[string]any{"ak": "av"}
	m := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		require.Equal(t, "abc", req["loginId"])
		require.Equal(t, "foo@bar.com", req["email"])
		roleNames := req["roleNames"].([]any)
		require.Len(t, roleNames, 1)
		require.Equal(t, "foo", roleNames[0])
		require.Nil(t, req["test"])
		assert.EqualValues(t, ca, req["customAttributes"])
		assert.EqualValues(t, "https://some.domain.com", req["inviteUrl"])
		assert.EqualValues(t, map[string]any{"k1": "v1"}, req["templateOptions"])
		assert.EqualValues(t, "en-US", req["locale"])
		assert.Nil(t, req["sendMail"])
		assert.Nil(t, req["sendSMS"])
	}, response))
	user := &descope.UserRequest{}
	user.Email = "foo@bar.com"
	user.Roles = []string{"foo"}
	user.CustomAttributes = ca

	res, err := m.User().Invite(context.Background(), "abc", user, &descope.InviteOptions{
		InviteURL:       "https://some.domain.com",
		TemplateOptions: map[string]string{"k1": "v1"},
		Locale:          "en-US",
	})
	require.NoError(t, err)
	require.NotNil(t, res)
	require.Equal(t, "a@b.c", res.Email)
}

func TestUsersInviteBatchSuccess(t *testing.T) {
	response := map[string]any{
		"createdUsers": []map[string]any{
			{"email": "one@one.com"},
		},
		"failedUsers": []map[string]any{
			{
				"user": map[string]any{
					"email": "two@two.com",
				},
				"failure": "some failure",
			},
		},
	}
	ca := map[string]any{"ak": "av"}

	users := []*descope.BatchUser{}

	u1Seed := "aaa"
	u1 := &descope.BatchUser{}
	u1.LoginID = "one"
	u1.Email = "one@one.com"
	u1.Roles = []string{"one"}
	u1.CustomAttributes = ca
	u1.Password = &descope.BatchUserPassword{Cleartext: "foo"}
	u1.Seed = &u1Seed
	u1.Status = descope.UserStatusDisabled

	u2 := &descope.BatchUser{}
	u2.LoginID = "two"
	u2.Email = "two@two.com"
	u2.Roles = []string{"two"}
	u2.Password = &descope.BatchUserPassword{Hashed: &descope.BatchUserPasswordHashed{
		Pbkdf2: &descope.BatchUserPasswordPbkdf2{
			Hash:       []byte("1"),
			Salt:       []byte("2"),
			Iterations: 100,
			Type:       "sha256",
		},
	}}

	users = append(users, u1, u2)

	sendSMS := true
	sendMail := true

	called := false
	invite := true
	m := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		called = true
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		if invite {
			if sendSMS {
				assert.EqualValues(t, true, req["invite"])
				assert.EqualValues(t, "https://some.domain.com", req["inviteUrl"])
				assert.Nil(t, req["sendMail"])
				assert.EqualValues(t, true, req["sendSMS"])
				assert.EqualValues(t, "fr-FR", req["locale"])
				assert.EqualValues(t, "tmpl-1", req["templateId"])
				assert.EqualValues(t, map[string]any{"k1": "v1"}, req["templateOptions"])
			} else if sendMail {
				assert.EqualValues(t, true, req["invite"])
				assert.EqualValues(t, "https://some.domain.com", req["inviteUrl"])
				assert.EqualValues(t, true, req["sendMail"])
				assert.Nil(t, req["sendSMS"])
			}
		} else {
			assert.Nil(t, req["invite"])
		}
		usersRes := req["users"].([]any)
		userRes1 := usersRes[0].(map[string]any)
		userRes2 := usersRes[1].(map[string]any)
		require.Equal(t, u1.LoginID, userRes1["loginId"])
		require.Equal(t, u1.Email, userRes1["email"])
		assert.EqualValues(t, ca, userRes1["customAttributes"])
		require.Equal(t, "foo", userRes1["password"])
		require.Equal(t, string(descope.UserStatusDisabled), userRes1["status"])
		roleNames := userRes1["roleNames"].([]any)
		require.Len(t, roleNames, 1)
		require.Equal(t, u1.Roles[0], roleNames[0])
		require.EqualValues(t, &u1Seed, u1.Seed)

		require.Equal(t, u2.LoginID, userRes2["loginId"])
		require.Equal(t, u2.Email, userRes2["email"])
		assert.Nil(t, userRes2["customAttributes"])
		_, ok := userRes2["status"]
		assert.False(t, ok)
		pass2, _ := userRes2["hashedPassword"].(map[string]any)
		require.NotNil(t, pass2)
		pbkdf2, _ := pass2["pbkdf2"].(map[string]any)
		require.NotNil(t, pbkdf2)
		require.Equal(t, "MQ==", pbkdf2["hash"])
		require.Equal(t, "Mg==", pbkdf2["salt"])
		require.EqualValues(t, 100, pbkdf2["iterations"])
		require.Equal(t, "sha256", pbkdf2["type"])
		roleNames = userRes2["roleNames"].([]any)
		require.Len(t, roleNames, 1)
		require.Equal(t, u2.Roles[0], roleNames[0])
		require.Nil(t, u2.Seed)
	}, response))

	res, err := m.User().InviteBatch(context.Background(), users, &descope.InviteOptions{
		InviteURL:       "https://some.domain.com",
		SendSMS:         &sendSMS,
		Locale:          "fr-FR",
		TemplateID:      "tmpl-1",
		TemplateOptions: map[string]string{"k1": "v1"},
	})
	require.True(t, called)
	require.NoError(t, err)
	require.NotNil(t, res)
	require.Len(t, res.CreatedUsers, 1)
	require.Len(t, res.FailedUsers, 1)
	assert.EqualValues(t, u1.Email, res.CreatedUsers[0].Email)
	assert.EqualValues(t, u2.Email, res.FailedUsers[0].User.Email)
	assert.EqualValues(t, "some failure", res.FailedUsers[0].Failure)

	sendSMS = false
	res, err = m.User().InviteBatch(context.Background(), users, &descope.InviteOptions{
		InviteURL: "https://some.domain.com",
		SendMail:  &sendMail,
	})
	require.True(t, called)
	require.NoError(t, err)
	require.NotNil(t, res)
	require.Len(t, res.CreatedUsers, 1)
	require.Len(t, res.FailedUsers, 1)
	assert.EqualValues(t, u1.Email, res.CreatedUsers[0].Email)
	assert.EqualValues(t, u2.Email, res.FailedUsers[0].User.Email)
	assert.EqualValues(t, "some failure", res.FailedUsers[0].Failure)

	invite = false
	res, err = m.User().CreateBatch(context.Background(), users)
	require.True(t, called)
	require.NoError(t, err)
	require.NotNil(t, res)
	require.Len(t, res.CreatedUsers, 1)
	require.Len(t, res.FailedUsers, 1)
	assert.EqualValues(t, u1.Email, res.CreatedUsers[0].Email)
	assert.EqualValues(t, u2.Email, res.FailedUsers[0].User.Email)
	assert.EqualValues(t, "some failure", res.FailedUsers[0].Failure)
}

func TestUserCreateTestUserSuccess(t *testing.T) {
	response := map[string]any{
		"user": map[string]any{
			"email": "a@b.c",
		}}
	m := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		require.NotNil(t, r.URL)
		require.Equal(t, "/v1/mgmt/user/create/test", r.URL.Path)
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		require.Equal(t, "abc", req["loginId"])
		require.Equal(t, "foo@bar.com", req["email"])
		roleNames := req["roleNames"].([]any)
		require.Len(t, roleNames, 1)
		require.Equal(t, "foo", roleNames[0])
		require.EqualValues(t, true, req["test"])
	}, response))
	user := &descope.UserRequest{}
	user.Email = "foo@bar.com"
	user.Roles = []string{"foo"}
	res, err := m.User().CreateTestUser(context.Background(), "abc", user)
	require.NoError(t, err)
	require.NotNil(t, res)
	require.Equal(t, "a@b.c", res.Email)
}

func TestUserCreateError(t *testing.T) {
	m := newTestMgmt(nil, helpers.DoOk(nil))
	user := &descope.UserRequest{}
	user.Email = "foo@bar.com"
	_, err := m.User().Create(context.Background(), "", user)
	require.Error(t, err)
}

func TestUserCreateUpdateOrInviteWithNoUser(t *testing.T) {
	m := newTestMgmt(nil, helpers.DoOk(nil))
	_, err := m.User().Create(context.Background(), "abc", nil)
	require.NoError(t, err)
	_, err = m.User().CreateTestUser(context.Background(), "abc", nil)
	require.NoError(t, err)
	_, err = m.User().Invite(context.Background(), "abc", nil, nil)
	require.NoError(t, err)
	_, err = m.User().Update(context.Background(), "abc", nil)
	require.NoError(t, err)
}

func TestUserUpdateSuccess(t *testing.T) {
	response := map[string]any{
		"user": map[string]any{
			"email":     "a@b.c",
			"ssoAppIds": []string{"app1"},
		}}
	m := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		_, ok := req["verifiedEmail"]
		assert.False(t, ok)
		_, ok = req["verifiedPhone"]
		assert.False(t, ok)
		require.Equal(t, "abc", req["loginId"])
		require.Equal(t, "foo@bar.com", req["email"])
		require.Equal(t, []any{"app1"}, req["ssoAppIDs"])
		userTenants := req["userTenants"].([]any)
		require.Len(t, userTenants, 2)
		for i := range userTenants {
			tenant := userTenants[i].(map[string]any)
			roleNames := tenant["roleNames"].([]any)
			require.Len(t, roleNames, 1)
			if i == 0 {
				require.Equal(t, "x", tenant["tenantId"])
				require.Equal(t, "foo", roleNames[0])
			} else {
				require.Equal(t, "y", tenant["tenantId"])
				require.Equal(t, "bar", roleNames[0])
			}
		}
	}, response))
	user := &descope.UserRequest{}
	user.Email = "foo@bar.com"
	user.SSOAppIDs = append(user.SSOAppIDs, "app1")
	user.Tenants = []*descope.AssociatedTenant{{TenantID: "x", Roles: []string{"foo"}}, {TenantID: "y", Roles: []string{"bar"}}}
	res, err := m.User().Update(context.Background(), "abc", user)
	require.NoError(t, err)
	require.NotNil(t, res)
	require.Equal(t, "a@b.c", res.Email)
	require.Equal(t, []string{"app1"}, res.SSOAppIDs)
}

func TestUserUpdateVerifiedAttributes(t *testing.T) {
	response := map[string]any{
		"user": map[string]any{
			"email": "a@b.c",
		}}
	m := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		_, ok := req["verifiedEmail"]
		assert.True(t, ok)
		_, ok = req["verifiedPhone"]
		assert.True(t, ok)
		require.Equal(t, "abc", req["loginId"])
		require.Equal(t, "foo@bar.com", req["email"])
	}, response))
	user := &descope.UserRequest{}
	user.Email = "foo@bar.com"
	tr := true
	user.VerifiedEmail = &tr
	user.VerifiedPhone = &tr
	res, err := m.User().Update(context.Background(), "abc", user)
	require.NoError(t, err)
	require.NotNil(t, res)
	require.Equal(t, "a@b.c", res.Email)
}

func TestUserUpdateError(t *testing.T) {
	m := newTestMgmt(nil, helpers.DoOk(nil))
	user := &descope.UserRequest{}
	user.Email = "foo@bar.com"
	_, err := m.User().Update(context.Background(), "", user)
	require.Error(t, err)
}

func TestUserPatchError(t *testing.T) {
	m := newTestMgmt(nil, helpers.DoOk(nil))
	user := &descope.PatchUserRequest{}
	email := "foo@bar.com"
	user.Email = &email
	_, err := m.User().Patch(context.Background(), "", user)
	require.Error(t, err)
	_, err = m.User().Patch(context.Background(), "abc", nil)
	require.Error(t, err)
}

func TestUserPatchSuccess(t *testing.T) {
	response := map[string]any{
		"user": map[string]any{
			"name":          "name1",
			"middleName":    "middleName1",
			"phone":         "+9724567890",
			"verifiedPhone": true,
			"picture":       "https://test.com",
			"roleNames":     []string{"foo", "bar"},
			"scim":          true,
		}}
	m := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		require.Equal(t, "abc", req["loginId"])

		require.Equal(t, "name1", req["name"])
		require.Equal(t, "middleName1", req["middleName"])
		require.Equal(t, "+9724567890", req["phone"])
		reqVerifiedPhone := req["verifiedPhone"].(bool)
		require.True(t, reqVerifiedPhone)
		require.Equal(t, "https://test.com", req["picture"])
		roles := req["roleNames"].([]any)
		require.EqualValues(t, []any{"foo", "bar"}, roles)
		require.EqualValues(t, []any{"ali1", "ali2"}, req["additionalLoginIds"])
		scim := req["scim"].(bool)
		require.True(t, scim)
		_, ok := req["givenName"]
		require.False(t, ok)
		_, ok = req["familyName"]
		require.False(t, ok)
		_, ok = req["email"]
		require.False(t, ok)
		_, ok = req["userTenants"]
		require.False(t, ok)
		_, ok = req["customAttributes"]
		require.False(t, ok)
		_, ok = req["verifiedEmail"]
		require.False(t, ok)
		_, ok = req["ssoAppIds"]
		require.False(t, ok)
	}, response))
	user := &descope.PatchUserRequest{}
	patchedName := "name1"
	patchedMiddleName := "middleName1"
	patchedPhone := "+9724567890"
	patchedVerifiedPhone := true
	patchedPicture := "https://test.com"
	patchedRoles := []string{"foo", "bar"}
	patchedSCIM := true
	user.Name = &patchedName
	user.MiddleName = &patchedMiddleName
	user.Phone = &patchedPhone
	user.VerifiedPhone = &patchedVerifiedPhone
	user.Picture = &patchedPicture
	user.Roles = &patchedRoles
	user.SCIM = &patchedSCIM
	user.AdditionalLoginIDs = &[]string{"ali1", "ali2"}
	res, err := m.User().Patch(context.Background(), "abc", user)
	require.NoError(t, err)
	require.NotNil(t, res)
	require.Equal(t, "name1", res.Name)
	require.Equal(t, "middleName1", res.MiddleName)
	require.Equal(t, "+9724567890", res.Phone)
	require.True(t, res.VerifiedPhone)
	require.Equal(t, "https://test.com", res.Picture)
	require.EqualValues(t, patchedRoles, res.RoleNames)
	require.True(t, res.SCIM)
}

func TestUserPatchSuccess2(t *testing.T) {
	response := map[string]any{
		"user": map[string]any{
			"givenName":     "givenName1",
			"familyName":    "familyName1",
			"email":         "foo@bar.com",
			"verifiedEmail": true,
			"customAttributes": map[string]any{
				"ca1": "cavalue1",
			},
			"ssoAppIds": []string{"app1", "app2"},
		}}
	m := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		require.Equal(t, "abc", req["loginId"])

		require.Equal(t, "givenName1", req["givenName"])
		require.Equal(t, "familyName1", req["familyName"])
		require.Equal(t, "foo@bar.com", req["email"])
		reqVerifiedEmail := req["verifiedEmail"].(bool)
		require.True(t, reqVerifiedEmail)
		require.EqualValues(t, map[string]any{
			"ca1": "cavalue1",
		}, req["customAttributes"])
		ssoAppIDs := req["ssoAppIds"].([]any)
		require.EqualValues(t, []any{"app1", "app2"}, ssoAppIDs)
		userTenants := req["userTenants"].([]any)
		require.Len(t, userTenants, 2)
		for i := range userTenants {
			tenant := userTenants[i].(map[string]any)
			roleNames := tenant["roleNames"].([]any)
			if i == 0 {
				require.Equal(t, "t1", tenant["tenantId"])
				require.Len(t, roleNames, 2)
				require.Equal(t, "foo", roleNames[0])
				require.Equal(t, "foo2", roleNames[1])
			} else {
				require.Equal(t, "t2", tenant["tenantId"])
				require.Len(t, roleNames, 1)
				require.Equal(t, "bar", roleNames[0])
			}
		}

		_, ok := req["name"]
		require.False(t, ok)
		_, ok = req["middleName"]
		require.False(t, ok)
		_, ok = req["phone"]
		require.False(t, ok)
		_, ok = req["picture"]
		require.False(t, ok)
		_, ok = req["verifiedPhone"]
		require.False(t, ok)
		_, ok = req["roleNames"]
		require.False(t, ok)
	}, response))
	user := &descope.PatchUserRequest{}
	patchedGivenName := "givenName1"
	patchedFamilyName := "familyName1"
	patchedEmail := "foo@bar.com"
	patchedVerifiedEmail := true
	patchedCustomAttributes := map[string]any{
		"ca1": "cavalue1",
	}
	patchedTenants := []*descope.AssociatedTenant{
		{TenantID: "t1", Roles: []string{"foo", "foo2"}},
		{TenantID: "t2", Roles: []string{"bar"}},
	}
	patchedSSOAppIDs := []string{"app1", "app2"}
	user.GivenName = &patchedGivenName
	user.FamilyName = &patchedFamilyName
	user.Email = &patchedEmail
	user.VerifiedEmail = &patchedVerifiedEmail
	user.CustomAttributes = patchedCustomAttributes
	user.Tenants = &patchedTenants
	user.SSOAppIDs = &patchedSSOAppIDs
	res, err := m.User().Patch(context.Background(), "abc", user)
	require.NoError(t, err)
	require.NotNil(t, res)
	require.Equal(t, "givenName1", res.GivenName)
	require.Equal(t, "familyName1", res.FamilyName)
	require.Equal(t, "foo@bar.com", res.Email)
	require.True(t, res.VerifiedEmail)
	require.EqualValues(t, map[string]any{
		"ca1": "cavalue1",
	}, res.CustomAttributes)
	require.EqualValues(t, []string{"app1", "app2"}, res.SSOAppIDs)
}

func TestUserPatchBatchSuccess(t *testing.T) {
	response := map[string]any{
		"patchedUsers": []map[string]any{
			{
				"name":     "Updated Name 1",
				"email":    "user1@example.com",
				"userId":   "user-1-id",
				"loginIds": []string{"user1@example.com"},
			},
			{
				"name":     "Updated Name 2",
				"phone":    "+1234567890",
				"userId":   "user-2-id",
				"loginIds": []string{"user2@example.com"},
			},
		},
		"failedUsers":      []map[string]any{},
		"additionalErrors": map[string]any{},
	}

	m := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		require.NotNil(t, r.URL)
		require.Equal(t, "/v1/mgmt/user/patch/batch", r.URL.Path)
		require.Equal(t, http.MethodPatch, r.Method)

		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))

		users := req["users"].([]any)
		require.Len(t, users, 2)

		// Check first user
		user1 := users[0].(map[string]any)
		require.Equal(t, "user1@example.com", user1["loginId"])
		require.Equal(t, "Updated Name 1", user1["name"])
		require.Equal(t, "user1-updated@example.com", user1["email"])

		// Check second user
		user2 := users[1].(map[string]any)
		require.Equal(t, "user2@example.com", user2["loginId"])
		require.Equal(t, "Updated Name 2", user2["name"])
		require.Equal(t, "+1234567890", user2["phone"])
	}, response))

	// Prepare patch requests
	name1 := "Updated Name 1"
	email1 := "user1-updated@example.com"
	name2 := "Updated Name 2"
	phone2 := "+1234567890"

	users := []*descope.PatchUserBatchRequest{
		{
			LoginID: "user1@example.com",
			PatchUserRequest: &descope.PatchUserRequest{
				Name:  &name1,
				Email: &email1,
			},
		},
		{
			LoginID: "user2@example.com",
			PatchUserRequest: &descope.PatchUserRequest{
				Name:  &name2,
				Phone: &phone2,
			},
		},
	}

	res, err := m.User().PatchBatch(context.Background(), users)
	require.NoError(t, err)
	require.NotNil(t, res)
	require.Len(t, res.PatchedUsers, 2)
	require.Len(t, res.FailedUsers, 0)

	// Check first patched user
	require.Equal(t, "Updated Name 1", res.PatchedUsers[0].Name)
	require.Equal(t, "user1@example.com", res.PatchedUsers[0].Email)
	require.Equal(t, "user-1-id", res.PatchedUsers[0].UserID)

	// Check second patched user
	require.Equal(t, "Updated Name 2", res.PatchedUsers[1].Name)
	require.Equal(t, "user-2-id", res.PatchedUsers[1].UserID)
}

func TestUserPatchBatchWithFailures(t *testing.T) {
	response := map[string]any{
		"patchedUsers": []map[string]any{
			{
				"name":     "Updated Name 1",
				"email":    "user1@example.com",
				"userId":   "user-1-id",
				"loginIds": []string{"user1@example.com"},
			},
		},
		"failedUsers": []map[string]any{
			{
				"failure": "User not found",
				"user":    nil,
			},
		},
		"additionalErrors": map[string]any{
			"general": "Some users could not be processed",
		},
	}

	m := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		require.Equal(t, "/v1/mgmt/user/patch/batch", r.URL.Path)

		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))

		users := req["users"].([]any)
		require.Len(t, users, 2)
	}, response))

	// Prepare patch requests
	name1 := "Updated Name 1"
	email1 := "user1-updated@example.com"
	name2 := "Updated Name 2"

	users := []*descope.PatchUserBatchRequest{
		{
			LoginID: "user1@example.com",
			PatchUserRequest: &descope.PatchUserRequest{
				Name:  &name1,
				Email: &email1,
			},
		},
		{
			LoginID: "nonexistent@example.com",
			PatchUserRequest: &descope.PatchUserRequest{
				Name: &name2,
			},
		},
	}

	res, err := m.User().PatchBatch(context.Background(), users)
	require.NoError(t, err)
	require.NotNil(t, res)
	require.Len(t, res.PatchedUsers, 1)
	require.Len(t, res.FailedUsers, 1)

	// Check successful user
	require.Equal(t, "Updated Name 1", res.PatchedUsers[0].Name)
	require.Equal(t, "user-1-id", res.PatchedUsers[0].UserID)

	// Check failed user
	require.Equal(t, "User not found", res.FailedUsers[0].Failure)
	require.Nil(t, res.FailedUsers[0].User)

	// Check additional errors
	require.Contains(t, res.AdditionalErrors, "general")
	require.Equal(t, "Some users could not be processed", res.AdditionalErrors["general"])
}

func TestUserPatchBatchEmptyUsers(t *testing.T) {
	response := map[string]any{
		"patchedUsers":     []map[string]any{},
		"failedUsers":      []map[string]any{},
		"additionalErrors": map[string]any{},
	}

	m := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		require.Equal(t, "/v1/mgmt/user/patch/batch", r.URL.Path)

		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))

		users := req["users"].([]any)
		require.Len(t, users, 0)
	}, response))

	users := []*descope.PatchUserBatchRequest{}

	res, err := m.User().PatchBatch(context.Background(), users)
	require.NoError(t, err)
	require.NotNil(t, res)
	require.Len(t, res.PatchedUsers, 0)
	require.Len(t, res.FailedUsers, 0)
}

func TestUserPatchBatchNilUsers(t *testing.T) {
	response := map[string]any{
		"patchedUsers":     []map[string]any{},
		"failedUsers":      []map[string]any{},
		"additionalErrors": map[string]any{},
	}

	m := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		require.Equal(t, "/v1/mgmt/user/patch/batch", r.URL.Path)

		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))

		users := req["users"].([]any)
		require.Len(t, users, 0)
	}, response))

	res, err := m.User().PatchBatch(context.Background(), nil)
	require.NoError(t, err)
	require.NotNil(t, res)
	require.Len(t, res.PatchedUsers, 0)
	require.Len(t, res.FailedUsers, 0)
}

func TestUserPatchBatchWithComplexData(t *testing.T) {
	response := map[string]any{
		"patchedUsers": []map[string]any{
			{
				"name":       "Complex User",
				"givenName":  "Complex",
				"familyName": "User",
				"email":      "complex@example.com",
				"phone":      "+1-555-0123",
				"userId":     "complex-user-id",
				"loginIds":   []string{"complex@example.com"},
				"roleNames":  []string{"admin", "user"},
				"ssoAppIds":  []string{"app1", "app2"},
				"scim":       true,
				"status":     "invited",
				"customAttributes": map[string]any{
					"department": "Engineering",
					"level":      "senior",
				},
				"userTenants": []map[string]any{
					{
						"tenantId":  "tenant1",
						"roleNames": []string{"admin"},
					},
					{
						"tenantId":  "tenant2",
						"roleNames": []string{"user"},
					},
				},
			},
		},
		"failedUsers":      []map[string]any{},
		"additionalErrors": map[string]any{},
	}

	m := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		require.Equal(t, "/v1/mgmt/user/patch/batch", r.URL.Path)

		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))

		users := req["users"].([]any)
		require.Len(t, users, 1)

		user := users[0].(map[string]any)
		require.Equal(t, "complex@example.com", user["loginId"])
		require.Equal(t, "Complex User", user["name"])
		require.Equal(t, "Complex", user["givenName"])
		require.Equal(t, "User", user["familyName"])
		require.Equal(t, "complex@example.com", user["email"])
		require.Equal(t, "+1-555-0123", user["phone"])
		require.Equal(t, "invited", user["status"])
		require.True(t, user["scim"].(bool))

		roles := user["roleNames"].([]any)
		require.EqualValues(t, []any{"admin", "user"}, roles)

		ssoAppIDs := user["ssoAppIds"].([]any)
		require.EqualValues(t, []any{"app1", "app2"}, ssoAppIDs)

		customAttrs := user["customAttributes"].(map[string]any)
		require.Equal(t, "Engineering", customAttrs["department"])
		require.Equal(t, "senior", customAttrs["level"])

		tenants := user["userTenants"].([]any)
		require.Len(t, tenants, 2)
	}, response))

	// Prepare complex patch request
	name := "Complex User"
	givenName := "Complex"
	familyName := "User"
	email := "complex@example.com"
	phone := "+1-555-0123"
	scim := true
	status := descope.UserStatus("invited")
	roles := []string{"admin", "user"}
	ssoAppIDs := []string{"app1", "app2"}
	customAttrs := map[string]any{
		"department": "Engineering",
		"level":      "senior",
	}
	tenants := []*descope.AssociatedTenant{
		{TenantID: "tenant1", Roles: []string{"admin"}},
		{TenantID: "tenant2", Roles: []string{"user"}},
	}

	users := []*descope.PatchUserBatchRequest{
		{
			LoginID: "complex@example.com",
			PatchUserRequest: &descope.PatchUserRequest{
				Name:             &name,
				GivenName:        &givenName,
				FamilyName:       &familyName,
				Email:            &email,
				Phone:            &phone,
				SCIM:             &scim,
				Roles:            &roles,
				SSOAppIDs:        &ssoAppIDs,
				CustomAttributes: customAttrs,
				Tenants:          &tenants,
				Status:           &status,
			},
		},
	}

	res, err := m.User().PatchBatch(context.Background(), users)
	require.NoError(t, err)
	require.NotNil(t, res)
	require.Len(t, res.PatchedUsers, 1)
	require.Len(t, res.FailedUsers, 0)

	user := res.PatchedUsers[0]
	require.Equal(t, "Complex User", user.Name)
	require.Equal(t, "Complex", user.GivenName)
	require.Equal(t, "User", user.FamilyName)
	require.Equal(t, "complex@example.com", user.Email)
	require.Equal(t, "complex-user-id", user.UserID)
	require.Equal(t, "invited", user.Status)
	require.True(t, user.SCIM)
	require.EqualValues(t, []string{"admin", "user"}, user.RoleNames)
	require.EqualValues(t, []string{"app1", "app2"}, user.SSOAppIDs)
	require.Equal(t, "Engineering", user.CustomAttributes["department"])
	require.Equal(t, "senior", user.CustomAttributes["level"])
}

func TestUserPatchBatchError(t *testing.T) {
	m := newTestMgmt(nil, helpers.DoBadRequest(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		require.Equal(t, "/v1/mgmt/user/patch/batch", r.URL.Path)
	}))

	name := "Updated Name"
	users := []*descope.PatchUserBatchRequest{
		{
			LoginID: "user@example.com",
			PatchUserRequest: &descope.PatchUserRequest{
				Name: &name,
			},
		},
	}

	res, err := m.User().PatchBatch(context.Background(), users)
	require.Error(t, err)
	require.Nil(t, res)
}

func TestUserDeleteSuccess(t *testing.T) {
	m := newTestMgmt(nil, helpers.DoOk(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		require.Equal(t, "abc", req["loginId"])
	}))
	err := m.User().Delete(context.Background(), "abc")
	require.NoError(t, err)
}

func TestUserDeleteByUserIDSuccess(t *testing.T) {
	m := newTestMgmt(nil, helpers.DoOk(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		require.Equal(t, "abc", req["userId"])
	}))
	err := m.User().DeleteByUserID(context.Background(), "abc")
	require.NoError(t, err)
}

func TestDeleteAllTestUsersSuccess(t *testing.T) {
	visited := false
	m := newTestMgmt(nil, helpers.DoOk(func(r *http.Request) {
		visited = true
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
	}))
	err := m.User().DeleteAllTestUsers(context.Background())
	require.NoError(t, err)
	assert.True(t, visited)
}

func TestUserDeleteError(t *testing.T) {
	m := newTestMgmt(nil, helpers.DoOk(nil))
	err := m.User().Delete(context.Background(), "")
	require.Error(t, err)
}

func TestUserDeleteByUserIDError(t *testing.T) {
	m := newTestMgmt(nil, helpers.DoOk(nil))
	err := m.User().DeleteByUserID(context.Background(), "")
	require.Error(t, err)
}

func TestUserImportSuccess(t *testing.T) {
	response := map[string]any{
		"users": []any{
			map[string]any{
				"email": "a@b.c",
			},
		},
		"failures": []any{
			map[string]any{
				"user":   "foo",
				"reason": "bar",
			},
		},
	}
	m := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		body := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &body))
		require.Equal(t, "src", body["source"])
		require.Equal(t, "ZGVm", body["hashes"])
		require.Equal(t, "YWJj", body["users"])
		require.Equal(t, true, body["dryrun"])
	}, response))
	res, err := m.User().Import(context.Background(), "src", []byte("abc"), []byte("def"), true)
	require.NoError(t, err)
	require.NotNil(t, res)
	require.NotEmpty(t, res.Users)
	require.NotEmpty(t, res.Failures)
	require.Equal(t, "a@b.c", res.Users[0].Email)
	require.Equal(t, "foo", res.Failures[0].User)
	require.Equal(t, "bar", res.Failures[0].Reason)
}

func TestUserImportBadInput(t *testing.T) {
	m := newTestMgmt(nil, helpers.DoOk(nil))
	res, err := m.User().Import(context.Background(), "", []byte("abc"), []byte("def"), true)
	require.Error(t, err)
	require.Nil(t, res)
}

func TestUserImportError(t *testing.T) {
	m := newTestMgmt(nil, helpers.DoBadRequest(nil))
	res, err := m.User().Import(context.Background(), "src", []byte("abc"), []byte("def"), true)
	require.Error(t, err)
	require.Nil(t, res)
}

func TestUserLoadSuccess(t *testing.T) {
	response := map[string]any{
		"user": map[string]any{
			"email":        "a@b.c",
			"oidc":         true,
			"scimTenantId": "T1",
			"samlTenantId": "T2",
			"oidcTenantId": "T3",
		}}
	m := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		params := helpers.ReadParams(r)
		require.Equal(t, "abc", params["loginId"])
	}, response))
	res, err := m.User().Load(context.Background(), "abc")
	require.NoError(t, err)
	require.NotNil(t, res)
	require.Equal(t, "a@b.c", res.Email)
	assert.Equal(t, "T1", res.SCIMTenantID)
	assert.Equal(t, "T2", res.SAMLTenantID)
	assert.Equal(t, "T3", res.OIDCTenantID)
	assert.True(t, res.OIDC)
}

func TestUserLoadTenantStatus(t *testing.T) {
	response := map[string]any{
		"user": map[string]any{
			"email":  "a@b.c",
			"status": "enabled",
			"userTenants": []map[string]any{
				{"tenantId": "T1", "tenantName": "Acme", "roleNames": []string{"admin"}, "status": "disabled"},
				{"tenantId": "T2", "tenantName": "Beta", "roleNames": []string{}},
			},
		}}
	m := newTestMgmt(nil, helpers.DoOkWithBody(nil, response))
	res, err := m.User().Load(context.Background(), "abc")
	require.NoError(t, err)
	require.NotNil(t, res)
	assert.Equal(t, "enabled", res.Status)
	require.Len(t, res.UserTenants, 2)
	assert.Equal(t, "T1", res.UserTenants[0].TenantID)
	assert.Equal(t, []string{"admin"}, res.UserTenants[0].Roles)
	assert.Equal(t, "disabled", res.UserTenants[0].Status)
	assert.Equal(t, "T2", res.UserTenants[1].TenantID)
	assert.Empty(t, res.UserTenants[1].Status)
}

func TestUserLoadParsesRoleIds(t *testing.T) {
	response := map[string]any{
		"user": map[string]any{
			"email":   "a@b.c",
			"roleIds": []string{"gid1"},
			"userTenants": []map[string]any{
				{"tenantId": "t1", "roleNames": []string{"role1"}, "roleIds": []string{"rid1"}},
			},
		}}
	m := newTestMgmt(nil, helpers.DoOkWithBody(func(_ *http.Request) {}, response))
	res, err := m.User().Load(context.Background(), "abc")
	require.NoError(t, err)
	require.NotNil(t, res)
	require.EqualValues(t, []string{"gid1"}, res.RoleIDs)
	require.Len(t, res.UserTenants, 1)
	require.EqualValues(t, []string{"rid1"}, res.UserTenants[0].RoleIDs)
}

func TestSearchAllUsersParsesRoleIds(t *testing.T) {
	response := map[string]any{
		"users": []map[string]any{{
			"email":   "a@b.c",
			"roleIds": []string{"gid1"},
			"userTenants": []map[string]any{
				{"tenantId": "t1", "roleNames": []string{"role1"}, "roleIds": []string{"rid1"}},
			},
		}},
		"total": 1,
	}
	m := newTestMgmt(nil, helpers.DoOkWithBody(func(_ *http.Request) {}, response))
	res, _, err := m.User().SearchAll(context.Background(), &descope.UserSearchOptions{})
	require.NoError(t, err)
	require.Len(t, res, 1)
	require.EqualValues(t, []string{"gid1"}, res[0].RoleIDs)
	require.Len(t, res[0].UserTenants, 1)
	require.EqualValues(t, []string{"rid1"}, res[0].UserTenants[0].RoleIDs)
}

func TestUsersLoad(t *testing.T) {
	response := map[string]any{
		"users": []map[string]any{{
			"email": "a@b.c",
		}},
		"total": 1,
	}
	m := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		require.Equal(t, "/v1/mgmt/users/load", r.URL.Path)
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		assert.EqualValues(t, []any{"abc"}, req["userIds"])
		assert.EqualValues(t, true, req["includeInvalidUsers"])
	}, response))
	res, cnt, err := m.User().LoadUsers(context.Background(), []string{"abc"}, true)
	require.NoError(t, err)
	require.NotNil(t, res)
	require.Equal(t, "a@b.c", res[0].Email)
	assert.EqualValues(t, 1, cnt)
	// test error
	_, _, err = m.User().LoadUsers(context.Background(), []string{}, true)
	require.Error(t, err)
}

func TestUserLoadBadInput(t *testing.T) {
	m := newTestMgmt(nil, helpers.DoOk(nil))
	res, err := m.User().Load(context.Background(), "")
	require.Error(t, err)
	require.Nil(t, res)
}

func TestUserLoadError(t *testing.T) {
	m := newTestMgmt(nil, helpers.DoBadRequest(nil))
	res, err := m.User().Load(context.Background(), "abc")
	require.Error(t, err)
	require.Nil(t, res)
}

func TestUserLoadByUserIDSuccess(t *testing.T) {
	response := map[string]any{
		"user": map[string]any{
			"email": "a@b.c",
		}}
	m := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		params := helpers.ReadParams(r)
		require.Equal(t, "abc", params["userId"])
	}, response))
	res, err := m.User().LoadByUserID(context.Background(), "abc")
	require.NoError(t, err)
	require.NotNil(t, res)
	require.Equal(t, "a@b.c", res.Email)
}

func TestUserLoadByUserIDBadInput(t *testing.T) {
	m := newTestMgmt(nil, helpers.DoOk(nil))
	res, err := m.User().LoadByUserID(context.Background(), "")
	require.Error(t, err)
	require.Nil(t, res)
}

func TestUserLoadByUserIDError(t *testing.T) {
	m := newTestMgmt(nil, helpers.DoBadRequest(nil))
	res, err := m.User().LoadByUserID(context.Background(), "abc")
	require.Error(t, err)
	require.Nil(t, res)
}

func TestUserLogoutUserByUserIDSuccess(t *testing.T) {
	m := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		assert.EqualValues(t, "abc", req["userId"])
		assert.EqualValues(t, "", req["loginId"])
		assert.EqualValues(t, []any{"web"}, req["sessionTypes"])
	}, nil))
	err := m.User().LogoutUserByUserID(context.Background(), "abc", "web")
	require.NoError(t, err)
}

func TestUserLogoutUserByLoginIDSuccess(t *testing.T) {
	m := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		assert.EqualValues(t, "", req["userId"])
		assert.EqualValues(t, "abc", req["loginId"])
	}, nil))
	err := m.User().LogoutUser(context.Background(), "abc")
	require.NoError(t, err)
}

func TestUserLogoutUserByUserIdErr(t *testing.T) {
	m := newTestMgmt(nil, helpers.DoOkWithBody(func(_ *http.Request) {
		assert.Fail(t, "shouldn't get here")
	}, nil))
	err := m.User().LogoutUserByUserID(context.Background(), "")
	require.Error(t, err)
}

func TestUserLogoutUserByLoginIdErr(t *testing.T) {
	m := newTestMgmt(nil, helpers.DoOkWithBody(func(_ *http.Request) {
		assert.Fail(t, "shouldn't get here")
	}, nil))
	err := m.User().LogoutUser(context.Background(), "")
	require.Error(t, err)
}

func TestUserLogoutSessionsCreatedBetweenSuccess(t *testing.T) {
	before := time.Date(2026, 11, 4, 12, 0, 0, 0, time.FixedZone("x", 2*60*60))
	after := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
	response := map[string]any{
		"id":           "r1",
		"after":        "2026-11-01T00:00:00Z",
		"before":       "2026-11-04T10:00:00Z",
		"sessionTypes": []string{"web"},
	}
	m := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		require.True(t, strings.HasSuffix(r.URL.Path, "/v1/mgmt/user/logout/sessions"))
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		assert.EqualValues(t, "2026-11-04T10:00:00Z", req["sessionsCreatedBefore"])
		assert.EqualValues(t, "2026-11-01T00:00:00Z", req["sessionsCreatedAfter"])
		assert.EqualValues(t, []any{"web"}, req["sessionTypes"])
	}, response))
	res, err := m.User().LogoutSessionsCreatedBetween(context.Background(), &before, &after, "web")
	require.NoError(t, err)
	require.NotNil(t, res)
	assert.Equal(t, "r1", res.ID)
	assert.True(t, after.Equal(res.After))
	assert.True(t, before.Equal(res.Before))
	assert.Equal(t, []string{"web"}, res.SessionTypes)
}

func TestUserLogoutSessionsCreatedBetweenOpenEndedSuccess(t *testing.T) {
	before := time.Date(2026, 11, 4, 10, 0, 0, 0, time.UTC)
	response := map[string]any{
		"id":     "r1",
		"after":  "1970-01-01T00:00:00Z",
		"before": "2026-11-04T10:00:00Z",
	}
	m := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		assert.EqualValues(t, "2026-11-04T10:00:00Z", req["sessionsCreatedBefore"])
		assert.NotContains(t, req, "sessionsCreatedAfter")
		assert.NotContains(t, req, "sessionTypes")
	}, response))
	res, err := m.User().LogoutSessionsCreatedBetween(context.Background(), &before, nil)
	require.NoError(t, err)
	require.NotNil(t, res)
	assert.Equal(t, "r1", res.ID)
	assert.True(t, time.Unix(0, 0).Equal(res.After))
	assert.True(t, before.Equal(res.Before))
	assert.Empty(t, res.SessionTypes)
}

func TestUserLogoutSessionsCreatedBetweenErr(t *testing.T) {
	m := newTestMgmt(nil, helpers.DoOkWithBody(func(_ *http.Request) {
		assert.Fail(t, "shouldn't get here")
	}, nil))
	res, err := m.User().LogoutSessionsCreatedBetween(context.Background(), nil, nil)
	require.ErrorIs(t, err, descope.ErrInvalidArguments)
	require.Nil(t, res)
}

func TestUserLogoutSessionsCreatedBetweenBeforeOmittedSuccess(t *testing.T) {
	after := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
	response := map[string]any{
		"id":     "r1",
		"after":  "2026-11-01T00:00:00Z",
		"before": "2026-11-04T10:00:00Z",
	}
	m := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		assert.NotContains(t, req, "sessionsCreatedBefore")
		assert.EqualValues(t, "2026-11-01T00:00:00Z", req["sessionsCreatedAfter"])
	}, response))
	res, err := m.User().LogoutSessionsCreatedBetween(context.Background(), nil, &after)
	require.NoError(t, err)
	require.NotNil(t, res)
	assert.Equal(t, "r1", res.ID)
	assert.True(t, after.Equal(res.After))
	assert.True(t, time.Date(2026, 11, 4, 10, 0, 0, 0, time.UTC).Equal(res.Before))
}

func TestUserLogoutSessionsCreatedBetweenBadTime(t *testing.T) {
	m := newTestMgmt(nil, helpers.DoOkWithBody(nil, map[string]any{"id": "r1", "before": "not-a-time"}))
	now := time.Now()
	res, err := m.User().LogoutSessionsCreatedBetween(context.Background(), &now, nil)
	require.Error(t, err)
	require.Nil(t, res)
}

func TestUserLogoutSessionsCreatedBetweenServerErr(t *testing.T) {
	m := newTestMgmt(nil, helpers.DoBadRequest(nil))
	now := time.Now()
	res, err := m.User().LogoutSessionsCreatedBetween(context.Background(), &now, nil)
	require.Error(t, err)
	require.Nil(t, res)
}

func TestUserListLogoutSessionRangesSuccess(t *testing.T) {
	response := map[string]any{
		"ranges": []map[string]any{
			{"id": "r1", "after": "1970-01-01T00:00:00Z", "before": "2026-11-04T10:00:00Z"},
			{"id": "r2", "after": "2026-11-01T00:00:00Z", "before": "2026-11-02T00:00:00Z", "sessionTypes": []string{"web", "mobile"}},
		},
	}
	m := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		require.True(t, strings.HasSuffix(r.URL.Path, "/v1/mgmt/user/logout/sessions/list"))
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		assert.Empty(t, req)
	}, response))
	res, err := m.User().ListLogoutSessionRanges(context.Background())
	require.NoError(t, err)
	require.Len(t, res, 2)
	assert.Equal(t, "r1", res[0].ID)
	assert.True(t, time.Unix(0, 0).Equal(res[0].After))
	assert.True(t, time.Date(2026, 11, 4, 10, 0, 0, 0, time.UTC).Equal(res[0].Before))
	assert.Empty(t, res[0].SessionTypes)
	assert.Equal(t, "r2", res[1].ID)
	assert.True(t, time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC).Equal(res[1].After))
	assert.True(t, time.Date(2026, 11, 2, 0, 0, 0, 0, time.UTC).Equal(res[1].Before))
	assert.Equal(t, []string{"web", "mobile"}, res[1].SessionTypes)
}

func TestUserListLogoutSessionRangesBadTime(t *testing.T) {
	m := newTestMgmt(nil, helpers.DoOkWithBody(nil, map[string]any{"ranges": []map[string]any{{"id": "r1", "after": "bad"}}}))
	res, err := m.User().ListLogoutSessionRanges(context.Background())
	require.Error(t, err)
	require.Nil(t, res)
}

func TestUserListLogoutSessionRangesErr(t *testing.T) {
	m := newTestMgmt(nil, helpers.DoBadRequest(nil))
	res, err := m.User().ListLogoutSessionRanges(context.Background())
	require.Error(t, err)
	require.Nil(t, res)
}

func TestUserDeleteLogoutSessionRangeSuccess(t *testing.T) {
	m := newTestMgmt(nil, helpers.DoOk(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		require.True(t, strings.HasSuffix(r.URL.Path, "/v1/mgmt/user/logout/sessions/delete"))
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		assert.EqualValues(t, "r1", req["id"])
	}))
	err := m.User().DeleteLogoutSessionRange(context.Background(), "r1")
	require.NoError(t, err)
}

func TestUserDeleteLogoutSessionRangeNotFound(t *testing.T) {
	m := newTestMgmt(nil, func(_ *http.Request) (*http.Response, error) {
		body := `{"errorCode":"E123456","errorDescription":"Not found"}`
		return &http.Response{StatusCode: http.StatusNotFound, Body: io.NopCloser(strings.NewReader(body))}, nil
	})
	err := m.User().DeleteLogoutSessionRange(context.Background(), "unknown")
	require.Error(t, err)
	assert.True(t, descope.IsNotFoundError(err))
}

func TestUserDeleteLogoutSessionRangeErr(t *testing.T) {
	m := newTestMgmt(nil, helpers.DoOkWithBody(func(_ *http.Request) {
		assert.Fail(t, "shouldn't get here")
	}, nil))
	err := m.User().DeleteLogoutSessionRange(context.Background(), "")
	require.ErrorIs(t, err, descope.ErrInvalidArguments)
}

func TestSearchAllUsersSuccess(t *testing.T) {
	response := map[string]any{
		"users": []map[string]any{{
			"email":              "a@b.c",
			"lockReason":         "password",
			"tempLockExpiration": 1791105360,
			"oidc":               true,
			"scimTenantId":       "T1",
			"samlTenantId":       "T2",
			"oidcTenantId":       "T3",
		}},
		"total": 85,
	}
	tenantIDs := []string{"t1"}
	roleNames := []string{"role1"}
	m := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		require.NotNil(t, r.URL)
		require.Equal(t, "/v2/mgmt/user/search", r.URL.Path)
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		require.EqualValues(t, tenantIDs[0], req["tenantIds"].([]any)[0])
		require.EqualValues(t, roleNames[0], req["roleNames"].([]any)[0])
		require.EqualValues(t, descope.UserStatusDisabled, req["statuses"].([]any)[0])
		require.EqualValues(t, 100, req["limit"])
		require.EqualValues(t, 0, req["page"])
		require.EqualValues(t, map[string]any{"a": "b"}, req["customAttributes"])
		require.EqualValues(t, []any{"a@b.com"}, req["emails"])
		require.EqualValues(t, []any{"+11111111"}, req["phones"])
		require.EqualValues(t, "blue", req["text"])
		require.EqualValues(t, []any([]any{map[string]any{"desc": true, "field": "nono"}, map[string]any{"desc": false, "field": "lolo"}}), req["sort"])
		require.EqualValues(t, map[string]any{"tenant1": map[string]any{"values": []any{"id1", "id2"}}}, req["tenantRoleIds"])
		require.EqualValues(t, map[string]any{"tenant2": map[string]any{"values": []any{"name1", "name2"}}}, req["tenantRoleNames"])
		require.EqualValues(t, []any{"password", "totp"}, req["lockReasons"])
		require.EqualValues(t, []any{"recovery_codes"}, req["tempLockReasons"])
		require.Equal(t, "t1", req["statusTenantId"])
	}, response))
	res, total, err := m.User().SearchAll(context.Background(), &descope.UserSearchOptions{
		Statuses:         []descope.UserStatus{descope.UserStatusDisabled},
		TenantIDs:        tenantIDs,
		Roles:            roleNames,
		Limit:            100,
		CustomAttributes: map[string]any{"a": "b"},
		Emails:           []string{"a@b.com"},
		Phones:           []string{"+11111111"},
		Text:             "blue",
		Sort: []descope.UserSearchSort{
			{Field: "nono", Desc: true},
			{Field: "lolo", Desc: false},
		},
		TenantRoleIDs:   map[string]*descope.RoleList{"tenant1": {Values: []string{"id1", "id2"}}},
		TenantRoleNames: map[string]*descope.RoleList{"tenant2": {Values: []string{"name1", "name2"}}},
		LockReasons:     []string{"password", "totp"},
		TempLockReasons: []string{"recovery_codes"},
		StatusTenantID:  "t1",
	})
	require.NoError(t, err)
	require.NotNil(t, res)
	require.Len(t, res, 1)
	require.Equal(t, "a@b.c", res[0].Email)
	require.Equal(t, "password", res[0].LockReason)
	require.EqualValues(t, 1791105360, res[0].TempLockExpiration)
	assert.Equal(t, "T1", res[0].SCIMTenantID)
	assert.Equal(t, "T2", res[0].SAMLTenantID)
	assert.Equal(t, "T3", res[0].OIDCTenantID)
	assert.True(t, res[0].OIDC)
	require.Equal(t, 85, total)
}

func TestSearchAllUsersOmitsUnsetLockFilters(t *testing.T) {
	m := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		require.NotContains(t, req, "lockReasons")
		require.NotContains(t, req, "tempLockReasons")
		require.NotContains(t, req, "statusTenantId")
	}, map[string]any{"users": []map[string]any{{"email": "a@b.c"}}, "total": 1}))
	res, _, err := m.User().SearchAll(context.Background(), &descope.UserSearchOptions{})
	require.NoError(t, err)
	require.Len(t, res, 1)
	require.Empty(t, res[0].LockReason)
	require.Zero(t, res[0].TempLockExpiration)
}

func TestSearchAllTestUsersSuccess(t *testing.T) {
	response := map[string]any{
		"users": []map[string]any{{
			"email": "a@b.c",
			"test":  true,
		}},
		"total": 85,
	}
	m := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		require.NotNil(t, r.URL)
		require.Equal(t, "/v2/mgmt/user/search/test", r.URL.Path)
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		require.EqualValues(t, true, req["testUsersOnly"].(bool))
		require.EqualValues(t, true, req["withTestUser"].(bool))
		require.EqualValues(t, []any{"a@b.com"}, req["emails"])
		require.EqualValues(t, map[string]any{"tenant1": map[string]any{"values": []any{"id1", "id2"}}}, req["tenantRoleIds"])
		require.EqualValues(t, map[string]any{"tenant2": map[string]any{"values": []any{"name1", "name2"}}}, req["tenantRoleNames"])
	}, response))
	res, _, err := m.User().SearchAllTestUsers(context.Background(), &descope.UserSearchOptions{
		Emails:          []string{"a@b.com"},
		TenantRoleIDs:   map[string]*descope.RoleList{"tenant1": {Values: []string{"id1", "id2"}}},
		TenantRoleNames: map[string]*descope.RoleList{"tenant2": {Values: []string{"name1", "name2"}}},
	})
	require.NoError(t, err)
	require.NotNil(t, res)
	require.Len(t, res, 1)
	require.Equal(t, "a@b.c", res[0].Email)
	require.Equal(t, true, res[0].Test)
}

func TestSearchAllTestUsersSuccessEmptyOptions(t *testing.T) {
	response := map[string]any{
		"users": []map[string]any{{
			"email": "a@b.c",
			"test":  true,
		}},
		"total": 85,
	}

	m := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		require.NotNil(t, r.URL)
		require.Equal(t, "/v2/mgmt/user/search/test", r.URL.Path)
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		require.EqualValues(t, true, req["testUsersOnly"].(bool))
		require.EqualValues(t, true, req["withTestUser"].(bool))
	}, response))
	res, _, err := m.User().SearchAllTestUsers(context.Background(), nil)
	require.NoError(t, err)
	require.NotNil(t, res)
	require.Len(t, res, 1)
	require.Equal(t, "a@b.c", res[0].Email)
	require.Equal(t, true, res[0].Test)
}

func TestSearchAllUsersError(t *testing.T) {
	m := newTestMgmt(nil, helpers.DoBadRequest(nil))
	res, total, err := m.User().SearchAll(context.Background(), nil)
	require.Error(t, err)
	require.Nil(t, res)
	require.Zero(t, total)
}

func TestSearchAllUsersBadRequest(t *testing.T) {
	m := newTestMgmt(nil, helpers.DoBadRequest(nil))
	res, total, err := m.User().SearchAll(context.Background(), &descope.UserSearchOptions{Limit: -1})
	require.ErrorIs(t, err, descope.ErrInvalidArguments)
	require.Contains(t, err.Error(), "limit")
	require.Nil(t, res)
	require.Zero(t, total)

	res, total, err = m.User().SearchAll(context.Background(), &descope.UserSearchOptions{Page: -1})
	require.ErrorIs(t, err, descope.ErrInvalidArguments)
	require.Contains(t, err.Error(), "page")
	require.Nil(t, res)
	require.Zero(t, total)
}

func TestUserActivateSuccess(t *testing.T) {
	response := map[string]any{
		"user": map[string]any{
			"status": "enabled",
		}}
	m := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		require.Equal(t, "abc", req["loginId"])
		require.Equal(t, "enabled", req["status"])
	}, response))
	res, err := m.User().Activate(context.Background(), "abc")
	require.NoError(t, err)
	require.NotNil(t, res)
	require.Equal(t, "enabled", res.Status)
}

func TestUserActivateBadInput(t *testing.T) {
	m := newTestMgmt(nil, helpers.DoOk(nil))
	res, err := m.User().Activate(context.Background(), "")
	require.Error(t, err)
	require.Nil(t, res)
}

func TestUserActivateError(t *testing.T) {
	m := newTestMgmt(nil, helpers.DoBadRequest(nil))
	res, err := m.User().Activate(context.Background(), "abc")
	require.Error(t, err)
	require.Nil(t, res)
}

func TestUserDeactivateSuccess(t *testing.T) {
	response := map[string]any{
		"user": map[string]any{
			"status": "disabled",
		}}
	m := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		require.Equal(t, "abc", req["loginId"])
		require.Equal(t, "disabled", req["status"])
	}, response))
	res, err := m.User().Deactivate(context.Background(), "abc")
	require.NoError(t, err)
	require.NotNil(t, res)
	require.Equal(t, "disabled", res.Status)
}

func TestUserDeactivateBadInput(t *testing.T) {
	m := newTestMgmt(nil, helpers.DoOk(nil))
	res, err := m.User().Deactivate(context.Background(), "")
	require.Error(t, err)
	require.Nil(t, res)
}

func TestUserDeactivateError(t *testing.T) {
	m := newTestMgmt(nil, helpers.DoBadRequest(nil))
	res, err := m.User().Deactivate(context.Background(), "abc")
	require.Error(t, err)
	require.Nil(t, res)
}

func TestUserUpdateLoginIDSuccess(t *testing.T) {
	response := map[string]any{
		"user": map[string]any{
			"email":         "a@b.c",
			"verifiedEmail": true,
		}}
	m := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		require.Equal(t, "abc", req["loginId"])
		require.Equal(t, "a@b.c", req["newLoginId"])
	}, response))
	res, err := m.User().UpdateLoginID(context.Background(), "abc", "a@b.c")
	require.NoError(t, err)
	require.NotNil(t, res)
}

func TestUserUpdateLoginIDBadInput(t *testing.T) {
	m := newTestMgmt(nil, helpers.DoOk(nil))
	res, err := m.User().UpdateLoginID(context.Background(), "", "a@b.c")
	require.Error(t, err)
	require.Nil(t, res)
}

func TestUserUpdateEmailSuccess(t *testing.T) {
	response := map[string]any{
		"user": map[string]any{
			"email":         "a@b.c",
			"verifiedEmail": true,
		}}
	m := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		require.Equal(t, "abc", req["loginId"])
		require.Equal(t, "a@b.c", req["email"])
		require.Equal(t, true, req["verified"])
		require.Equal(t, true, req["failOnConflict"])
	}, response))
	res, err := m.User().UpdateEmail(context.Background(), "abc", "a@b.c", true, true)
	require.NoError(t, err)
	require.NotNil(t, res)
	require.Equal(t, "a@b.c", res.Email)
	require.Equal(t, true, res.VerifiedEmail)
}

func TestUserUpdateEmailBadInput(t *testing.T) {
	m := newTestMgmt(nil, helpers.DoOk(nil))
	res, err := m.User().UpdateEmail(context.Background(), "", "a@b.c", true, true)
	require.Error(t, err)
	require.Nil(t, res)
}

func TestUserUpdateEmailError(t *testing.T) {
	m := newTestMgmt(nil, helpers.DoBadRequest(nil))
	res, err := m.User().UpdateEmail(context.Background(), "abc", "a@b.c", true, true)
	require.Error(t, err)
	require.Nil(t, res)
}

func TestUserUpdatePhoneSuccess(t *testing.T) {
	response := map[string]any{
		"user": map[string]any{
			"phone":         "+18005551234",
			"verifiedPhone": false,
		}}
	m := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		require.Equal(t, "abc", req["loginId"])
		require.Equal(t, "+18005551234", req["phone"])
		require.Equal(t, false, req["verified"])
		require.Equal(t, false, req["failOnConflict"])
	}, response))
	res, err := m.User().UpdatePhone(context.Background(), "abc", "+18005551234", false, false)
	require.NoError(t, err)
	require.NotNil(t, res)
	require.Equal(t, "+18005551234", res.Phone)
	require.Equal(t, false, res.VerifiedPhone)
}

func TestUserUpdatePhoneBadInput(t *testing.T) {
	m := newTestMgmt(nil, helpers.DoOk(nil))
	res, err := m.User().UpdatePhone(context.Background(), "", "+18005551234", true, true)
	require.Error(t, err)
	require.Nil(t, res)
}

func TestUserUpdatePhoneError(t *testing.T) {
	m := newTestMgmt(nil, helpers.DoBadRequest(nil))
	res, err := m.User().UpdatePhone(context.Background(), "abc", "+18005551234", true, true)
	require.Error(t, err)
	require.Nil(t, res)
}

func TestUserUpdateDisplayNameSuccess(t *testing.T) {
	response := map[string]any{
		"user": map[string]any{
			"name": "foo",
		}}
	m := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		require.Equal(t, "abc", req["loginId"])
		require.Equal(t, "foo", req["displayName"])
	}, response))
	res, err := m.User().UpdateDisplayName(context.Background(), "abc", "foo")
	require.NoError(t, err)
	require.NotNil(t, res)
	require.Equal(t, "foo", res.Name)
}

func TestUserUpdateDisplayNameBadInput(t *testing.T) {
	m := newTestMgmt(nil, helpers.DoOk(nil))
	res, err := m.User().UpdateDisplayName(context.Background(), "", "foo")
	require.Error(t, err)
	require.Nil(t, res)
}

func TestUserUpdateDisplayNameError(t *testing.T) {
	m := newTestMgmt(nil, helpers.DoBadRequest(nil))
	res, err := m.User().UpdateDisplayName(context.Background(), "abc", "foo")
	require.Error(t, err)
	require.Nil(t, res)
}

func TestUserUpdateNamesSuccess(t *testing.T) {
	response := map[string]any{
		"user": map[string]any{
			"name": "foo",
		}}
	m := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		require.Equal(t, "abc", req["loginId"])
		require.Equal(t, "g", req["givenName"])
		require.Equal(t, "m", req["middleName"])
		require.Equal(t, "f", req["familyName"])
	}, response))
	res, err := m.User().UpdateUserNames(context.Background(), "abc", "g", "m", "f")
	require.NoError(t, err)
	require.NotNil(t, res)
	require.Equal(t, "foo", res.Name)
}

func TestUserUpdateNamesBadInput(t *testing.T) {
	m := newTestMgmt(nil, helpers.DoOk(nil))
	res, err := m.User().UpdateUserNames(context.Background(), "", "g", "m", "f")
	require.Error(t, err)
	require.Nil(t, res)
}

func TestUserUpdateNamesError(t *testing.T) {
	m := newTestMgmt(nil, helpers.DoBadRequest(nil))
	res, err := m.User().UpdateUserNames(context.Background(), "abc", "g", "m", "f")
	require.Error(t, err)
	require.Nil(t, res)
}

func TestUserUpdatePictureSuccess(t *testing.T) {
	response := map[string]any{
		"user": map[string]any{
			"name": "foo",
		}}
	m := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		require.Equal(t, "abc", req["loginId"])
		require.Equal(t, "foo", req["picture"])
	}, response))
	res, err := m.User().UpdatePicture(context.Background(), "abc", "foo")
	require.NoError(t, err)
	require.NotNil(t, res)
	require.Equal(t, "foo", res.Name)
}

func TestUserUpdatePictureBadInput(t *testing.T) {
	m := newTestMgmt(nil, helpers.DoOk(nil))
	res, err := m.User().UpdatePicture(context.Background(), "", "foo")
	require.Error(t, err)
	require.Nil(t, res)
}

func TestUserUpdatePictureError(t *testing.T) {
	m := newTestMgmt(nil, helpers.DoBadRequest(nil))
	res, err := m.User().UpdatePicture(context.Background(), "abc", "foo")
	require.Error(t, err)
	require.Nil(t, res)
}

func TestUserUpdateCustomAttributeSuccess(t *testing.T) {
	response := map[string]any{
		"user": map[string]any{
			"name": "foo",
		}}
	m := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		require.Equal(t, "abc", req["loginId"])
		require.Equal(t, "foo", req["attributeKey"])
		require.Equal(t, "bar", req["attributeValue"])
	}, response))
	res, err := m.User().UpdateCustomAttribute(context.Background(), "abc", "foo", "bar")
	require.NoError(t, err)
	require.NotNil(t, res)
	require.Equal(t, "foo", res.Name)
}

func TestUserUpdateCustomAttributeBadInput(t *testing.T) {
	m := newTestMgmt(nil, helpers.DoOk(nil))
	res, err := m.User().UpdateCustomAttribute(context.Background(), "", "foo", "bar")
	require.Error(t, err)
	require.Nil(t, res)
	res, err = m.User().UpdateCustomAttribute(context.Background(), "id", "", "bar")
	require.Error(t, err)
	require.Nil(t, res)
}

func TestUserUpdateCustomAttributeError(t *testing.T) {
	m := newTestMgmt(nil, helpers.DoBadRequest(nil))
	res, err := m.User().UpdateCustomAttribute(context.Background(), "abc", "foo", "bar")
	require.Error(t, err)
	require.Nil(t, res)
}

func TestUserAddRoleSuccess(t *testing.T) {
	response := map[string]any{
		"user": map[string]any{
			"roleNames": []string{"foo"},
		}}
	m := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		assert.True(t, strings.HasPrefix(r.URL.RequestURI(), "/v2/"))
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		require.Equal(t, "abc", req["loginId"])
		require.Equal(t, []any{"foo"}, req["roleNames"])
	}, response))
	res, err := m.User().AddRoles(context.Background(), "abc", []string{"foo"})
	require.NoError(t, err)
	require.NotNil(t, res)
	require.Equal(t, []string{"foo"}, res.RoleNames)
}

func TestUserAddRoleBadInput(t *testing.T) {
	m := newTestMgmt(nil, helpers.DoOk(nil))
	res, err := m.User().AddRoles(context.Background(), "", []string{"foo"})
	require.Error(t, err)
	require.Nil(t, res)
}

func TestUserAddRoleError(t *testing.T) {
	m := newTestMgmt(nil, helpers.DoBadRequest(nil))
	res, err := m.User().AddRoles(context.Background(), "abc", []string{"foo"})
	require.Error(t, err)
	require.Nil(t, res)
}

func TestUserSetRoleSuccess(t *testing.T) {
	response := map[string]any{
		"user": map[string]any{
			"roleNames": []string{"foo"},
		}}
	m := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		require.Equal(t, "abc", req["loginId"])
		require.Equal(t, []any{"foo"}, req["roleNames"])
	}, response))
	res, err := m.User().SetRoles(context.Background(), "abc", []string{"foo"})
	require.NoError(t, err)
	require.NotNil(t, res)
	require.Equal(t, []string{"foo"}, res.RoleNames)
}

func TestUserSetRoleBadInput(t *testing.T) {
	m := newTestMgmt(nil, helpers.DoOk(nil))
	res, err := m.User().SetRoles(context.Background(), "", []string{"foo"})
	require.Error(t, err)
	require.Nil(t, res)
}

func TestUserSetRoleError(t *testing.T) {
	m := newTestMgmt(nil, helpers.DoBadRequest(nil))
	res, err := m.User().SetRoles(context.Background(), "abc", []string{"foo"})
	require.Error(t, err)
	require.Nil(t, res)
}

func TestUserRemoveRoleSuccess(t *testing.T) {
	response := map[string]any{
		"user": map[string]any{
			"roleNames": []string{"qux", "zut"},
		}}
	m := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		require.Equal(t, "abc", req["loginId"])
		require.Equal(t, []any{"foo", "bar"}, req["roleNames"])
	}, response))
	res, err := m.User().RemoveRoles(context.Background(), "abc", []string{"foo", "bar"})
	require.NoError(t, err)
	require.NotNil(t, res)
	require.Equal(t, []string{"qux", "zut"}, res.RoleNames)
}

func TestUserRemoveRoleBadInput(t *testing.T) {
	m := newTestMgmt(nil, helpers.DoOk(nil))
	res, err := m.User().RemoveRoles(context.Background(), "", []string{"foo", "bar"})
	require.Error(t, err)
	require.Nil(t, res)
}

func TestUserRemoveRoleError(t *testing.T) {
	m := newTestMgmt(nil, helpers.DoBadRequest(nil))
	res, err := m.User().RemoveRoles(context.Background(), "abc", []string{"foo", "bar"})
	require.Error(t, err)
	require.Nil(t, res)
}

func TestUserAddSSOAppsSuccess(t *testing.T) {
	response := map[string]any{
		"user": map[string]any{
			"ssoAppIds": []string{"foo"},
		}}
	m := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		require.Equal(t, "abc", req["loginId"])
		require.Equal(t, []any{"foo"}, req["ssoAppIds"])
	}, response))
	res, err := m.User().AddSSOApps(context.Background(), "abc", []string{"foo"})
	require.NoError(t, err)
	require.NotNil(t, res)
	require.Equal(t, []string{"foo"}, res.SSOAppIDs)
}

func TestUserAddSSOAppsBadInput(t *testing.T) {
	m := newTestMgmt(nil, helpers.DoOk(nil))
	res, err := m.User().AddSSOApps(context.Background(), "", []string{"foo"})
	require.Error(t, err)
	require.Nil(t, res)
}

func TestUserAddSSOAppsError(t *testing.T) {
	m := newTestMgmt(nil, helpers.DoBadRequest(nil))
	res, err := m.User().AddSSOApps(context.Background(), "abc", []string{"foo"})
	require.Error(t, err)
	require.Nil(t, res)
}

func TestUserSetSSOAppsSuccess(t *testing.T) {
	response := map[string]any{
		"user": map[string]any{
			"ssoAppIds": []string{"foo"},
		}}
	m := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		require.Equal(t, "abc", req["loginId"])
		require.Equal(t, []any{"foo"}, req["ssoAppIds"])
	}, response))
	res, err := m.User().SetSSOApps(context.Background(), "abc", []string{"foo"})
	require.NoError(t, err)
	require.NotNil(t, res)
	require.Equal(t, []string{"foo"}, res.SSOAppIDs)
}

func TestUserSetSSOAppsBadInput(t *testing.T) {
	m := newTestMgmt(nil, helpers.DoOk(nil))
	res, err := m.User().SetSSOApps(context.Background(), "", []string{"foo"})
	require.Error(t, err)
	require.Nil(t, res)
}

func TestUserSetSSOAppsError(t *testing.T) {
	m := newTestMgmt(nil, helpers.DoBadRequest(nil))
	res, err := m.User().SetSSOApps(context.Background(), "abc", []string{"foo"})
	require.Error(t, err)
	require.Nil(t, res)
}

func TestUserRemoveSSOAppsSuccess(t *testing.T) {
	response := map[string]any{
		"user": map[string]any{
			"ssoAppIds": []string{"qux", "zut"},
		}}
	m := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		require.Equal(t, "abc", req["loginId"])
		require.Equal(t, []any{"foo", "bar"}, req["ssoAppIds"])
	}, response))
	res, err := m.User().RemoveSSOApps(context.Background(), "abc", []string{"foo", "bar"})
	require.NoError(t, err)
	require.NotNil(t, res)
	require.Equal(t, []string{"qux", "zut"}, res.SSOAppIDs)
}

func TestUserRemoveSSOAppsBadInput(t *testing.T) {
	m := newTestMgmt(nil, helpers.DoOk(nil))
	res, err := m.User().RemoveSSOApps(context.Background(), "", []string{"foo", "bar"})
	require.Error(t, err)
	require.Nil(t, res)
}

func TestUserRemoveSSOAppsError(t *testing.T) {
	m := newTestMgmt(nil, helpers.DoBadRequest(nil))
	res, err := m.User().RemoveSSOApps(context.Background(), "abc", []string{"foo", "bar"})
	require.Error(t, err)
	require.Nil(t, res)
}

func TestUserAddTenantSuccess(t *testing.T) {
	response := map[string]any{
		"user": map[string]any{
			"userTenants": []map[string]any{
				{"tenantId": "123"},
				{"tenantId": "456"},
			},
		}}
	m := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		require.Equal(t, "abc", req["loginId"])
		require.Equal(t, "456", req["tenantId"])
	}, response))
	res, err := m.User().AddTenant(context.Background(), "abc", "456")
	require.NoError(t, err)
	require.NotNil(t, res)
	require.Len(t, res.UserTenants, 2)
	require.Equal(t, "123", res.UserTenants[0].TenantID)
	require.Equal(t, "456", res.UserTenants[1].TenantID)
}

func TestUserAddTenantBadInput(t *testing.T) {
	m := newTestMgmt(nil, helpers.DoOk(nil))
	res, err := m.User().AddTenant(context.Background(), "", "123")
	require.Error(t, err)
	require.Nil(t, res)
}

func TestUserAddTenantError(t *testing.T) {
	m := newTestMgmt(nil, helpers.DoBadRequest(nil))
	res, err := m.User().AddTenant(context.Background(), "abc", "123")
	require.Error(t, err)
	require.Nil(t, res)
}

func TestUserRemoveTenantSuccess(t *testing.T) {
	response := map[string]any{
		"user": map[string]any{
			"userTenants": []map[string]any{
				{"tenantId": "123"},
			},
		}}
	m := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		require.Equal(t, "abc", req["loginId"])
		require.Equal(t, "456", req["tenantId"])
	}, response))
	res, err := m.User().RemoveTenant(context.Background(), "abc", "456")
	require.NoError(t, err)
	require.NotNil(t, res)
	require.Len(t, res.UserTenants, 1)
	require.Equal(t, "123", res.UserTenants[0].TenantID)
}

func TestUserRemoveTenantBadInput(t *testing.T) {
	m := newTestMgmt(nil, helpers.DoOk(nil))
	res, err := m.User().RemoveTenant(context.Background(), "", "123")
	require.Error(t, err)
	require.Nil(t, res)
}

func TestUserRemoveTenantError(t *testing.T) {
	m := newTestMgmt(nil, helpers.DoBadRequest(nil))
	res, err := m.User().RemoveTenant(context.Background(), "abc", "123")
	require.Error(t, err)
	require.Nil(t, res)
}

func TestUserSetTenantRoleSuccess(t *testing.T) {
	response := map[string]any{
		"user": map[string]any{
			"userTenants": []map[string]any{
				{
					"tenantId":  "123",
					"roleNames": []string{"foo"},
				},
			},
		}}
	m := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		require.Equal(t, "abc", req["loginId"])
		require.Equal(t, "123", req["tenantId"])
		require.Equal(t, []any{"foo"}, req["roleNames"])
	}, response))
	res, err := m.User().SetTenantRoles(context.Background(), "abc", "123", []string{"foo"})
	require.NoError(t, err)
	require.NotNil(t, res)
	require.Len(t, res.UserTenants, 1)
	require.Equal(t, "123", res.UserTenants[0].TenantID)
	require.Equal(t, []string{"foo"}, res.UserTenants[0].Roles)
}

func TestUserSetTenantRoleBadInput(t *testing.T) {
	m := newTestMgmt(nil, helpers.DoOk(nil))
	res, err := m.User().SetTenantRoles(context.Background(), "", "123", []string{"foo"})
	require.Error(t, err)
	require.Nil(t, res)
}

func TestUserSetTenantRoleError(t *testing.T) {
	m := newTestMgmt(nil, helpers.DoBadRequest(nil))
	res, err := m.User().SetTenantRoles(context.Background(), "abc", "123", []string{"foo"})
	require.Error(t, err)
	require.Nil(t, res)
}

func TestUserAddTenantRoleSuccess(t *testing.T) {
	response := map[string]any{
		"user": map[string]any{
			"userTenants": []map[string]any{
				{
					"tenantId":  "123",
					"roleNames": []string{"foo"},
				},
			},
		}}
	m := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		assert.True(t, strings.HasPrefix(r.URL.RequestURI(), "/v2/"))
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		require.Equal(t, "abc", req["loginId"])
		require.Equal(t, "123", req["tenantId"])
		require.Equal(t, []any{"foo"}, req["roleNames"])
	}, response))
	res, err := m.User().AddTenantRoles(context.Background(), "abc", "123", []string{"foo"})
	require.NoError(t, err)
	require.NotNil(t, res)
	require.Len(t, res.UserTenants, 1)
	require.Equal(t, "123", res.UserTenants[0].TenantID)
	require.Equal(t, []string{"foo"}, res.UserTenants[0].Roles)
}

func TestUserAddTenantRoleBadInput(t *testing.T) {
	m := newTestMgmt(nil, helpers.DoOk(nil))
	res, err := m.User().AddTenantRoles(context.Background(), "", "123", []string{"foo"})
	require.Error(t, err)
	require.Nil(t, res)
}

func TestUserAddTenantRoleError(t *testing.T) {
	m := newTestMgmt(nil, helpers.DoBadRequest(nil))
	res, err := m.User().AddTenantRoles(context.Background(), "abc", "123", []string{"foo"})
	require.Error(t, err)
	require.Nil(t, res)
}

func TestUserRemoveTenantRoleSuccess(t *testing.T) {
	response := map[string]any{
		"user": map[string]any{
			"userTenants": []map[string]any{
				{
					"tenantId":  "123",
					"roleNames": []string{"qux", "zut"},
				},
			},
		}}
	m := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		require.Equal(t, "abc", req["loginId"])
		require.Equal(t, "123", req["tenantId"])
		require.Equal(t, []any{"foo", "bar"}, req["roleNames"])
	}, response))
	res, err := m.User().RemoveTenantRoles(context.Background(), "abc", "123", []string{"foo", "bar"})
	require.NoError(t, err)
	require.NotNil(t, res)
	require.Len(t, res.UserTenants, 1)
	require.Equal(t, "123", res.UserTenants[0].TenantID)
	require.Equal(t, []string{"qux", "zut"}, res.UserTenants[0].Roles)
}

func TestUserRemoveTenantRoleBadInput(t *testing.T) {
	m := newTestMgmt(nil, helpers.DoOk(nil))
	res, err := m.User().RemoveTenantRoles(context.Background(), "", "123", []string{"foo", "bar"})
	require.Error(t, err)
	require.Nil(t, res)
}

func TestUserRemoveTenantRoleError(t *testing.T) {
	m := newTestMgmt(nil, helpers.DoBadRequest(nil))
	res, err := m.User().RemoveTenantRoles(context.Background(), "abc", "123", []string{"foo", "bar"})
	require.Error(t, err)
	require.Nil(t, res)
}

func TestUserSetTemporaryPasswordSuccess(t *testing.T) {
	response := map[string]any{}
	m := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		require.Equal(t, "abc", req["loginId"])
		require.Equal(t, "123", req["password"])
		require.False(t, req["setActive"].(bool))
	}, response))
	err := m.User().SetTemporaryPassword(context.Background(), "abc", "123")
	require.NoError(t, err)
}

func TestUserSetTemporaryPasswordBadInput(t *testing.T) {
	m := newTestMgmt(nil, helpers.DoOk(nil))
	err := m.User().SetTemporaryPassword(context.Background(), "", "123")
	require.Error(t, err)
	err = m.User().SetTemporaryPassword(context.Background(), "abc", "")
	require.Error(t, err)
}

func TestUserSetTemporaryPasswordError(t *testing.T) {
	m := newTestMgmt(nil, helpers.DoBadRequest(nil))
	err := m.User().SetTemporaryPassword(context.Background(), "abc", "123")
	require.Error(t, err)
}

func TestUserSetActivePasswordSuccess(t *testing.T) {
	response := map[string]any{}
	m := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		require.Equal(t, "abc", req["loginId"])
		require.Equal(t, "123", req["password"])
		require.True(t, req["setActive"].(bool))
	}, response))
	err := m.User().SetActivePassword(context.Background(), "abc", "123")
	require.NoError(t, err)
}

func TestUserSetActivePasswordBadInput(t *testing.T) {
	m := newTestMgmt(nil, helpers.DoOk(nil))
	err := m.User().SetActivePassword(context.Background(), "", "123")
	require.Error(t, err)
	err = m.User().SetActivePassword(context.Background(), "abc", "")
	require.Error(t, err)
}

func TestUserSetActivePasswordError(t *testing.T) {
	m := newTestMgmt(nil, helpers.DoBadRequest(nil))
	err := m.User().SetActivePassword(context.Background(), "abc", "123")
	require.Error(t, err)
}

func TestUserSetPasswordSuccess(t *testing.T) {
	response := map[string]any{}
	m := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		require.Equal(t, "abc", req["loginId"])
		require.Equal(t, "123", req["password"])
		require.False(t, req["setActive"].(bool))
	}, response))
	err := m.User().SetPassword(context.Background(), "abc", "123")
	require.NoError(t, err)
}

func TestUserSetPasswordBadInput(t *testing.T) {
	m := newTestMgmt(nil, helpers.DoOk(nil))
	err := m.User().SetPassword(context.Background(), "", "123")
	require.Error(t, err)
	err = m.User().SetPassword(context.Background(), "abc", "")
	require.Error(t, err)
}

func TestUserSetPasswordError(t *testing.T) {
	m := newTestMgmt(nil, helpers.DoBadRequest(nil))
	err := m.User().SetPassword(context.Background(), "abc", "123")
	require.Error(t, err)
}

func TestUserExpirePasswordSuccess(t *testing.T) {
	response := map[string]any{}
	m := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		require.Equal(t, "abc", req["loginId"])
	}, response))
	err := m.User().ExpirePassword(context.Background(), "abc")
	require.NoError(t, err)
}

func TestUserExpirePasswordBadInput(t *testing.T) {
	m := newTestMgmt(nil, helpers.DoOk(nil))
	err := m.User().ExpirePassword(context.Background(), "")
	require.Error(t, err)
}

func TestUserExpirePasswordError(t *testing.T) {
	m := newTestMgmt(nil, helpers.DoBadRequest(nil))
	err := m.User().ExpirePassword(context.Background(), "abc")
	require.Error(t, err)
}

func TestUserRemoveAllPasskeysSuccess(t *testing.T) {
	response := map[string]any{}
	m := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		require.Equal(t, "abc", req["loginId"])
	}, response))
	err := m.User().RemoveAllPasskeys(context.Background(), "abc")
	require.NoError(t, err)
}

func TestUserRemoveAllPasskeysBadInput(t *testing.T) {
	m := newTestMgmt(nil, helpers.DoOk(nil))
	err := m.User().RemoveAllPasskeys(context.Background(), "")
	require.Error(t, err)
}

func TestUserRemoveAllPasskeysError(t *testing.T) {
	m := newTestMgmt(nil, helpers.DoBadRequest(nil))
	err := m.User().RemoveAllPasskeys(context.Background(), "abc")
	require.Error(t, err)
}

func TestUserRemoveUserPasskeySuccess(t *testing.T) {
	response := map[string]any{}
	m := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		require.Equal(t, "abc", req["loginId"])
		require.Equal(t, "cred-123", req["credentialId"])
	}, response))
	err := m.User().RemovePasskey(context.Background(), "abc", "cred-123")
	require.NoError(t, err)
}

func TestUserRemoveUserPasskeyBadInput(t *testing.T) {
	m := newTestMgmt(nil, helpers.DoOk(nil))
	err := m.User().RemovePasskey(context.Background(), "", "cred-abc")
	require.Error(t, err)
	err = m.User().RemovePasskey(context.Background(), "abc", "")
	require.Error(t, err)
}

func TestUserRemoveUserPasskeyError(t *testing.T) {
	m := newTestMgmt(nil, helpers.DoBadRequest(nil))
	err := m.User().RemovePasskey(context.Background(), "abc", "cred-123")
	require.Error(t, err)
}

func TestUserListUserPasskeysSuccess(t *testing.T) {
	createdEpoch := int32(1700000000)
	response := map[string]any{"passkeys": []map[string]any{
		{"id": "cred-1", "rpId": "example.com", "kind": "apple", "displayName": "Apple Passwords", "createdTime": createdEpoch},
		{"id": "cred-2", "rpId": "example.com", "kind": "windows", "displayName": "Windows Hello", "createdTime": createdEpoch + 60},
	}}
	m := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		require.Equal(t, "abc", req["loginId"])
	}, response))
	res, err := m.User().ListPasskeys(context.Background(), "abc")
	require.NoError(t, err)
	require.Len(t, res, 2)
	require.Equal(t, "cred-1", res[0].ID)
	require.Equal(t, "example.com", res[0].RPID)
	require.Equal(t, "apple", res[0].Kind)
	require.Equal(t, "Apple Passwords", res[0].DisplayName)
	require.Equal(t, time.Unix(int64(createdEpoch), 0).UTC(), res[0].CreatedTime)
	require.Equal(t, "windows", res[1].Kind)
}

func TestUserListUserPasskeysBadInput(t *testing.T) {
	m := newTestMgmt(nil, helpers.DoOk(nil))
	_, err := m.User().ListPasskeys(context.Background(), "")
	require.Error(t, err)
}

func TestUserListUserPasskeysError(t *testing.T) {
	m := newTestMgmt(nil, helpers.DoBadRequest(nil))
	_, err := m.User().ListPasskeys(context.Background(), "abc")
	require.Error(t, err)
}

func TestUserListLastTenantsSuccess(t *testing.T) {
	modifiedEpoch := int64(1700000000)
	response := map[string]any{"lastTenants": []map[string]any{
		{"appId": "app1", "tenantId": "t1", "modifiedTime": modifiedEpoch},
		{"appId": "app2", "tenantId": "t2", "modifiedTime": "1700000060"},
	}}
	m := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		require.Equal(t, "/v1/mgmt/user/lasttenants/list", r.URL.Path)
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		require.Equal(t, "abc", req["loginId"])
	}, response))
	res, err := m.User().ListLastTenants(context.Background(), "abc")
	require.NoError(t, err)
	require.Len(t, res, 2)
	require.Equal(t, "app1", res[0].AppID)
	require.Equal(t, "t1", res[0].TenantID)
	require.Equal(t, time.Unix(modifiedEpoch, 0).UTC(), res[0].ModifiedTime)
	require.Equal(t, "app2", res[1].AppID)
	require.Equal(t, "t2", res[1].TenantID)
	require.Equal(t, time.Unix(modifiedEpoch+60, 0).UTC(), res[1].ModifiedTime)
}

func TestUserListLastTenantsEmpty(t *testing.T) {
	m := newTestMgmt(nil, helpers.DoOkWithBody(nil, map[string]any{}))
	res, err := m.User().ListLastTenants(context.Background(), "abc")
	require.NoError(t, err)
	require.NotNil(t, res)
	require.Empty(t, res)
}

func TestUserListLastTenantsBadInput(t *testing.T) {
	m := newTestMgmt(nil, helpers.DoOk(nil))
	_, err := m.User().ListLastTenants(context.Background(), "")
	require.ErrorIs(t, err, descope.ErrInvalidArguments)
}

func TestUserListLastTenantsError(t *testing.T) {
	m := newTestMgmt(nil, helpers.DoBadRequest(nil))
	_, err := m.User().ListLastTenants(context.Background(), "abc")
	require.Error(t, err)
}

func TestUserListLastTenantsBadResponse(t *testing.T) {
	m := newTestMgmt(nil, helpers.DoOkWithBody(nil, map[string]any{"lastTenants": "bad"}))
	_, err := m.User().ListLastTenants(context.Background(), "abc")
	require.Error(t, err)
}

func TestUserSetLastTenantSuccess(t *testing.T) {
	m := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		require.Equal(t, "/v1/mgmt/user/lasttenant/set", r.URL.Path)
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		require.Equal(t, "abc", req["loginId"])
		require.Equal(t, "app1", req["appId"])
		require.Equal(t, "t1", req["tenantId"])
	}, map[string]any{}))
	err := m.User().SetLastTenant(context.Background(), "abc", "app1", "t1")
	require.NoError(t, err)
}

func TestUserSetLastTenantBadInput(t *testing.T) {
	m := newTestMgmt(nil, helpers.DoOk(nil))
	err := m.User().SetLastTenant(context.Background(), "", "app1", "t1")
	require.ErrorIs(t, err, descope.ErrInvalidArguments)
	err = m.User().SetLastTenant(context.Background(), "abc", "", "t1")
	require.ErrorIs(t, err, descope.ErrInvalidArguments)
	err = m.User().SetLastTenant(context.Background(), "abc", "app1", "")
	require.ErrorIs(t, err, descope.ErrInvalidArguments)
}

func TestUserSetLastTenantError(t *testing.T) {
	m := newTestMgmt(nil, helpers.DoBadRequest(nil))
	err := m.User().SetLastTenant(context.Background(), "abc", "app1", "t1")
	require.Error(t, err)
}

func TestUserDeleteLastTenantSuccess(t *testing.T) {
	m := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		require.Equal(t, "/v1/mgmt/user/lasttenant/delete", r.URL.Path)
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		require.Equal(t, "abc", req["loginId"])
		require.Equal(t, "app1", req["appId"])
	}, map[string]any{}))
	err := m.User().DeleteLastTenant(context.Background(), "abc", "app1")
	require.NoError(t, err)
}

func TestUserDeleteLastTenantAllApps(t *testing.T) {
	m := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		require.Equal(t, "abc", req["loginId"])
		require.Equal(t, "", req["appId"])
	}, map[string]any{}))
	err := m.User().DeleteLastTenant(context.Background(), "abc", "")
	require.NoError(t, err)
}

func TestUserDeleteLastTenantBadInput(t *testing.T) {
	m := newTestMgmt(nil, helpers.DoOk(nil))
	err := m.User().DeleteLastTenant(context.Background(), "", "app1")
	require.ErrorIs(t, err, descope.ErrInvalidArguments)
}

func TestUserDeleteLastTenantError(t *testing.T) {
	m := newTestMgmt(nil, helpers.DoBadRequest(nil))
	err := m.User().DeleteLastTenant(context.Background(), "abc", "app1")
	require.Error(t, err)
}

func TestUserTOTPSeedSuccess(t *testing.T) {
	response := map[string]any{}
	m := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		require.Equal(t, "abc", req["loginId"])
	}, response))
	err := m.User().RemoveTOTPSeed(context.Background(), "abc")
	require.NoError(t, err)
}

func TestUserTOTPSeedBadInput(t *testing.T) {
	m := newTestMgmt(nil, helpers.DoOk(nil))
	err := m.User().RemoveTOTPSeed(context.Background(), "")
	require.Error(t, err)
}

func TestUserTOTPSeedError(t *testing.T) {
	m := newTestMgmt(nil, helpers.DoBadRequest(nil))
	err := m.User().RemoveTOTPSeed(context.Background(), "abc")
	require.Error(t, err)
}

func TestUserRemoveRecoveryCodesSuccess(t *testing.T) {
	response := map[string]any{}
	m := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		require.Equal(t, "abc", req["loginId"])
	}, response))
	err := m.User().RemoveRecoveryCodes(context.Background(), "abc")
	require.NoError(t, err)
}

func TestUserRemoveRecoveryCodesBadInput(t *testing.T) {
	m := newTestMgmt(nil, helpers.DoOk(nil))
	err := m.User().RemoveRecoveryCodes(context.Background(), "")
	require.Error(t, err)
}

func TestUserRemoveRecoveryCodesError(t *testing.T) {
	m := newTestMgmt(nil, helpers.DoBadRequest(nil))
	err := m.User().RemoveRecoveryCodes(context.Background(), "abc")
	require.Error(t, err)
}

func TestUserProviderTokenSuccess(t *testing.T) {
	response := map[string]any{
		"provider":    "pro",
		"accessToken": "abc",
	}
	m := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		params := helpers.ReadParams(r)
		require.Equal(t, "abc", params["loginId"])
		require.Equal(t, "pro", params["provider"])
		require.Equal(t, "false", params["withRefreshToken"])
		require.Equal(t, "false", params["forceRefresh"])

	}, response))
	res, err := m.User().GetProviderToken(context.Background(), "abc", "pro")
	require.NoError(t, err)
	require.NotEmpty(t, res)
	assert.EqualValues(t, "pro", res.Provider)
	assert.EqualValues(t, "abc", res.AccessToken)
}

func TestUserProviderTokenWithOptionsSuccess(t *testing.T) {
	response := map[string]any{
		"provider":     "pro",
		"accessToken":  "abc",
		"refreshToken": "def",
	}
	m := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		params := helpers.ReadParams(r)
		require.Equal(t, "abc", params["loginId"])
		require.Equal(t, "pro", params["provider"])
		require.Equal(t, "true", params["withRefreshToken"])
		require.Equal(t, "true", params["forceRefresh"])

	}, response))
	res, err := m.User().GetProviderTokenWithOptions(context.Background(), "abc", "pro", &descope.ProviderTokenOptions{WithRefreshToken: true, ForceRefresh: true})
	require.NoError(t, err)
	require.NotEmpty(t, res)
	assert.EqualValues(t, "pro", res.Provider)
	assert.EqualValues(t, "abc", res.AccessToken)
	assert.EqualValues(t, "def", res.RefreshToken)
}

func TestUserProviderTokenBadInput(t *testing.T) {
	m := newTestMgmt(nil, helpers.DoOk(nil))
	res, err := m.User().GetProviderToken(context.Background(), "", "pro")
	require.Error(t, err)
	require.Empty(t, res)

	res, err = m.User().GetProviderToken(context.Background(), "abc", "")
	require.Error(t, err)
	require.Empty(t, res)
}

func TestUserProviderTokenError(t *testing.T) {
	m := newTestMgmt(nil, helpers.DoBadRequest(nil))
	res, err := m.User().GetProviderToken(context.Background(), "abc", "pro")
	require.Error(t, err)
	require.Empty(t, res)
}

func TestGenerateOTPForTestUserSuccess(t *testing.T) {
	loginID := "some-id"
	code := "123456"
	response := map[string]any{
		"loginId": loginID,
		"code":    code,
	}
	loginOptions := descope.LoginOptions{
		MFA: true,
	}
	visited := false
	m := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		visited = true
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		require.Equal(t, loginID, req["loginId"])
		require.Equal(t, string(descope.MethodSMS), req["deliveryMethod"])
		b, err := utils.Marshal(req["loginOptions"])
		require.NoError(t, err)
		var loginOptionsReq descope.LoginOptions
		err = utils.Unmarshal(b, &loginOptionsReq)
		require.NoError(t, err)
		require.Equal(t, loginOptions, loginOptionsReq)
	}, response))

	resCode, err := m.User().GenerateOTPForTestUser(context.Background(), descope.MethodSMS, loginID, &loginOptions)
	require.NoError(t, err)
	require.NotEmpty(t, resCode)
	require.True(t, visited)
	assert.EqualValues(t, code, resCode)
}

func TestGenerateOTPForTestUserSuccessMethodVoice(t *testing.T) {
	loginID := "some-id"
	code := "123456"
	response := map[string]any{
		"loginId": loginID,
		"code":    code,
	}
	loginOptions := descope.LoginOptions{
		MFA: true,
	}
	visited := false
	m := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		visited = true
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		require.Equal(t, loginID, req["loginId"])
		require.Equal(t, string(descope.MethodVoice), req["deliveryMethod"])
		b, err := utils.Marshal(req["loginOptions"])
		require.NoError(t, err)
		var loginOptionsReq descope.LoginOptions
		err = utils.Unmarshal(b, &loginOptionsReq)
		require.NoError(t, err)
		require.Equal(t, loginOptions, loginOptionsReq)
	}, response))

	resCode, err := m.User().GenerateOTPForTestUser(context.Background(), descope.MethodVoice, loginID, &loginOptions)
	require.NoError(t, err)
	require.NotEmpty(t, resCode)
	require.True(t, visited)
	assert.EqualValues(t, code, resCode)
}

func TestGenerateOTPForTestUserNoLoginID(t *testing.T) {
	loginID := "some-id"
	code := "123456"
	response := map[string]any{
		"loginId": loginID,
		"code":    code,
	}
	visited := false
	m := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		visited = true
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		require.Equal(t, loginID, req["loginId"])
		require.Equal(t, string(descope.MethodSMS), req["deliveryMethod"])
	}, response))
	resCode, err := m.User().GenerateOTPForTestUser(context.Background(), descope.MethodSMS, "", nil)
	require.ErrorIs(t, err, descope.ErrInvalidArguments)
	require.Contains(t, err.Error(), "loginID")
	require.Empty(t, resCode)
	require.False(t, visited)
}

func TestGenerateMagicLinkForTestUserSuccess(t *testing.T) {
	loginID := "some-id"
	URI := "uri"
	link := "https://link.com?t=123"
	pendingRef := "pend"
	response := map[string]any{
		"loginId":    loginID,
		"link":       link,
		"pendingRef": pendingRef,
	}
	loginOptions := descope.LoginOptions{
		MFA: true,
	}
	visited := false
	m := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		visited = true
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		require.Equal(t, loginID, req["loginId"])
		require.Equal(t, string(descope.MethodSMS), req["deliveryMethod"])
		require.Equal(t, URI, req["URI"])
		b, err := utils.Marshal(req["loginOptions"])
		require.NoError(t, err)
		var loginOptionsReq descope.LoginOptions
		err = utils.Unmarshal(b, &loginOptionsReq)
		require.NoError(t, err)
		require.Equal(t, loginOptions, loginOptionsReq)
	}, response))
	resLink, err := m.User().GenerateMagicLinkForTestUser(context.Background(), descope.MethodSMS, loginID, URI, &loginOptions)
	require.NoError(t, err)
	require.NotEmpty(t, resLink)
	require.True(t, visited)
	assert.EqualValues(t, link, resLink)
}

func TestGenerateMagicLinkForTestUserNoLoginID(t *testing.T) {
	loginID := "some-id"
	URI := "uri"
	link := "https://link.com?t=123"
	pendingRef := "pend"
	response := map[string]any{
		"loginId":    loginID,
		"link":       link,
		"pendingRef": pendingRef,
	}
	visited := false
	m := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		visited = true
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		require.Equal(t, loginID, req["loginId"])
		require.Equal(t, string(descope.MethodSMS), req["deliveryMethod"])
		require.Equal(t, URI, req["URI"])
		require.Equal(t, true, req["crossDevice"])
	}, response))
	resLink, err := m.User().GenerateMagicLinkForTestUser(context.Background(), descope.MethodSMS, "", URI, nil)
	require.ErrorIs(t, err, descope.ErrInvalidArguments)
	require.Contains(t, err.Error(), "loginID")
	require.Empty(t, resLink)
	require.False(t, visited)
}

func TestGenerateEnchantedLinkForTestUserSuccess(t *testing.T) {
	loginID := "some-id"
	URI := "uri"
	link := "https://link.com?t=123"
	pendingRef := "pend"
	response := map[string]any{
		"loginId":    loginID,
		"link":       link,
		"pendingRef": pendingRef,
	}
	loginOptions := descope.LoginOptions{
		MFA: true,
	}
	visited := false
	m := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		visited = true
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		require.Equal(t, loginID, req["loginId"])
		require.Equal(t, URI, req["URI"])
		b, err := utils.Marshal(req["loginOptions"])
		require.NoError(t, err)
		var loginOptionsReq descope.LoginOptions
		err = utils.Unmarshal(b, &loginOptionsReq)
		require.NoError(t, err)
		require.Equal(t, loginOptions, loginOptionsReq)
	}, response))
	resLink, resPendingRef, err := m.User().GenerateEnchantedLinkForTestUser(context.Background(), loginID, URI, &loginOptions)
	require.NoError(t, err)
	require.NotEmpty(t, resLink)
	require.NotEmpty(t, resPendingRef)
	require.True(t, visited)
	assert.EqualValues(t, link, resLink)
	assert.EqualValues(t, pendingRef, resPendingRef)
}

func TestGenerateEnchantedLinkForTestUserNoLoginID(t *testing.T) {
	loginID := "some-id"
	URI := "uri"
	link := "https://link.com?t=123"
	pendingRef := "pend"
	response := map[string]any{
		"loginId":    loginID,
		"link":       link,
		"pendingRef": pendingRef,
	}
	visited := false
	m := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		visited = true
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		require.Equal(t, loginID, req["loginId"])
		require.Equal(t, URI, req["URI"])
	}, response))
	resLink, resPendingRef, err := m.User().GenerateEnchantedLinkForTestUser(context.Background(), "", URI, nil)
	require.ErrorIs(t, err, descope.ErrInvalidArguments)
	require.Contains(t, err.Error(), "loginID")
	require.Empty(t, resLink)
	require.Empty(t, resPendingRef)
	require.False(t, visited)
}
func TestGenerateEmbeddedLink(t *testing.T) {
	readyToken := "orgjwt"
	loginID := "sometext"
	mgmt := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		require.EqualValues(t, loginID, req["loginId"])
		require.NotEmpty(t, req["customClaims"])
		assert.EqualValues(t, 44, req["timeout"])

	}, map[string]any{"token": readyToken}))
	token, err := mgmt.User().GenerateEmbeddedLink(context.Background(), loginID, map[string]any{"ak": "av"}, 44)
	require.NoError(t, err)
	require.EqualValues(t, readyToken, token)
}

func TestGenerateEmbeddedLinkMissingLoginID(t *testing.T) {
	called := false
	mgmt := newTestMgmt(nil, helpers.DoOk(func(_ *http.Request) {
		called = true

	}))
	token, err := mgmt.User().GenerateEmbeddedLink(context.Background(), "", map[string]any{"ak": "av"}, 0)
	require.Error(t, err)
	require.False(t, called)
	require.Empty(t, token)
}

func TestGenerateEmbeddedLinkHTTPError(t *testing.T) {
	called := false
	mgmt := newTestMgmt(nil, helpers.DoBadRequest(func(_ *http.Request) {
		called = true
	}))
	token, err := mgmt.User().GenerateEmbeddedLink(context.Background(), "test", map[string]any{"ak": "av"}, 13)
	require.Error(t, err)
	require.True(t, called)
	require.Empty(t, token)
}

func TestGenerateEmbeddedLinkSignUp(t *testing.T) {
	readyToken := "orgjwt"
	loginID := "sometext"
	mgmt := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		require.EqualValues(t, loginID, req["loginId"])
		require.NotEmpty(t, req["loginOptions"])
		assert.EqualValues(t, 44, req["timeout"])

	}, map[string]any{"token": readyToken}))
	token, err := mgmt.User().GenerateEmbeddedLinkSignUp(context.Background(), loginID, &descope.MgmtUserRequest{}, &descope.EmbeddedLinkLoginOptions{
		LoginOptions: descope.LoginOptions{
			CustomClaims: map[string]any{"ak": "av"},
		},
		Timeout: 44,
	})
	require.NoError(t, err)
	require.EqualValues(t, readyToken, token)
}

func TestGenerateEmbeddedLinkSignUpMissingLoginID(t *testing.T) {
	called := false
	mgmt := newTestMgmt(nil, helpers.DoOk(func(_ *http.Request) {
		called = true

	}))
	token, err := mgmt.User().GenerateEmbeddedLinkSignUp(context.Background(), "", nil, nil)
	require.Error(t, err)
	require.False(t, called)
	require.Empty(t, token)
}

func TestGenerateEmbeddedLinkSignUpHTTPError(t *testing.T) {
	called := false
	mgmt := newTestMgmt(nil, helpers.DoBadRequest(func(_ *http.Request) {
		called = true
	}))
	token, err := mgmt.User().GenerateEmbeddedLinkSignUp(context.Background(), "test", nil, nil)
	require.Error(t, err)
	require.True(t, called)
	require.Empty(t, token)
}

func TestUserCreateWithVerifiedEmailUserSuccess(t *testing.T) {
	response := map[string]any{
		"user": map[string]any{
			"email": "a@b.c",
		}}
	m := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		require.Equal(t, "abc", req["loginId"])
		require.Equal(t, "foo@bar.com", req["email"])
		roleNames := req["roleNames"].([]any)
		require.Len(t, roleNames, 1)
		require.Equal(t, "foo", roleNames[0])
		require.EqualValues(t, true, req["test"])
		require.EqualValues(t, true, req["verifiedEmail"])
	}, response))
	user := &descope.UserRequest{}
	user.Email = "foo@bar.com"
	tr := true
	user.VerifiedEmail = &tr
	user.Roles = []string{"foo"}
	res, err := m.User().CreateTestUser(context.Background(), "abc", user)
	require.NoError(t, err)
	require.NotNil(t, res)
	require.Equal(t, "a@b.c", res.Email)
}

func TestUserCreateWithVerifiedPhoneUserSuccess(t *testing.T) {
	response := map[string]any{
		"user": map[string]any{
			"email": "a@b.c",
		}}
	m := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		require.Equal(t, "abc", req["loginId"])
		require.Equal(t, "foo@bar.com", req["email"])
		roleNames := req["roleNames"].([]any)
		require.Len(t, roleNames, 1)
		require.Equal(t, "foo", roleNames[0])
		require.EqualValues(t, true, req["test"])
		require.EqualValues(t, false, req["verifiedPhone"])
	}, response))
	user := &descope.UserRequest{}
	user.Email = "foo@bar.com"
	tr := false
	user.VerifiedPhone = &tr
	user.Roles = []string{"foo"}
	res, err := m.User().CreateTestUser(context.Background(), "abc", user)
	require.NoError(t, err)
	require.NotNil(t, res)
	require.Equal(t, "a@b.c", res.Email)
}

func TestUserHistorySuccess(t *testing.T) {
	response := []map[string]any{
		{
			"userId":    "kuku",
			"city":      "kefar saba",
			"country":   "Israel",
			"ip":        "1.1.1.1",
			"loginTime": 32,
		},
		{
			"userId":    "nunu",
			"city":      "eilat",
			"country":   "Israele",
			"ip":        "1.1.1.2",
			"loginTime": 23,
		},
	}

	m := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		req := []string{}
		require.NoError(t, helpers.ReadBody(r, &req))
		require.Equal(t, []string{"one", "two"}, req)
	}, response))

	userHistory, err := m.User().History(context.Background(), []string{"one", "two"})
	require.NoError(t, err)
	require.NotNil(t, userHistory)
	require.Len(t, userHistory, 2)

	assert.Equal(t, "kuku", userHistory[0].UserID)
	assert.Equal(t, "kefar saba", userHistory[0].City)
	assert.Equal(t, "Israel", userHistory[0].Country)
	assert.Equal(t, "1.1.1.1", userHistory[0].IP)
	assert.Equal(t, int32(32), userHistory[0].LoginTime)

	assert.Equal(t, "nunu", userHistory[1].UserID)
	assert.Equal(t, "eilat", userHistory[1].City)
	assert.Equal(t, "Israele", userHistory[1].Country)
	assert.Equal(t, "1.1.1.2", userHistory[1].IP)
	assert.Equal(t, int32(23), userHistory[1].LoginTime)
}

func TestHistoryNoUserIDs(t *testing.T) {
	m := newTestMgmt(nil, helpers.DoOk(nil))
	userHistory, err := m.User().History(context.TODO(), nil)
	assert.ErrorIs(t, err, descope.ErrInvalidArguments)
	assert.Nil(t, userHistory)
}

func TestHistoryFailure(t *testing.T) {
	m := newTestMgmt(nil, helpers.DoBadRequest(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		req := []string{}
		require.NoError(t, helpers.ReadBody(r, &req))
		require.Equal(t, []string{"one", "two"}, req)
	}))
	userHistory, err := m.User().History(context.TODO(), []string{"one", "two"})
	assert.ErrorIs(t, err, descope.ErrInvalidResponse)
	assert.Nil(t, userHistory)
}

func TestUserListTrustedDevicesSuccess(t *testing.T) {
	response := map[string]any{
		"devices": []any{
			map[string]any{
				"id":             "TD1",
				"name":           "MacBook Pro",
				"userId":         "abc",
				"deviceType":     "desktop",
				"lastLoginTime":  "1724411111",
				"expirationTime": "1727411111",
				"lastLocation":   "US",
			},
			map[string]any{
				"id":             "TD2",
				"name":           "iPhone",
				"userId":         "abc",
				"deviceType":     "mobile",
				"lastLoginTime":  "1724412222",
				"expirationTime": "1727412222",
				"lastLocation":   "IL",
			},
		},
	}

	m := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		ids, ok := req["identifiers"].([]any)
		require.True(t, ok)
		require.Len(t, ids, 1)
		assert.Equal(t, "abc", ids[0])
	}, response))

	res, err := m.User().ListTrustedDevices(context.Background(), []string{"abc"})
	require.NoError(t, err)
	require.Len(t, res, 2)
	assert.Equal(t, "TD1", res[0].ID)
	assert.Equal(t, "MacBook Pro", res[0].Name)
	assert.Equal(t, "desktop", res[0].DeviceType)
	assert.Equal(t, int64(1724411111), res[0].LastLoginTime.Unix())
	assert.Equal(t, int64(1727411111), res[0].ExpirationTime.Unix())
	assert.Equal(t, "US", res[0].LastLocation)
	assert.Equal(t, "TD2", res[1].ID)
	assert.Equal(t, "iPhone", res[1].Name)
	assert.Equal(t, "mobile", res[1].DeviceType)
	assert.Equal(t, int64(1724412222), res[1].LastLoginTime.Unix())
	assert.Equal(t, int64(1727412222), res[1].ExpirationTime.Unix())
	assert.Equal(t, "IL", res[1].LastLocation)
}

func TestUserListTrustedDevicesBadInput(t *testing.T) {
	m := newTestMgmt(nil, helpers.DoOk(nil))
	// nil login IDs
	res, err := m.User().ListTrustedDevices(context.Background(), nil)
	require.Error(t, err)
	require.Nil(t, res)
	// empty login ID
	res, err = m.User().ListTrustedDevices(context.Background(), []string{""})
	require.Error(t, err)
	require.Nil(t, res)
}

func TestUserListTrustedDevicesError(t *testing.T) {
	m := newTestMgmt(nil, helpers.DoBadRequest(nil))
	res, err := m.User().ListTrustedDevices(context.Background(), []string{"abc"})
	require.Error(t, err)
	require.Nil(t, res)
}

func TestUserListTrustedDevicesUnmarshallingError(t *testing.T) {
	response := map[string]any{
		"devices": []any{
			map[string]any{
				"id":   "TD1",
				"name": 1, // should be string
			},
		},
	}

	m := newTestMgmt(nil, helpers.DoOkWithBody(func(_ *http.Request) {}, response))

	_, err := m.User().ListTrustedDevices(context.Background(), []string{"abc"})
	require.Error(t, err)
}

func TestUserRemoveTrustedDevicesSuccess(t *testing.T) {
	visited := false
	m := newTestMgmt(nil, helpers.DoOk(func(r *http.Request) {
		visited = true
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		require.Equal(t, "abc", req["identifier"])
		ids, ok := req["deviceIds"].([]any)
		require.True(t, ok)
		require.Len(t, ids, 2)
		assert.Equal(t, "id1", ids[0])
		assert.Equal(t, "id2", ids[1])
	}))

	err := m.User().RemoveTrustedDevices(context.Background(), "abc", []string{"id1", "id2"})
	require.NoError(t, err)
	assert.True(t, visited)
}

func TestUserRemoveTrustedDevicesBadInputEmptyLoginID(t *testing.T) {
	m := newTestMgmt(nil, helpers.DoOk(nil))
	err := m.User().RemoveTrustedDevices(context.Background(), "", []string{"id1"})
	require.Error(t, err)
}

func TestUserRemoveTrustedDevicesBadInputEmptyIDs(t *testing.T) {
	m := newTestMgmt(nil, helpers.DoOk(nil))
	err := m.User().RemoveTrustedDevices(context.Background(), "abc", nil)
	require.Error(t, err)
}

func TestUserRemoveTrustedDevicesBadInputEmptyIDElement(t *testing.T) {
	m := newTestMgmt(nil, helpers.DoOk(nil))
	err := m.User().RemoveTrustedDevices(context.Background(), "abc", []string{"", "id1"})
	require.Error(t, err)
}

func TestUserRemoveTrustedDevicesError(t *testing.T) {
	m := newTestMgmt(nil, helpers.DoBadRequest(nil))
	err := m.User().RemoveTrustedDevices(context.Background(), "abc", []string{"id1"})
	require.Error(t, err)
}

func TestUserDeleteBatchSuccess(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoOk(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		ids, ok := req["userIds"].([]any)
		require.True(t, ok)
		require.Len(t, ids, 2)
	}))
	err := mgmt.User().DeleteBatch(context.Background(), []string{"u1", "u2"})
	require.NoError(t, err)
}

func TestUserDeleteBatchError(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoOk(nil))
	err := mgmt.User().DeleteBatch(context.Background(), nil)
	require.Error(t, err)
}

func TestUserUpdateRecoveryEmailSuccess(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		require.Equal(t, "u1", req["loginId"])
		require.Equal(t, "rec@test.com", req["recoveryEmail"])
		require.Equal(t, true, req["verified"])
	}, map[string]any{"user": map[string]any{"userId": "u1"}}))
	res, err := mgmt.User().UpdateRecoveryEmail(context.Background(), "u1", "rec@test.com", true)
	require.NoError(t, err)
	require.Equal(t, "u1", res.UserID)
}

func TestUserUpdateRecoveryEmailError(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoOk(nil))
	_, err := mgmt.User().UpdateRecoveryEmail(context.Background(), "", "rec@test.com", true)
	require.Error(t, err)
}

func TestUserUpdateRecoveryPhoneSuccess(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		require.Equal(t, "u1", req["loginId"])
		require.Equal(t, "+972500000000", req["recoveryPhone"])
		require.Equal(t, false, req["verified"])
	}, map[string]any{"user": map[string]any{"userId": "u1"}}))
	res, err := mgmt.User().UpdateRecoveryPhone(context.Background(), "u1", "+972500000000", false)
	require.NoError(t, err)
	require.Equal(t, "u1", res.UserID)
}

func TestUserUpdateRecoveryPhoneError(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoOk(nil))
	_, err := mgmt.User().UpdateRecoveryPhone(context.Background(), "", "+972500000000", false)
	require.Error(t, err)
}

func TestUserGetCustomAttributesSuccess(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		require.Equal(t, r.Header.Get("Authorization"), "Bearer a:key")
	}, map[string]any{"data": []map[string]any{
		{"name": "tier", "type": 1, "displayName": "Tier"},
	}, "total": "1"}))
	res, err := mgmt.User().GetCustomAttributes(context.Background())
	require.NoError(t, err)
	require.Len(t, res, 1)
	require.Equal(t, "tier", res[0].Name)
	require.Equal(t, "Tier", res[0].DisplayName)
}

func TestUserCreateCustomAttributesSuccess(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		attrs, ok := req["attributes"].([]any)
		require.True(t, ok)
		require.Len(t, attrs, 1)
	}, map[string]any{"data": []map[string]any{{"name": "tier"}}}))
	res, err := mgmt.User().CreateCustomAttributes(context.Background(), []*descope.CustomAttribute{
		{Name: "tier", Type: 1},
	})
	require.NoError(t, err)
	require.Len(t, res, 1)
}

func TestUserCreateCustomAttributesError(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoOk(nil))
	_, err := mgmt.User().CreateCustomAttributes(context.Background(), nil)
	require.Error(t, err)
}

func TestUserDeleteCustomAttributesSuccess(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		names, ok := req["names"].([]any)
		require.True(t, ok)
		require.Len(t, names, 1)
	}, map[string]any{"data": []map[string]any{}}))
	res, err := mgmt.User().DeleteCustomAttributes(context.Background(), []string{"tier"})
	require.NoError(t, err)
	require.Len(t, res, 0)
}

func TestUserDeleteCustomAttributesError(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoOk(nil))
	_, err := mgmt.User().DeleteCustomAttributes(context.Background(), nil)
	require.Error(t, err)
}

func TestUserCreateWithFamilyAssociationsSuccess(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		require.Equal(t, "/v1/mgmt/user/create", r.URL.Path)
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		assert.EqualValues(t, []any{
			map[string]any{"familyId": "fam1", "roleNames": []any{"Family Admin"}, "familyScopedAttributes": map[string]any{"nickname": "Mom"}},
			map[string]any{"familyId": "fam2"},
		}, req["familyAssociations"])
	}, map[string]any{"user": map[string]any{
		"userId":       "U1",
		"userFamilies": []map[string]any{{"familyId": "fam1", "roleNames": []string{"Family Admin"}}},
	}}))
	user := &descope.UserRequest{}
	user.Email = "guardian@example.com"
	user.FamilyAssociations = []*descope.AssociatedFamily{
		{FamilyID: "fam1", Roles: []string{"Family Admin"}, FamilyScopedAttributes: map[string]any{"nickname": "Mom"}},
		{FamilyID: "fam2"},
	}
	res, err := mgmt.User().Create(context.Background(), "guardian@example.com", user)
	require.NoError(t, err)
	require.NotNil(t, res)
	assert.False(t, res.Dependent)
	require.Len(t, res.UserFamilies, 1)
	assert.Equal(t, "fam1", res.UserFamilies[0].FamilyID)
	assert.EqualValues(t, []string{"Family Admin"}, res.UserFamilies[0].Roles)
}

func TestUserCreateWithoutFamilyAssociationsOmitsField(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		assert.NotContains(t, req, "familyAssociations")
	}, map[string]any{"user": map[string]any{"userId": "U1"}}))
	_, err := mgmt.User().Create(context.Background(), "guardian@example.com", &descope.UserRequest{})
	require.NoError(t, err)
}

func TestUserUpdateWithoutFamilyAssociationsSendsEmptyList(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		assert.EqualValues(t, []any{}, req["familyAssociations"])
	}, map[string]any{"user": map[string]any{"userId": "U1"}}))
	_, err := mgmt.User().Update(context.Background(), "guardian@example.com", &descope.UserRequest{})
	require.NoError(t, err)
}

func TestUserInviteAndTestUserWithFamilyAssociationsSuccess(t *testing.T) {
	calls := 0
	mgmt := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		calls++
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		assert.EqualValues(t, []any{map[string]any{"familyId": "fam1"}}, req["familyAssociations"])
	}, map[string]any{"user": map[string]any{"userId": "U1"}}))
	user := &descope.UserRequest{FamilyAssociations: []*descope.AssociatedFamily{{FamilyID: "fam1"}}}
	_, err := mgmt.User().Invite(context.Background(), "guardian@example.com", user, nil)
	require.NoError(t, err)
	_, err = mgmt.User().CreateTestUser(context.Background(), "guardian@example.com", user)
	require.NoError(t, err)
	assert.Equal(t, 2, calls)
}

func TestUserUpdateWithFamilyAssociationsSuccess(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		require.Equal(t, "/v1/mgmt/user/update", r.URL.Path)
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		assert.EqualValues(t, []any{map[string]any{"familyId": "fam1", "roleNames": []any{"Family Member"}}}, req["familyAssociations"])
	}, map[string]any{"user": map[string]any{"userId": "U1"}}))
	user := &descope.UserRequest{FamilyAssociations: []*descope.AssociatedFamily{{FamilyID: "fam1", Roles: []string{"Family Member"}}}}
	res, err := mgmt.User().Update(context.Background(), "guardian@example.com", user)
	require.NoError(t, err)
	require.NotNil(t, res)
}

func TestUserCreateAndInviteBatchWithFamilyAssociationsSuccess(t *testing.T) {
	calls := 0
	mgmt := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		calls++
		require.Equal(t, "/v1/mgmt/user/create/batch", r.URL.Path)
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		users := req["users"].([]any)
		require.Len(t, users, 2)
		assert.EqualValues(t, []any{map[string]any{"familyId": "fam1"}}, users[0].(map[string]any)["familyAssociations"])
		assert.NotContains(t, users[1].(map[string]any), "familyAssociations")
	}, map[string]any{"createdUsers": []map[string]any{{"userId": "U1"}, {"userId": "U2"}}}))
	u1 := &descope.BatchUser{LoginID: "one@example.com"}
	u1.FamilyAssociations = []*descope.AssociatedFamily{{FamilyID: "fam1"}}
	u2 := &descope.BatchUser{LoginID: "two@example.com"}
	res, err := mgmt.User().CreateBatch(context.Background(), []*descope.BatchUser{u1, u2})
	require.NoError(t, err)
	require.Len(t, res.CreatedUsers, 2)
	res, err = mgmt.User().InviteBatch(context.Background(), []*descope.BatchUser{u1, u2}, nil)
	require.NoError(t, err)
	require.Len(t, res.CreatedUsers, 2)
	assert.Equal(t, 2, calls)
}

func TestUserPatchWithFamilyAssociationsSuccess(t *testing.T) {
	families := []*descope.AssociatedFamily{{FamilyID: "fam1", FamilyScopedAttributes: map[string]any{"nickname": "Mom"}}}
	empty := []*descope.AssociatedFamily{}
	call := 0
	mgmt := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		require.Equal(t, "/v1/mgmt/user/patch", r.URL.Path)
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		switch call {
		case 0:
			assert.EqualValues(t, []any{map[string]any{"familyId": "fam1", "familyScopedAttributes": map[string]any{"nickname": "Mom"}}}, req["familyAssociations"])
		case 1:
			// an empty (non-nil) list is sent as-is, replacing the full membership
			assert.Contains(t, req, "familyAssociations")
			assert.EqualValues(t, []any{}, req["familyAssociations"])
		default:
			// nil leaves the families unchanged
			assert.NotContains(t, req, "familyAssociations")
		}
		call++
	}, map[string]any{"user": map[string]any{"userId": "U1"}}))
	_, err := mgmt.User().Patch(context.Background(), "guardian@example.com", &descope.PatchUserRequest{FamilyAssociations: &families})
	require.NoError(t, err)
	_, err = mgmt.User().Patch(context.Background(), "guardian@example.com", &descope.PatchUserRequest{FamilyAssociations: &empty})
	require.NoError(t, err)
	_, err = mgmt.User().Patch(context.Background(), "guardian@example.com", &descope.PatchUserRequest{})
	require.NoError(t, err)
	assert.Equal(t, 3, call)
}

func TestUserPatchBatchWithFamilyAssociationsSuccess(t *testing.T) {
	families := []*descope.AssociatedFamily{{FamilyID: "fam1"}}
	mgmt := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		require.Equal(t, "/v1/mgmt/user/patch/batch", r.URL.Path)
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		users := req["users"].([]any)
		require.Len(t, users, 1)
		assert.EqualValues(t, []any{map[string]any{"familyId": "fam1"}}, users[0].(map[string]any)["familyAssociations"])
	}, map[string]any{"patchedUsers": []map[string]any{{"userId": "U1"}}}))
	res, err := mgmt.User().PatchBatch(context.Background(), []*descope.PatchUserBatchRequest{
		{LoginID: "guardian@example.com", PatchUserRequest: &descope.PatchUserRequest{FamilyAssociations: &families}},
	})
	require.NoError(t, err)
	require.Len(t, res.PatchedUsers, 1)
}

func TestSearchAllUsersFamilyFiltersSuccess(t *testing.T) {
	dependent := true
	call := 0
	mgmt := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		require.Equal(t, "/v2/mgmt/user/search", r.URL.Path)
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		if call == 0 {
			assert.EqualValues(t, []any{"fam1"}, req["familyIds"])
			assert.Equal(t, true, req["dependent"])
		} else {
			assert.NotContains(t, req, "familyIds")
			assert.NotContains(t, req, "dependent")
		}
		call++
	}, map[string]any{"users": []map[string]any{{"userId": "U1", "dependent": true}}, "total": 1}))
	res, total, err := mgmt.User().SearchAll(context.Background(), &descope.UserSearchOptions{FamilyIDs: []string{"fam1"}, Dependent: &dependent})
	require.NoError(t, err)
	assert.Equal(t, 1, total)
	require.Len(t, res, 1)
	assert.True(t, res[0].Dependent)
	_, _, err = mgmt.User().SearchAll(context.Background(), &descope.UserSearchOptions{})
	require.NoError(t, err)
}

func TestUserAddFamiliesSuccess(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		require.Equal(t, "Bearer a:key", r.Header.Get("Authorization"))
		require.Equal(t, "/v1/mgmt/user/update/family/add", r.URL.Path)
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		assert.Equal(t, "guardian@example.com", req["loginId"])
		assert.EqualValues(t, []any{
			map[string]any{"familyId": "fam1", "familyScopedAttributes": map[string]any{"nickname": "Mommy"}},
		}, req["familyAssociations"])
	}, map[string]any{"user": map[string]any{
		"userId": "U1",
		"userFamilies": []map[string]any{{
			"familyId":               "fam1",
			"roleNames":              []string{"Family Admin"},
			"familyScopedAttributes": map[string]any{"nickname": "Mommy"},
		}},
	}}))
	res, err := mgmt.User().AddFamilies(context.Background(), "guardian@example.com", []*descope.AssociatedFamily{
		{FamilyID: "fam1", FamilyScopedAttributes: map[string]any{"nickname": "Mommy"}},
	})
	require.NoError(t, err)
	require.NotNil(t, res)
	require.Len(t, res.UserFamilies, 1)
	assert.EqualValues(t, map[string]any{"nickname": "Mommy"}, res.UserFamilies[0].FamilyScopedAttributes)
}

func TestUserAddFamiliesError(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoOk(nil))
	res, err := mgmt.User().AddFamilies(context.Background(), "", []*descope.AssociatedFamily{{FamilyID: "fam1"}})
	require.Error(t, err)
	require.Nil(t, res)
	res, err = mgmt.User().AddFamilies(context.Background(), "guardian@example.com", nil)
	require.Error(t, err)
	require.Nil(t, res)

	mgmt = newTestMgmt(nil, helpers.DoBadRequest(nil))
	res, err = mgmt.User().AddFamilies(context.Background(), "guardian@example.com", []*descope.AssociatedFamily{{FamilyID: "fam1"}})
	require.Error(t, err)
	require.Nil(t, res)
}

func TestUserRemoveFamiliesSuccess(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		require.Equal(t, "Bearer a:key", r.Header.Get("Authorization"))
		require.Equal(t, "/v1/mgmt/user/update/family/remove", r.URL.Path)
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		assert.EqualValues(t, map[string]any{"loginId": "guardian@example.com", "familyIds": []any{"fam1"}}, req)
	}, map[string]any{"user": map[string]any{"userId": "U1"}}))
	res, err := mgmt.User().RemoveFamilies(context.Background(), "guardian@example.com", []string{"fam1"})
	require.NoError(t, err)
	require.NotNil(t, res)
	assert.Empty(t, res.UserFamilies)
}

func TestUserRemoveFamiliesError(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoOk(nil))
	res, err := mgmt.User().RemoveFamilies(context.Background(), "", []string{"fam1"})
	require.Error(t, err)
	require.Nil(t, res)
	res, err = mgmt.User().RemoveFamilies(context.Background(), "guardian@example.com", nil)
	require.Error(t, err)
	require.Nil(t, res)

	mgmt = newTestMgmt(nil, helpers.DoBadRequest(nil))
	res, err = mgmt.User().RemoveFamilies(context.Background(), "guardian@example.com", []string{"fam1"})
	require.Error(t, err)
	require.Nil(t, res)
}

func TestUserGetFamilyScopedCustomAttributesSuccess(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		require.Equal(t, "Bearer a:key", r.Header.Get("Authorization"))
		require.Equal(t, http.MethodGet, r.Method)
		require.Equal(t, "/v1/mgmt/user/families/customattributes", r.URL.Path)
	}, map[string]any{"data": []map[string]any{{"name": "nickname", "type": 1, "displayName": "Nickname"}}}))
	res, err := mgmt.User().GetFamilyScopedCustomAttributes(context.Background())
	require.NoError(t, err)
	require.Len(t, res, 1)
	assert.Equal(t, "nickname", res[0].Name)
	assert.Equal(t, "Nickname", res[0].DisplayName)
}

func TestUserGetFamilyScopedCustomAttributesError(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoBadRequest(nil))
	res, err := mgmt.User().GetFamilyScopedCustomAttributes(context.Background())
	require.Error(t, err)
	require.Nil(t, res)
}

func TestUserCreateFamilyScopedCustomAttributesSuccess(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		require.Equal(t, "/v1/mgmt/user/families/customattribute/create", r.URL.Path)
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		attrs, ok := req["attributes"].([]any)
		require.True(t, ok)
		require.Len(t, attrs, 1)
		assert.Equal(t, "nickname", attrs[0].(map[string]any)["name"])
	}, map[string]any{"data": []map[string]any{{"name": "nickname"}}}))
	res, err := mgmt.User().CreateFamilyScopedCustomAttributes(context.Background(), []*descope.CustomAttribute{{Name: "nickname", Type: 1}})
	require.NoError(t, err)
	require.Len(t, res, 1)
}

func TestUserCreateFamilyScopedCustomAttributesError(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoOk(nil))
	res, err := mgmt.User().CreateFamilyScopedCustomAttributes(context.Background(), nil)
	require.Error(t, err)
	require.Nil(t, res)

	mgmt = newTestMgmt(nil, helpers.DoBadRequest(nil))
	res, err = mgmt.User().CreateFamilyScopedCustomAttributes(context.Background(), []*descope.CustomAttribute{{Name: "nickname", Type: 1}})
	require.Error(t, err)
	require.Nil(t, res)
}

func TestUserDeleteFamilyScopedCustomAttributesSuccess(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoOkWithBody(func(r *http.Request) {
		require.Equal(t, "/v1/mgmt/user/families/customattribute/delete", r.URL.Path)
		req := map[string]any{}
		require.NoError(t, helpers.ReadBody(r, &req))
		assert.EqualValues(t, []any{"nickname"}, req["names"])
	}, map[string]any{"data": []map[string]any{}}))
	res, err := mgmt.User().DeleteFamilyScopedCustomAttributes(context.Background(), []string{"nickname"})
	require.NoError(t, err)
	require.Len(t, res, 0)
}

func TestUserDeleteFamilyScopedCustomAttributesError(t *testing.T) {
	mgmt := newTestMgmt(nil, helpers.DoOk(nil))
	res, err := mgmt.User().DeleteFamilyScopedCustomAttributes(context.Background(), nil)
	require.Error(t, err)
	require.Nil(t, res)

	mgmt = newTestMgmt(nil, helpers.DoBadRequest(nil))
	res, err = mgmt.User().DeleteFamilyScopedCustomAttributes(context.Background(), []string{"nickname"})
	require.Error(t, err)
	require.Nil(t, res)
}

func TestUserStrictIsSentOnlyWhenSet(t *testing.T) {
	ctx := context.Background()
	requireStrictSentOnlyWhenSet(t, map[string]func(m *managementService, strict bool) error{
		"create": func(m *managementService, strict bool) error {
			_, err := m.User().Create(ctx, "u", &descope.UserRequest{Strict: strict})
			return err
		},
		"create test user": func(m *managementService, strict bool) error {
			_, err := m.User().CreateTestUser(ctx, "u", &descope.UserRequest{Strict: strict})
			return err
		},
		"invite": func(m *managementService, strict bool) error {
			_, err := m.User().Invite(ctx, "u", &descope.UserRequest{Strict: strict}, nil)
			return err
		},
		"update": func(m *managementService, strict bool) error {
			_, err := m.User().Update(ctx, "u", &descope.UserRequest{Strict: strict})
			return err
		},
		"create batch item": func(m *managementService, strict bool) error {
			_, err := m.User().CreateBatch(ctx, []*descope.BatchUser{{LoginID: "u", UserRequest: descope.UserRequest{Strict: strict}}})
			return err
		},
		"patch": func(m *managementService, strict bool) error {
			_, err := m.User().Patch(ctx, "u", &descope.PatchUserRequest{Strict: strict})
			return err
		},
	})
}
