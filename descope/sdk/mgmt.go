package sdk

import (
	"context"
	"time"

	"github.com/descope/go-sdk/descope"
)

// Provides functions for managing tenants in a project.
type Tenant interface {
	// Create a new tenant with the given name.
	//
	// tenantRequest.SelfProvisioningDomains is an optional list of domains that are associated with this
	// tenant. Users authenticating from these domains will be associated with this tenant.
	//
	// The tenant tenantRequest.Name must be unique per project. The tenant ID is generated automatically
	// for the tenant.
	Create(ctx context.Context, tenantRequest *descope.TenantRequest) (id string, err error)

	// Create a new tenant with the given name and ID.
	//
	// tenantRequest.SelfProvisioningDomains is an optional list of domains that are associated with this
	// tenant. Users authenticating from these domains will be associated with this tenant.
	//
	// Both the tenantRequest.Name and ID must be unique per project.
	CreateWithID(ctx context.Context, id string, tenantRequest *descope.TenantRequest) error

	// Update an existing tenant.
	//
	// IMPORTANT: This is a full overwrite, not a partial update. Every field on
	// TenantRequest (including SSO enforcement, exclusions, custom attributes,
	// disabled state, and role inheritance) is sent and will replace whatever is
	// currently set, even if left as the zero value. To change a single field,
	// first Load the tenant, copy its values into a TenantRequest, then apply
	// your change before calling Update. Instead, use Patch if you don't want to
	// pass all parameters.
	Update(ctx context.Context, id string, tenantRequest *descope.TenantRequest) error

	// Patches an existing tenant.
	//
	// Only the fields that are set (non-nil) in the request will be updated;
	// everything else is left as-is. tenantRequest.ID is required.
	Patch(ctx context.Context, tenantRequest *descope.PatchTenantRequest) error

	// Delete an existing tenant.
	// Pass true on `cascade` in case you want to delete all users/keys associated only with this tenant
	//
	// IMPORTANT: This action is irreversible. Use carefully.
	Delete(ctx context.Context, id string, cascade bool) error

	// Load project tenant by id
	Load(ctx context.Context, id string) (*descope.Tenant, error)

	// Load all project tenants
	LoadAll(ctx context.Context) ([]*descope.Tenant, error)

	// Search all tenants according to given filters
	//
	// The options optional parameter allows to fine-tune the search filters
	// and results. Using nil will result in a filter-less query with a set amount of
	// results.
	SearchAll(ctx context.Context, options *descope.TenantSearchOptions) ([]*descope.Tenant, error)

	// Get tenant settings for a tenant by id.  Tenant ID is required.
	GetSettings(ctx context.Context, tenantID string) (*descope.TenantSettings, error)

	// Configure tenant settings for a tenant. Tenant ID is required.
	// All settings arguments are required and will override whatever is currently set even if left default.
	ConfigureSettings(ctx context.Context, tenantID string, settings *descope.TenantSettings) error

	// Generate tenant admin self service SSO configuration link
	// expireDuration - indicates the link expiration duration in seconds
	// ssoID - Optional, in case provided, the specified sso configuration will be used
	// email - Optional, in case provided, email will be sent according to the given email
	// templateID - Optional, in case provided, the specified email's template will be used
	// actorID - Optional (pass "" for none). When provided, that id is recorded as the audit
	//           actor for actions performed inside the SSO Setup Suite (instead of the temporary
	//           user). It is used as-is for audit attribution and is not validated.
	GenerateSSOConfigurationLink(ctx context.Context, tenantID string, expireDuration int64, ssoID string, email string, templateID string, actorID string) (string, error)

	// Revoke tenant admin self service SSO configuration link
	// ssoID - Optional, in case provided, the specified sso configuration will be used
	RevokeSSOConfigurationLink(ctx context.Context, tenantID string, ssoID string) error

	// Update project roles used as tenant default roles.
	UpdateDefaultRoles(ctx context.Context, tenantID string, defaultRoles []string) error

	// Get the DNS TXT record that proves the tenant owns the given domain.
	//
	// Publish any one of the returned TXT values as a TXT record on the domain, then call VerifyDomain.
	// When the project's ssoSuiteForceDomainVerification SSO setting is on, the TXT record must be published
	// when the domain is newly added to the tenant's SSO domains, since it is
	// checked at that time. Keep it published until the domain is added.
	GetDomainVerificationRecord(ctx context.Context, tenantID string, domain string) (*descope.TenantDomainVerificationRecord, error)

	// Verify that the tenant owns the given domain by looking up the domain's DNS TXT record.
	//
	// Get the record to publish with GetDomainVerificationRecord. This is a read-only check of the current
	// DNS state: nothing is saved. Returns an error when the TXT record is not found; DNS changes can take
	// a few minutes to propagate.
	VerifyDomain(ctx context.Context, tenantID string, domain string) (*descope.TenantDomainVerification, error)
}

// Provides functions for managing SSO applications in a project.
type SSOApplication interface {
	// Create a new OIDC SSO application with the given name.
	//
	// OIDCApplicationRequest fields:
	// ID: Optional sso application ID.
	// Name: The sso application's name.
	// Description: Optional sso application description.
	// Enabled: Optional set the sso application as enabled or disabled.
	// Logo: Optional sso application logo.
	// LoginPageURL: The URL where login page is hosted.
	// ForceAuthentication: Optional determine if the IdP should force the user to re-authenticate.
	// JWTBearerSettings: Optional JWT Bearer settings which used to validate external token.
	// BackChannelLogoutURL: Optional Back-Channel Logout URL (as per CIBA spec)
	//
	// The argument appRequest.Id value is optional and will be auto generated if provided with empty value
	// The argument appRequest.Id and appRequest.Name must be unique per project.
	CreateOIDCApplication(ctx context.Context, appRequest *descope.OIDCApplicationRequest) (id string, err error)

	// Create a new SAML SSO application with the given name.
	//
	// SAMLApplicationRequest fields:
	// ID: Optional sso application ID.
	// Name: The sso application's name.
	// Description: Optional sso application description.
	// Enabled: Optional set the sso application as enabled or disabled.
	// Logo: Optional sso application logo.
	// LoginPageURL: The URL where login page is hosted.
	// UseMetadataInfo: Optional determine if SP info should be automatically fetched from metadata_url or by specified it by the entity_id, acs_url, certificate parameters.
	// MetadataURL: Optional (must be set if UseMetadataInfo is True) SP metadata url which include all the SP SAML info.
	// EntityID: Optional (must be set if UseMetadataInfo is False) SP entity id.
	// AcsURL: Optional (must be set if UseMetadataInfo is False) SP ACS (saml callback) url.
	// Certificate: Optional (must be set if UseMetadataInfo is False)SP certificate, relevant only when SAML request must be signed.
	// AttributeMapping: Optional list of Descope (IdP) attributes to SP mapping.
	// GroupsMapping: Optional list of Descope (IdP) roles that will be mapped to SP groups.
	// AcsAllowedCallbacks: Optional list of urls wildcards strings represents the allowed ACS urls that will be accepted while arriving on the SAML request as SP callback urls.
	// DefaultRelayState: Optional default relay state value that will be used in the SAML request.
	// SubjectNameIDType: Optional define the SAML Assertion subject name type, leave empty for using Descope user-id or set to "email"/"phone".
	// SubjectNameIDFormat: Optional define the SAML Assertion subject name format, leave empty for using "urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified".
	// ForceAuthentication: Optional determine if the IdP should force the user to re-authenticate.
	// LogoutRedirectURL: Optional Target URL to which the user will be redirected upon logout completion.
	//
	// The argument appRequest.Id value is optional and will be auto generated if provided with empty value
	// The argument appRequest.Id and appRequest.Name must be unique per project.
	CreateSAMLApplication(ctx context.Context, appRequest *descope.SAMLApplicationRequest) (id string, err error)

	// Update an existing OIDC sso application.
	//
	// IMPORTANT: All parameters are required and will override whatever value is currently
	// set in the existing sso application. Use carefully.
	UpdateOIDCApplication(ctx context.Context, appRequest *descope.OIDCApplicationRequest) error

	// Update an existing SAML sso application.
	//
	// IMPORTANT: All parameters are required and will override whatever value is currently
	// set in the existing sso application. Use carefully.
	UpdateSAMLApplication(ctx context.Context, appRequest *descope.SAMLApplicationRequest) error

	// Create a new WS-Fed SSO application with the given name.
	//
	// WSFedApplicationRequest fields:
	// ID: Optional sso application ID.
	// Name: The sso application's name.
	// Description: Optional sso application description.
	// Enabled: Optional set the sso application as enabled or disabled.
	// Logo: Optional sso application logo.
	// LoginPageURL: The URL where login page is hosted.
	// Realm: The WS-Fed realm identifier.
	// ReplyURL: The default WS-Fed reply URL. Used for IdP-initiated flows and as the fallback when the RP doesn't supply a wreply.
	// ReplyAllowedCallbacks: Optional list of additional allowed wreply URLs (supports * wildcards). Used in addition to ReplyURL when the RP supplies a wreply.
	// AttributeMapping: Optional list of Descope (IdP) attributes to SP mapping.
	// GroupsMapping: Optional list of Descope (IdP) roles that will be mapped to SP groups.
	// ForceAuthentication: Optional determine if the IdP should force the user to re-authenticate.
	// LogoutRedirectURL: Optional Target URL to which the user will be redirected upon logout completion.
	// ErrorRedirectURL: Optional Target URL to which the user will be redirected upon error.
	//
	// The argument appRequest.ID value is optional and will be auto generated if provided with empty value
	// The argument appRequest.ID and appRequest.Name must be unique per project.
	CreateWSFedApplication(ctx context.Context, appRequest *descope.WSFedApplicationRequest) (id string, err error)

	// Update an existing WS-Fed sso application.
	//
	// IMPORTANT: All parameters are required and will override whatever value is currently
	// set in the existing sso application. Use carefully.
	UpdateWSFedApplication(ctx context.Context, appRequest *descope.WSFedApplicationRequest) error

	// Delete an existing sso application.
	//
	// IMPORTANT: This action is irreversible. Use carefully.
	Delete(ctx context.Context, id string) error

	// Load project sso application by id
	Load(ctx context.Context, id string) (*descope.SSOApplication, error)

	// Load all project sso applications
	LoadAll(ctx context.Context) ([]*descope.SSOApplication, error)

	// Get the dedicated OIDC client secret of an SSO application by its id.
	// Only relevant for OIDC apps configured with dedicated client credentials (ClientType "confidential").
	GetApplicationSecret(ctx context.Context, id string) (string, error)

	// Add a new client secret to an SSO application.
	// name is a human-readable UI label used to identify the secret; the returned cleartext is the
	// actual authentication credential and is only exposed here, so store it securely.
	// expireTime is the secret's expiration as epoch seconds; 0 means the secret never expires.
	// Returns the new secret's metadata together with its cleartext value.
	AddApplicationSecret(ctx context.Context, id string, name string, expireTime int32) (meta *descope.ClientSecretMeta, cleartext string, err error)

	// Reveal the cleartext value of an SSO application client secret, selecting it by its UI label name.
	// When secretName is empty the backend returns the application's single secret, or errors if more
	// than one secret exists.
	RevealApplicationSecret(ctx context.Context, id string, secretName string) (string, error)

	// Revoke a client secret of an SSO application, selecting it by its UI label name.
	// Returns the metadata of the application's remaining secrets.
	RevokeApplicationSecret(ctx context.Context, id string, name string) (secrets []*descope.ClientSecretMeta, err error)

	// Rotate the dedicated OIDC client secret of an SSO application by its id, returning the new cleartext secret.
	RotateApplicationSecret(ctx context.Context, id string) (string, error)

	// Create or update the project-wide SSO (federated) application custom attribute definitions.
	// Returns the full, updated set of attribute definitions.
	CreateCustomAttributes(ctx context.Context, attributes []*descope.SSOApplicationCustomAttribute) ([]*descope.SSOApplicationCustomAttribute, error)

	// Delete SSO application custom attribute definitions by name.
	// Returns the remaining attribute definitions.
	DeleteCustomAttributes(ctx context.Context, names []string) ([]*descope.SSOApplicationCustomAttribute, error)

	// Load all SSO application custom attribute definitions.
	LoadCustomAttributes(ctx context.Context) ([]*descope.SSOApplicationCustomAttribute, error)
}

// Provides functions for managing users in a project.
type User interface {
	// Create a new user.
	//
	// The loginID is required and will determine what the user will use to
	// sign in. user is optional, and if provided, all attributes within it are optional
	//
	// The roles parameter is an optional list of the user's roles for users that
	// aren't associated with a tenant, while the tenants parameter can be used
	// to specify which tenants to associate the user with and what roles the
	// user has in each one.
	Create(ctx context.Context, loginID string, user *descope.UserRequest) (*descope.UserResponse, error)

	// Create a new test user.
	//
	// The loginID is required and will determine what the user will use to
	// sign in, make sure the login id is unique for test. user is optional, and if provided,
	// all attributes within it are optional
	//
	// You can later generate OTP, Magic link and enchanted link to use in the test without the need
	// of 3rd party messaging services
	// Those users are not counted as part of the monthly active users
	CreateTestUser(ctx context.Context, loginID string, user *descope.UserRequest) (*descope.UserResponse, error)

	// Create users in batch.
	//
	// Functions exactly the same as the Create function with the additional behavior that
	// users can be created with a cleartext or hashed password.
	CreateBatch(ctx context.Context, users []*descope.BatchUser) (*descope.UsersBatchResponse, error)

	// Create a new user and invite via an email / text message.
	//
	// When loginIDOrUserID is a loginId, a new user is created if one doesn't already exist.
	// When loginIDOrUserID is a userId, the user must already exist; no new user is created,
	// and the invite is sent to the existing user (useful for re-inviting).
	//
	// IMPORTANT: Since the invitation is sent by email / phone, make sure either
	// the email / phone is explicitly set, or the loginID itself is an email address / phone number.
	// You must configure the invitation URL in the Descope console prior to
	// calling the method.
	Invite(ctx context.Context, loginIDOrUserID string, user *descope.UserRequest, options *descope.InviteOptions) (*descope.UserResponse, error)

	// Create users in batch and invite them via an email / text message.
	//
	// When a BatchUser's LoginID is a userId, the user must already exist; no new user is created,
	// and the invite is sent to the existing user (useful for re-inviting).
	//
	// IMPORTANT: Since the invitation is sent by email / phone, make sure either
	// the email / phone is explicitly set, or the loginID itself is an email address / phone number.
	// You must configure the invitation URL in the Descope console prior to
	// calling the method.
	InviteBatch(ctx context.Context, users []*descope.BatchUser, options *descope.InviteOptions) (*descope.UsersBatchResponse, error)

	// Update an existing user.
	//
	// The parameters follow the same convention as those for the Create function.
	//
	// IMPORTANT: All parameters will override whatever values are currently set
	// in the existing user, including family memberships: a nil or empty FamilyAssociations
	// removes the user from all of their families, and updating a dependent requires
	// FamilyAssociations with the dependent's family. Use carefully.
	// Instead, use Patch if you don't want to pass all parameters.
	Update(ctx context.Context, loginIDOrUserID string, user *descope.UserRequest) (*descope.UserResponse, error)

	// Patches an existing user.
	//
	// Only the fields that are set in the request will be updated.
	Patch(ctx context.Context, loginIDOrUserID string, user *descope.PatchUserRequest) (*descope.UserResponse, error)

	// Patches users in batch.
	//
	// Only the fields that are set in each request will be updated.
	// Similar to CreateBatch, this function allows batching multiple patch operations.
	PatchBatch(ctx context.Context, users []*descope.PatchUserBatchRequest) (*descope.UsersBatchResponse, error)

	// Delete an existing user.
	//
	// IMPORTANT: This action is irreversible. Use carefully.
	Delete(ctx context.Context, loginIDOrUserID string) error

	// DeleteBatch deletes multiple existing users by their user IDs in a single request.
	//
	// IMPORTANT: This action is irreversible. Use carefully.
	DeleteBatch(ctx context.Context, userIDs []string) error

	// Delete an existing user by User ID. The user ID can be found
	// on the user's JWT.
	//
	// IMPORTANT: This action is irreversible. Use carefully.
	DeleteByUserID(ctx context.Context, userID string) error

	// Delete all test users in the project.
	//
	// IMPORTANT: This action is irreversible. Use carefully.
	DeleteAllTestUsers(ctx context.Context) error

	// Imports a batch of users and/or password hashes.
	//
	// This API is intentionally loosely specified to support multiple types of sources,
	// and the exact format of the data and the supported features differ depending on
	// which source the data is from.
	//
	// Note that there's a limit on the number of users that can be imported in each batch.
	Import(ctx context.Context, source string, users, hashes []byte, dryrun bool) (*descope.UserImportResponse, error)

	// Load an existing user.
	//
	// The loginIDOrUserID parameter is required and the user will be fetched according to it.
	Load(ctx context.Context, loginIDOrUserID string) (*descope.UserResponse, error)

	// Load an existing user by User ID. The user ID can be found
	// on the user's JWT.
	//
	// The userID is required and the user will be fetched according to it.
	LoadByUserID(ctx context.Context, userID string) (*descope.UserResponse, error)

	// Load existing users by User ID. The user ID can be found
	// on the user's JWT.
	//
	// The userIDs are required and the users will be fetched according to them.
	// includeInvalidUsers indicates whether to include invalid users such as expired or disabled in the response.
	LoadUsers(ctx context.Context, userIDs []string, includeInvalidUsers bool) ([]*descope.UserResponse, int, error)

	// Search all users according to given filters
	//
	// The options optional parameter allows to fine-tune the search filters
	// and results. Using nil will result in a filter-less query with a set amount of
	// results.
	// Returns slice of users and total number of users for the query
	SearchAll(ctx context.Context, options *descope.UserSearchOptions) ([]*descope.UserResponse, int, error)

	// Search all test users according to given filters
	//
	// The options optional parameter allows to fine-tune the search filters
	// and results. Using nil will result in a filter-less query with a set amount of
	// results.
	// Returns slice of users and total number of users for the query
	SearchAllTestUsers(ctx context.Context, options *descope.UserSearchOptions) ([]*descope.UserResponse, int, error)

	// Activate an existing user.
	Activate(ctx context.Context, loginIDOrUserID string) (*descope.UserResponse, error)

	// Deactivate an existing user.
	Deactivate(ctx context.Context, loginIDOrUserID string) (*descope.UserResponse, error)

	// Logout given user from all their devices, by login ID
	LogoutUser(ctx context.Context, loginID string, sessionTypes ...string) error

	// Logout given user from all their devices, by user ID
	LogoutUserByUserID(ctx context.Context, userID string, sessionTypes ...string) error

	// Logs out sessions created in the given time range (optionally only the given session types).
	// Each session is logged out on its next refresh or validation. before defaults to the server's
	// current time when nil; prefer leaving it nil over passing time.Now(), since a before in the
	// future is rejected. The range stays active for a year. Deleting it stops it from logging out
	// matching sessions it hasn't logged out yet; sessions already logged out stay logged out.
	//
	// At least one of before and after is required. A nil after means the range is open-ended
	// (all sessions created before the given time). The returned range is what the server stored;
	// the server may store a later After than requested, since a range cannot start before the
	// capability's rollout in the environment.
	LogoutSessionsCreatedBetween(ctx context.Context, before *time.Time, after *time.Time, sessionTypes ...string) (*descope.LogoutSessionRange, error)

	// List the active logout session ranges.
	ListLogoutSessionRanges(ctx context.Context) ([]*descope.LogoutSessionRange, error)

	// Deletes a logout sessions range. It stops logging out matching sessions it hasn't logged out yet;
	// sessions already logged out stay logged out.
	DeleteLogoutSessionRange(ctx context.Context, id string) error

	// Change current loginID to new one
	// Leave empty to remove the current login ID
	// Pay attention that if this is the only login ID, it cannot be removed
	UpdateLoginID(ctx context.Context, loginID string, newLoginID string) (*descope.UserResponse, error)

	// Update the email address for an existing user.
	//
	// The email parameter can be empty in which case the email will be removed.
	//
	// The isVerified flag must be true for the user to be able to login with
	// the email address.
	//
	// The failOnConflict flag indicates whether to fail the update if the new email is also the login ID of another user.
	UpdateEmail(ctx context.Context, loginIDOrUserID, email string, isVerified bool, failOnConflict bool) (*descope.UserResponse, error)

	// Update the phone number for an existing user.
	//
	// The phone parameter can be empty in which case the phone will be removed.
	//
	// The isVerified flag must be true for the user to be able to login with
	// the phone number.
	//
	// The failOnConflict flag indicates whether to fail the update if the new phone number is also the login ID of another user.
	UpdatePhone(ctx context.Context, loginIDOrUserID, phone string, isVerified bool, failOnConflict bool) (*descope.UserResponse, error)

	// UpdateRecoveryEmail updates the recovery email of an existing user.
	//
	// The isVerified flag marks the recovery email as verified.
	UpdateRecoveryEmail(ctx context.Context, loginIDOrUserID, recoveryEmail string, isVerified bool) (*descope.UserResponse, error)

	// UpdateRecoveryPhone updates the recovery phone of an existing user.
	//
	// The isVerified flag marks the recovery phone as verified.
	UpdateRecoveryPhone(ctx context.Context, loginIDOrUserID, recoveryPhone string, isVerified bool) (*descope.UserResponse, error)

	// GetCustomAttributes loads all custom attribute definitions configured for users in the project.
	GetCustomAttributes(ctx context.Context) ([]*descope.CustomAttribute, error)

	// CreateCustomAttributes creates project-level custom attribute definitions for users
	// and returns the full set of custom attributes after the change.
	CreateCustomAttributes(ctx context.Context, attributes []*descope.CustomAttribute) ([]*descope.CustomAttribute, error)

	// DeleteCustomAttributes deletes project-level user custom attribute definitions by name
	// and returns the full set of custom attributes after the change.
	DeleteCustomAttributes(ctx context.Context, names []string) ([]*descope.CustomAttribute, error)

	// GetFamilyScopedCustomAttributes loads all family-scoped custom attribute definitions for users.
	//
	// Family-scoped attributes are user attributes whose values are held per family membership
	// (see AssociatedFamily.FamilyScopedAttributes) rather than on the user itself. Their definitions
	// are a separate set from the plain user custom attributes.
	GetFamilyScopedCustomAttributes(ctx context.Context) ([]*descope.CustomAttribute, error)

	// CreateFamilyScopedCustomAttributes creates family-scoped custom attribute definitions for users
	// and returns the full set of family-scoped custom attributes after the change.
	CreateFamilyScopedCustomAttributes(ctx context.Context, attributes []*descope.CustomAttribute) ([]*descope.CustomAttribute, error)

	// DeleteFamilyScopedCustomAttributes deletes family-scoped user custom attribute definitions by name
	// and returns the full set of family-scoped custom attributes after the change.
	DeleteFamilyScopedCustomAttributes(ctx context.Context, names []string) ([]*descope.CustomAttribute, error)

	// Update an existing user's display name (i.e., their full name).
	//
	// The displayName parameter can be empty in which case the name will be removed.
	UpdateDisplayName(ctx context.Context, loginIDOrUserID, displayName string) (*descope.UserResponse, error)

	// Update an existing user's first/last/middle name.
	//
	// An empty parameter, means that this value will be removed.
	UpdateUserNames(ctx context.Context, loginIDOrUserID, givenName, middleName, familyName string) (*descope.UserResponse, error)

	// Update an existing user's picture (i.e., url to the avatar).
	//
	// The picture parameter can be empty in which case the picture will be removed.
	UpdatePicture(ctx context.Context, loginIDOrUserID, picture string) (*descope.UserResponse, error)

	// Update an existing user's custom attribute.
	//
	// key should be a custom attribute that was already declared in the Descope console app.
	// value should match the type of the declared attribute
	UpdateCustomAttribute(ctx context.Context, loginIDOrUserID, key string, value any) (*descope.UserResponse, error)

	// Set roles for a user without tenant association. Use SetTenantRoles for users
	// that are part of a multi-tenant project.
	SetRoles(ctx context.Context, loginIDOrUserID string, roles []string) (*descope.UserResponse, error)

	// Add roles for a user without tenant association. Use AddTenantRoles for users
	// that are part of a multi-tenant project.
	AddRoles(ctx context.Context, loginIDOrUserID string, roles []string) (*descope.UserResponse, error)

	// Remove roles from a user without tenant association. Use RemoveTenantRoles for
	// users that are part of a multi-tenant project.
	RemoveRoles(ctx context.Context, loginIDOrUserID string, roles []string) (*descope.UserResponse, error)

	// Associate SSO application for a user.
	AddSSOApps(ctx context.Context, loginIDOrUserID string, ssoAppIDs []string) (*descope.UserResponse, error)

	// Set (associate) SSO applications for a user.
	SetSSOApps(ctx context.Context, loginIDOrUserID string, ssoAppIDs []string) (*descope.UserResponse, error)

	// Remove SSO application association from a user.
	RemoveSSOApps(ctx context.Context, loginIDOrUserID string, ssoAppIDs []string) (*descope.UserResponse, error)

	// Add a tenant association for an existing user.
	AddTenant(ctx context.Context, loginIDOrUserID string, tenantID string) (*descope.UserResponse, error)

	// Remove a tenant association from an existing user.
	RemoveTenant(ctx context.Context, loginIDOrUserID string, tenantID string) (*descope.UserResponse, error)

	// Set roles for a user in a specific tenant.
	SetTenantRoles(ctx context.Context, loginIDOrUserID string, tenantID string, roles []string) (*descope.UserResponse, error)

	// Add roles for a user in a specific tenant.
	AddTenantRoles(ctx context.Context, loginIDOrUserID string, tenantID string, roles []string) (*descope.UserResponse, error)

	// Remove roles from a user in a specific tenant.
	RemoveTenantRoles(ctx context.Context, loginIDOrUserID string, tenantID string, roles []string) (*descope.UserResponse, error)

	// Add an existing user to one or more families.
	//
	// Each association may also set the user's roles and family-scoped attribute values in that
	// family. This merges: omitting Roles or FamilyScopedAttributes on a family the user already
	// belongs to leaves them unchanged, given roles are added on top of the existing ones, and given
	// family-scoped attribute keys are merged into the stored values.
	AddFamilies(ctx context.Context, loginIDOrUserID string, familyAssociations []*descope.AssociatedFamily) (*descope.UserResponse, error)

	// Remove an existing user from one or more families.
	RemoveFamilies(ctx context.Context, loginIDOrUserID string, familyIDs []string) (*descope.UserResponse, error)

	// Set a temporary password for the given login ID.
	// Note: The password will automatically be set as expired.
	// The user will not be able to log-in with this password, and will be required to replace it on next login.
	// See also: ExpirePassword
	SetTemporaryPassword(ctx context.Context, loginID string, password string) error

	// Set a password for the given login ID.
	// The password will not be expired on the next login
	SetActivePassword(ctx context.Context, loginID string, password string) error

	// Set a password for the given login ID.
	// Note: The password will automatically be set as expired.
	// The user will not be able to log-in with this password, and will be required to replace it on next login.
	// See also: ExpirePassword
	// Deprecated: Use SetTemporaryPassword instead
	SetPassword(ctx context.Context, loginID string, password string) error

	// Expire the password for the given login ID.
	// Note: user sign-in with an expired password, the user will get `errors.ErrPasswordExpired` error.
	// Use the `SendPasswordReset` or `ReplaceUserPassword` methods to reset/replace the password.
	ExpirePassword(ctx context.Context, loginID string) error

	// Removes all registered passkeys (WebAuthn devices) for the user with the given login ID.
	// Note: The user might not be able to login anymore if they have no other authentication
	// methods or a verified email/phone.
	RemoveAllPasskeys(ctx context.Context, loginID string) error

	// Removes a single registered passkey identified by its credential ID for the user with the given login ID.
	RemovePasskey(ctx context.Context, loginID, credentialID string) error

	// ListPasskeys returns the registered passkeys (WebAuthn devices) for the user with the given login ID.
	ListPasskeys(ctx context.Context, loginID string) ([]*descope.UserPasskey, error)

	// ListLastTenants returns the tenant the user with the given login ID or user ID last selected in each application.
	ListLastTenants(ctx context.Context, loginID string) ([]*descope.UserLastTenant, error)

	// SetLastTenant sets the tenant the user with the given login ID or user ID last selected in the given application.
	// The user must be a member of the tenant. The value is stored even when the project's
	// restoreLastTenant setting is off.
	SetLastTenant(ctx context.Context, loginID, appID, tenantID string) error

	// DeleteLastTenant deletes the tenant the user with the given login ID or user ID last selected in the given application.
	// Pass an empty appID to delete the user's values for all applications.
	DeleteLastTenant(ctx context.Context, loginID, appID string) error

	// Removes TOTP seed for the user with the given login ID.
	// Note: The user might not be able to login anymore if they have no other authentication
	// methods or a verified email/phone.
	RemoveTOTPSeed(ctx context.Context, loginID string) error

	// Removes all recovery codes for the user with the given login ID or user ID.
	RemoveRecoveryCodes(ctx context.Context, loginIDOrUserID string) error

	// Get the provider token for the given login ID.
	// Only users that sign-in using social providers will have token.
	// Note: The 'Manage tokens from provider' setting must be enabled.
	GetProviderToken(ctx context.Context, loginID, provider string) (*descope.ProviderTokenResponse, error)

	// Get the provider token for the given login ID with additional options.
	// Only users that sign-in using social providers will have token.
	// Note: The 'Manage tokens from provider' setting must be enabled.
	// The providerTokenOptions is optional. It can be used with the following options:
	// 	withRefreshToken - to include the refresh token in the response
	//	forceRefresh - force to refresh the token
	GetProviderTokenWithOptions(ctx context.Context, loginID, provider string, options *descope.ProviderTokenOptions) (*descope.ProviderTokenResponse, error)

	// Generate OTP for the given login ID of a test user.
	// Choose the selected delivery method for verification. (see auth/DeliveryMethod)
	// It returns the code for the login (exactly as it sent via Email or SMS)
	// This is useful when running tests and don't want to use 3rd party messaging services
	// The redirect URI is optional. If provided however, it will be used instead of any global configuration.
	GenerateOTPForTestUser(ctx context.Context, method descope.DeliveryMethod, loginID string, loginOptions *descope.LoginOptions) (code string, err error)

	// Generate Magic Link for the given login ID of a test user.
	// Choose the selected delivery method for verification. (see auth/DeliveryMethod)
	// It returns the link for the login (exactly as it sent via Email)
	// This is useful when running tests and don't want to use 3rd party messaging services
	// The redirect URI is optional. If provided however, it will be used instead of any global configuration.
	GenerateMagicLinkForTestUser(ctx context.Context, method descope.DeliveryMethod, loginID, URI string, loginOptions *descope.LoginOptions) (link string, err error)

	// Generate Enchanted Link for the given login ID of a test user.
	// It returns the link for the login (exactly as it sent via Email) and pendingRef which is used to poll for a valid session
	// This is useful when running tests and don't want to use 3rd party messaging services
	// The redirect URI is optional. If provided however, it will be used instead of any global configuration.
	GenerateEnchantedLinkForTestUser(ctx context.Context, loginID, URI string, loginOptions *descope.LoginOptions) (link, pendingRef string, err error)

	// Generate an embedded link token, later can be used to authenticate via magiclink verify method
	// or via flow verify step
	GenerateEmbeddedLink(ctx context.Context, loginID string, customClaims map[string]any, timeout int64) (string, error)

	// Generate an embedded link sign-up token, later can be used to authenticate via magiclink verify method
	// or via flow verify step
	GenerateEmbeddedLinkSignUp(ctx context.Context, loginID string, user *descope.MgmtUserRequest, signUpOptions *descope.EmbeddedLinkLoginOptions) (string, error)

	// Lists trusted devices for one or more users.
	ListTrustedDevices(ctx context.Context, loginIDsOrUserIDs []string) ([]*descope.UserTrustedDevice, error)

	// Removes trusted devices by their IDs for the given user.
	// Provide at least one device ID to remove.
	RemoveTrustedDevices(ctx context.Context, loginIDOrUserID string, deviceIDs []string) error

	// Use to retrieve users' authentication history, by the given user's ids.
	// returns slice of users' authentication history.
	History(ctx context.Context, userIDs []string) ([]*descope.UserHistoryResponse, error)
}

// Provides functions for managing access keys in a project.
type AccessKey interface {
	// Create a new access key.
	// IMPORTANT: The access key cleartext will be returned only when first created.
	// 			  Make sure to save it in a secure manner.
	//
	// The name parameter is required. It doesn't have to be unique.
	//
	// The expireTime parameter is required, and it should contain when the key should expire,
	// or 0 to make it indefinite.
	//
	// The roles parameter is an optional list of the access key's roles for access keys that
	// aren't associated with a tenant, while the tenants parameter can be used
	// to specify which tenants to associate the access key with and what roles the
	// access key has in each one.
	// If userID is supplied, then authorization would be ignored, and access key would be bound to the users authorization
	// The customClaims parameter is an optional map of claims and their values, and if it's provided then
	// those claims will be present in the JWT returned by calls to ExchangeAccessKey.
	// The description parameter is an optional text providing a brief summary about the access key.
	// The permittedIPs parameter is an optional list of IP addresses or CIDR ranges that are allowed to use this access key.
	// If not provided, all IPs are allowed.
	// The resource parameter is optional, and binds the key to one resource and a selection
	// of the resource's permission scopes. Its ID and at least one scope are required. A nil
	// resource creates a regular access key.
	//
	// Exchanging a key bound to a resource returns a token whose audience is the resource's URIs,
	// and whose permissions are only those granted by the selected scopes. For a key with a userID,
	// the permissions are also capped by the user's current permissions. A key bound to a resource
	// cannot have roles, so roles must be empty and tenants must not specify roles. The resource
	// can be changed or removed later with Update.
	Create(ctx context.Context, name string, description string, expireTime int64, roles []string, tenants []*descope.AssociatedTenant, userID string, customClaims map[string]any, permittedIPs []string, customAttributes map[string]any, resource *descope.AccessKeyResource) (string, *descope.AccessKeyResponse, error)

	// Load an existing access key.
	//
	// The id parameter is required and the access key will be fetched according to it.
	Load(ctx context.Context, id string) (*descope.AccessKeyResponse, error)

	// Search all access keys according to given filters
	//
	// The tenantIDs parameter is an optional array of tenant IDs to filter by.
	SearchAll(ctx context.Context, req *descope.AccessKeysSearchOptions) ([]*descope.AccessKeyResponse, error)

	// Update an existing access key.
	//
	// The parameters follow the same convention as those for the Create function.
	// If description, roles, tenants, customClaims, or permittedIPs are nil, their existing values will be preserved.
	//
	// The resource parameter changes the resource the key is bound to:
	//   - nil keeps the key's resource and scopes as they are.
	//   - &descope.AccessKeyResource{ID: "resource-id", Scopes: []string{...}} binds the key to that resource with
	//     those scopes. This also works on a key that is not bound to a resource yet, which must then have no roles.
	//     The scopes are not carried over from the current resource, so they are required.
	//   - &descope.AccessKeyResource{Scopes: []string{...}} keeps the key's current resource and replaces its
	//     scopes. A key bound to a resource must keep at least one scope, so a resource without scopes is rejected.
	//   - &descope.AccessKeyResource{Remove: true} removes the resource, turning the key back into a regular key
	//     that can have roles. Remove cannot be combined with ID or Scopes. It is rejected for a key with a userID,
	//     which would otherwise carry all of the user's roles, and does nothing for a key with no resource.
	//
	// IMPORTANT: id and name are mandatory parameters.
	Update(ctx context.Context, id, name string, description *string, roles []string, tenants []*descope.AssociatedTenant, customClaims map[string]any, permittedIPs []string, customAttributes map[string]any, resource *descope.AccessKeyResource) (*descope.AccessKeyResponse, error)

	// Deactivate an existing access key.
	//
	// IMPORTANT: This deactivated key will not be usable from this stage. It will, however,
	// persist, and can be activated again if needed.
	Deactivate(ctx context.Context, id string) error

	// DeactivateBatch deactivates multiple existing access keys in a single request.
	//
	// IMPORTANT: The deactivated keys will not be usable from this stage. They will, however,
	// persist, and can be activated again if needed.
	DeactivateBatch(ctx context.Context, ids []string) error

	// Activate an existing access key.
	//
	// IMPORTANT: Only deactivated keys can be activated again, and become usable once more. New access keys
	// are active by default.
	Activate(ctx context.Context, id string) error

	// ActivateBatch activates multiple existing access keys in a single request.
	//
	// IMPORTANT: Only deactivated keys can be activated again, and become usable once more.
	ActivateBatch(ctx context.Context, ids []string) error

	// Delete an existing access key.
	//
	// IMPORTANT: This action is irreversible. Use carefully.
	Delete(ctx context.Context, id string) error

	// DeleteBatch deletes multiple existing access keys in a single request.
	//
	// IMPORTANT: This action is irreversible. Use carefully.
	DeleteBatch(ctx context.Context, ids []string) error

	// Rotate an existing access key — regenerates the secret while preserving
	// the same access key ID, name, roles, tenants, expiry, and metadata.
	//
	// The returned cleartext is the new secret and is only visible once;
	// save it immediately. The previous secret stops working as soon as
	// this call returns.
	//
	// Only active, non-expired keys can be rotated. Tenant-scoped callers
	// cannot rotate keys that span more than one tenant.
	Rotate(ctx context.Context, id string) (string, *descope.AccessKeyResponse, error)
}

// Provides functions for managing the SCIM access keys of a tenant. A SCIM key is an access key
// scoped to one tenant and SSO configuration, which an identity provider uses as its SCIM bearer token.
//
// The ssoID parameter of every function is optional. An empty ssoID targets the tenant's default SSO
// configuration, not every configuration, except in Load where it returns the keys of every configuration.
type SCIMKey interface {
	// Create a new SCIM access key for a tenant. Existing SCIM keys of the same SSO configuration stay valid.
	// IMPORTANT: The returned cleartext is the bearer token for the identity provider. It is returned
	// only once, so save it in a secure manner.
	//
	// The tenantID parameter is required. An empty name is replaced with one derived from the tenant and
	// SSO configuration. An expireTime of 0 means the key never expires. The permittedIPs parameter is an
	// optional list of IP addresses or CIDR ranges the key may be used from. The tenant's permitted IPs
	// apply either way.
	Create(ctx context.Context, tenantID, ssoID, name, description string, expireTime int64, permittedIPs []string) (*descope.SCIMKeyCreateResponse, error)

	// Rotate the SCIM access keys of a tenant: create a new key and revoke the existing keys of the same SSO
	// configuration according to revokeMode. Update the identity provider with the new cleartext right away,
	// as SCIM provisioning fails until it does.
	//
	// The tenantID parameter is required. The expireTime of the new key is not carried over from the old
	// keys: 0 means the new key never expires. The permittedIPs parameter controls the new key's IPs:
	//   - nil keeps the IPs of the key being replaced.
	//   - an empty, non-nil slice gives the new key no IPs of its own.
	//   - any other slice replaces them.
	Rotate(ctx context.Context, tenantID, ssoID, name, description string, expireTime int64, revokeMode descope.SCIMKeyRevokeMode, permittedIPs []string) (*descope.SCIMKeyCreateResponse, error)

	// Update the expiry and permitted IPs of a tenant's SCIM access key. A key that only expired works again
	// once its expiry is in the future. A deactivated key stays deactivated until it is activated.
	//
	// The tenantID and keyID parameters are required. The expireTime parameter controls the expiry:
	//   - nil keeps the current expiry.
	//   - a pointer to 0 makes the key never expire.
	//   - any other value must be in the future.
	// The permittedIPs parameter controls the key's IPs:
	//   - nil keeps the current IPs.
	//   - an empty, non-nil slice removes the key's own IPs.
	//   - any other slice replaces them.
	Update(ctx context.Context, tenantID, ssoID, keyID string, expireTime *int64, permittedIPs []string) (*descope.AccessKeyResponse, error)

	// Revoke every SCIM access key of a tenant for an SSO configuration, and return the IDs of the revoked keys.
	// This disables SCIM provisioning for the tenant until a new key is created and configured in the
	// identity provider. Use descope.SCIMKeyRevokeModeDeactivate to suspend the keys reversibly.
	//
	// The tenantID parameter is required.
	Revoke(ctx context.Context, tenantID, ssoID string, revokeMode descope.SCIMKeyRevokeMode) ([]string, error)

	// Activate deactivated SCIM access keys of a tenant, and return the IDs of the activated keys.
	// Deleted keys cannot be restored.
	//
	// The tenantID parameter is required. The keyIDs parameter is required and must name the keys
	// explicitly, using the IDs returned by Load. Up to 100 keys can be activated in one call.
	Activate(ctx context.Context, tenantID, ssoID string, keyIDs []string) ([]string, error)

	// Load the SCIM access keys of a tenant. The cleartext of a key is never returned.
	//
	// The tenantID parameter is required. An empty ssoID returns the keys of every SSO configuration.
	Load(ctx context.Context, tenantID, ssoID string) ([]*descope.SCIMKeyResponse, error)
}

// Provides functions for configuring SSO for a project.
type SSO interface {
	// Load tenant SSO setting.
	//
	// tenantID is required.
	// ssoID (optional) - you can pass ssoID in case using multi SSO and you want to load specific SSO configuration
	LoadSettings(ctx context.Context, tenantID string, ssoID string) (*descope.SSOTenantSettingsResponse, error)

	// Load all tenant SSO setting (for multi SSO usage).
	//
	// tenantID is required.
	LoadAllSettings(ctx context.Context, tenantID string) ([]*descope.SSOTenantSettingsResponse, error)

	// Configure SSO SAML settings for a tenant manually.
	//
	// tenantID, settings are required (all settings parameters are required).
	//
	// redirectURL is optional, however if not given it has to be set when starting an SSO authentication via the request.
	// domains is optional, it is used to map users to this tenant when authenticating via SSO.
	//
	// Both optional values will override whatever is currently set even if left empty.
	// ssoID (optional) - you can pass ssoID in case using multi SSO and you want to configure specific SSO configuration
	ConfigureSAMLSettings(ctx context.Context, tenantID string, settings *descope.SSOSAMLSettings, redirectURL string, domains []string, ssoID string) error

	// Configure SSO SAML settings for a tenant by fetching them from an IDP metadata URL.
	//
	// tenantID, settings are required (all settings parameters are required).
	//
	// redirectURL is optional, however if not given it has to be set when starting an SSO authentication via the request.
	// domains is optional, it is used to map users to this tenant when authenticating via SSO.
	//
	// Both optional values will override whatever is currently set even if left empty.
	// ssoID (optional) - you can pass ssoID in case using multi SSO and you want to configure specific SSO configuration
	ConfigureSAMLSettingsByMetadata(ctx context.Context, tenantID string, settings *descope.SSOSAMLSettingsByMetadata, redirectURL string, domains []string, ssoID string) error

	// Configure SSO redirect URLs for a tenant.
	// This will override the existing redirect URLs for the tenant. and will not affect any other SSO setting
	ConfigureSSORedirectURL(ctx context.Context, tenantID string, samlRedirectURL *string, oauthRedirectURL *string, ssoID string) error

	// Configure SSO OIDC settings for a tenant manually.
	//
	// tenantID, settings are required.
	//
	// domains is optional, it is used to map users to this tenant when authenticating via SSO.
	//
	// Optional value will override whatever is currently set even if left empty.
	// ssoID (optional) - you can pass ssoID in case using multi SSO and you want to configure specific SSO configuration
	ConfigureOIDCSettings(ctx context.Context, tenantID string, settings *descope.SSOOIDCSettings, domains []string, ssoID string) error

	// Configure Cross-App Access (XAA / ID-JAG) trust settings for a single SSO configuration of a tenant.
	//
	// tenantID and settings are required.
	// settings holds the trusted issuers + grant configuration together with the config-level shared
	// group/role mapping. The shared mapping is shared across SAML / OIDC / SCIM / XAA for the sso_id.
	// ssoID (optional) - pass ssoID when using multi SSO to configure a specific SSO configuration.
	ConfigureXAASettings(ctx context.Context, tenantID string, settings *descope.SSOXAASettings, ssoID string) error

	// Load the Cross-App Access (XAA / ID-JAG) trust settings for a single SSO configuration of a tenant.
	//
	// tenantID is required.
	// ssoID (optional) - pass ssoID when using multi SSO to load a specific SSO configuration.
	LoadXAASettings(ctx context.Context, tenantID string, ssoID string) (*descope.SSOXAASettingsResponse, error)

	// Load the Cross-App Access (XAA / ID-JAG) trust settings for every SSO configuration of a tenant.
	//
	// tenantID is required.
	LoadAllXAASettings(ctx context.Context, tenantID string) ([]*descope.SSOXAASettingsResponse, error)

	// Delete the Cross-App Access (XAA / ID-JAG) trust settings of a single SSO configuration of a tenant.
	//
	// tenantID is required.
	// ssoID (optional) - pass ssoID when using multi SSO to delete a specific SSO configuration.
	DeleteXAASettings(ctx context.Context, tenantID string, ssoID string) error

	// Create new SSO configuration (aka multi SSO)
	// tenantID is required.
	// ssoID (optional) - the desired SSO configuration id - if not provided, default sso ID id will be generated
	// displayName - the desired SSO configuration display name
	NewSettings(ctx context.Context, tenantID string, ssoID string, displayName string) (*descope.SSOTenantSettingsResponse, error)

	// tenantID is required.
	// ssoID (optional) - you can pass ssoID in case using multi SSO and you want to delete specific SSO configuration
	DeleteSettings(ctx context.Context, tenantID string, ssoID string) error

	// Set the authentication type of a single SSO configuration, leaving its stored SAML/OIDC
	// settings, mappings and domains untouched.
	//
	// tenantID and authType are required.
	//
	// authType - descope.SSOAuthTypeNone disables the configuration without deleting it,
	// descope.SSOAuthTypeSaml / descope.SSOAuthTypeOidc enable it on that protocol with its stored
	// settings, so re-enabling needs no payload.
	// ssoID (optional) - pass ssoID when using multi SSO to change a specific SSO configuration.
	ConfigureAuthType(ctx context.Context, tenantID string, authType descope.SSOAuthType, ssoID string) error

	// *** Deprecated ***

	//* Deprecated (use LoadSettings() instead) *//
	// Get SAML SSO setting for a tenant.
	//
	// tenantID is required.
	GetSettings(ctx context.Context, tenantID string) (*descope.SSOSettingsResponse, error)

	//* Deprecated (use ConfigureSAMLSettings() instead) *//
	// Configure SSO settings for a tenant manually.
	//
	// tenantID, idpURL, idpCert, entityID, are required. The idpURL is the URL for the identity provider and idpCert
	// is the certificated provided by the identity provider.
	//
	// redirectURL is optional, however if not given it has to be set when starting an SSO authentication via the request.
	// domains is optional, it is used to map users to this tenant when authenticating via SSO.
	//
	// Both optional values will override whatever is currently set even if left empty.
	ConfigureSettings(ctx context.Context, tenantID, idpURL, idpCert, entityID, redirectURL string, domains []string) error

	//* Deprecated (use ConfigureSAMLSettingsByMetadata() instead) *//
	// Configure SSO settings for a tenant by fetching them from an IDP metadata URL.
	//
	// redirectURL is optional, however if not given it has to be set when starting an SSO authentication via the request.
	// domains is optional, it is used to map users to this tenant when authenticating via SSO.
	//
	// Both optional values will override whatever is currently set even if left empty.
	ConfigureMetadata(ctx context.Context, tenantID, idpMetadataURL, redirectURL string, domains []string) error

	//* Deprecated (use ConfigureSAMLSettings() or ConfigureSAMLSettingsByMetadata() instead) *//
	// Configure SSO IDP mapping including groups to the Descope roles and user attributes.
	ConfigureMapping(ctx context.Context, tenantID string, roleMappings []*descope.RoleMapping, attributeMapping *descope.AttributeMapping) error

	// Recalculate SSO group to role mappings for all users in a tenant.
	//
	// This method triggers a recalculation of user roles based on the current SSO group mappings.
	// It will update the roles for all users in the tenant who have SSO group mappings.
	//
	// tenantID is required.
	// ssoID is optional - specify to recalculate mappings for a specific SSO configuration.
	RecalculateSSOMappings(ctx context.Context, tenantID string, ssoID string) error
}

// Provides functions for managing password policy for a project or a tenant.
type PasswordManagement interface {
	// Get password settings for a project or tenant.
	GetSettings(ctx context.Context, tenantID string) (*descope.PasswordSettings, error)

	// Configure Password settings for a project or a tenant manually.
	// Tenant ID can be left empty to apply changes to project password policy.
	// All other arguments are required and will override whatever is currently set even if left default.
	ConfigureSettings(ctx context.Context, tenantID string, settings *descope.PasswordSettings) error
}

// Provide functions for manipulating valid JWT
type JWT interface {
	// Update a valid JWT with the custom claims provided
	// Also the expiration of the jwt can be set by providing a duration in seconds
	// providing 0, will leave the expiration as is
	// The new JWT will be returned
	UpdateJWTWithCustomClaims(ctx context.Context, jwt string, customClaims map[string]any, refreshDuration int32) (string, error)

	// Impersonate another user
	// The impersonator user must have `impersonation` permission in order for this request to work
	// The response would be a refresh JWT of the impersonated user
	Impersonate(ctx context.Context, impersonatorID string, loginID string, validateConcent bool, customClaims map[string]any, tenantID string, refreshDuration int32) (string, error)
	// Impersonate another user via step-up
	// The impersonator user must have `impersonation` permission in order for this request to work
	// The response would be a session JWT of the impersonated user
	ImpersonateStepup(ctx context.Context, impersonatorID string, loginID string, validateConcent bool, customClaims map[string]any, tenantID string, refreshDuration int32) (string, error)
	// Stop impersonation
	// Provide an impersonation JWT, and get back a refresh JWT of the actor
	StopImpersonation(ctx context.Context, jwt string, customClaims map[string]any, tenantID string, refreshDuration int32) (string, error)

	// Generate a JWT for a user, simulating a signin request
	SignIn(ctx context.Context, loginID string, loginOptions *descope.MgmLoginOptions) (*descope.AuthenticationInfo, error)
	// Generate a JWT for a user, simulating a signup request
	SignUp(ctx context.Context, loginID string, user *descope.MgmtUserRequest, signUpOptions *descope.MgmSignUpOptions) (*descope.AuthenticationInfo, error)
	// Generate a JWT for a user, simulating a signup or in request
	SignUpOrIn(ctx context.Context, loginID string, user *descope.MgmtUserRequest, signUpOptions *descope.MgmSignUpOptions) (*descope.AuthenticationInfo, error)
	// Generate a JWT for a user, this user will be an anonymous user
	Anonymous(ctx context.Context, customClaims map[string]any, selectedTenant string, refreshDuration int32) (*descope.AnonymousAuthenticationInfo, error)
}

// Provides functions for managing permissions in a project.
type Permission interface {
	// Create a new permission.
	//
	// The name is required to uniquely identify a permission.
	//
	// The description parameter is an optional description to briefly explain
	// what this permission allows.
	Create(ctx context.Context, name, description string) error

	// CreateBatch creates multiple permissions in a single request.
	//
	// Each permission's Name is required to uniquely identify it.
	CreateBatch(ctx context.Context, permissions []*descope.Permission) error

	// Update an existing permission.
	//
	// The parameters follow the same convention as those for the Create function, with
	// the distinction where `name` identifies the permission and `newName` holds the updated
	// name value.
	//
	// IMPORTANT: All parameters will override whatever values are currently set
	// in the existing permission. Use carefully.
	Update(ctx context.Context, name, newName, description string) error

	// UpdateWithID updates an existing permission identified by its ID.
	//
	// IMPORTANT: All parameters will override whatever values are currently set
	// in the existing permission. Use carefully.
	UpdateWithID(ctx context.Context, id, newName, description string) error

	// UpdateBatch updates multiple permissions in a single request.
	//
	// Each item identifies the permission to update by Name or ID and holds
	// the updated values, following the same override semantics as Update.
	UpdateBatch(ctx context.Context, permissions []*descope.PermissionUpdateRequest) error

	// Delete an existing permission.
	//
	// IMPORTANT: This action is irreversible. Use carefully.
	Delete(ctx context.Context, name string) error

	// DeleteWithID deletes an existing permission identified by its ID.
	//
	// IMPORTANT: This action is irreversible. Use carefully.
	DeleteWithID(ctx context.Context, id string) error

	// DeleteBatch deletes multiple permissions by name and/or id in a single request.
	//
	// IMPORTANT: This action is irreversible. Use carefully.
	DeleteBatch(ctx context.Context, names []string, ids []string) error

	// Load all permissions.
	LoadAll(ctx context.Context) ([]*descope.Permission, error)
}

// Provides functions for managing roles in a project.
type Role interface {
	// Create a new role.
	//
	// The name is required to uniquely identify a role.
	//
	// The description parameter is an optional description to briefly explain
	// what this role allows.
	// The permissionNames parameter denotes which permissions are included in this role.
	// tenantID is an optional field to tie this role to a specific tenant
	Create(ctx context.Context, name, description string, permissionNames []string, tenantID string, defaultRole bool, private bool) error

	// CreateBatch creates multiple roles in a single request and returns the created roles.
	CreateBatch(ctx context.Context, roles []*descope.Role) ([]*descope.Role, error)

	// Update an existing role.
	//
	// The parameters follow the same convention as those for the Create function, with
	// the distinction where `name` identifies the role and `newName` holds the updated
	// name value.
	//
	// IMPORTANT: All parameters will override whatever values are currently set
	// in the existing role. Use carefully.
	Update(ctx context.Context, name, tenantID, newName, description string, permissionNames []string, defaultRole bool, private bool) error

	// UpdateWithID updates an existing role identified by its ID.
	//
	// IMPORTANT: All parameters will override whatever values are currently set
	// in the existing role. Use carefully.
	UpdateWithID(ctx context.Context, id, tenantID, newName, description string, permissionNames []string, defaultRole bool, private bool) error

	// UpdateBatch updates multiple roles in a single request and returns the updated roles.
	//
	// Each item identifies the role to update by Name or ID and holds the updated
	// values, following the same override semantics as Update.
	UpdateBatch(ctx context.Context, roles []*descope.RoleUpdateRequest) ([]*descope.Role, error)

	// Delete an existing role.
	//
	// IMPORTANT: This action is irreversible. Use carefully.
	Delete(ctx context.Context, name, tenantID string) error

	// DeleteWithID deletes an existing role identified by its ID.
	//
	// IMPORTANT: This action is irreversible. Use carefully.
	DeleteWithID(ctx context.Context, id, tenantID string) error

	// DeleteBatch deletes multiple roles by name and/or id in a single request.
	// tenantID is an optional field to scope the deletion to a specific tenant.
	//
	// IMPORTANT: This action is irreversible. Use carefully.
	DeleteBatch(ctx context.Context, roleNames []string, tenantID string, roleIDs []string) error

	// Load all roles.
	LoadAll(ctx context.Context) ([]*descope.Role, error)

	Search(ctx context.Context, options *descope.RoleSearchOptions) ([]*descope.Role, error)
}

// Provides functions for querying the groups of a project's tenant, and for managing its custom groups.
//
// A tenant has two kinds of groups: SSO groups, which come from the identity provider (SCIM
// provisioning or JIT at SSO login) and are read-only here, and custom groups, which are managed
// only through Descope and are never changed by the identity provider. The Load functions return
// both kinds; all the other functions work on custom groups only, and fail for an SSO group.
type Group interface {
	// Load all groups for a specific tenant id.
	LoadAllGroups(ctx context.Context, tenantID string) ([]*descope.Group, error)

	// Load all groups for a specific tenant id, scoped to a single SSO configuration.
	//
	// ssoID returns only groups that came from the given SSO configuration (the ssoId used at
	// SCIM provisioning or JIT login). Use the reserved id "default_ssoid" for the tenant's
	// default SSO configuration; an empty ssoID behaves like LoadAllGroups.
	LoadAllGroupsWithSSOID(ctx context.Context, tenantID, ssoID string) ([]*descope.Group, error)

	// Load all groups for the provided user IDs or login IDs.
	//
	// userIDs have a format of "U2J5ES9S8TkvCgOvcrkpzUgVTEBM" (example), which can be found on the user's JWT.
	// loginID is how the user identifies when logging in.
	LoadAllGroupsForMembers(ctx context.Context, tenantID string, userIDs, loginIDs []string) ([]*descope.Group, error)

	// Load all groups for the provided user IDs or login IDs, scoped to a single SSO
	// configuration (see LoadAllGroupsWithSSOID for the ssoID semantics).
	LoadAllGroupsForMembersWithSSOID(ctx context.Context, tenantID string, userIDs, loginIDs []string, ssoID string) ([]*descope.Group, error)

	// Load all members of the provided group id.
	LoadAllGroupMembers(ctx context.Context, tenantID, groupID string) ([]*descope.Group, error)

	// Load all members of the provided group id, returning the group only if it came from the
	// given SSO configuration (see LoadAllGroupsWithSSOID for the ssoID semantics).
	LoadAllGroupMembersWithSSOID(ctx context.Context, tenantID, groupID, ssoID string) ([]*descope.Group, error)

	// Create a new custom group in the given tenant.
	//
	// The groupRequest.Name is required, and must be unique among the custom groups of the tenant.
	// Every member of the group gets the roles in groupRequest.RoleNames in the group's tenant, for
	// as long as they are a member. The members are given by groupRequest.UserIDs and/or
	// groupRequest.LoginIDs, and must already be members of the tenant. A group is created with up
	// to 1,000 members: add the rest with AddMembers. No group is created if one of the roles or
	// members is not valid.
	//
	// Returns the created group, without its members.
	Create(ctx context.Context, tenantID string, groupRequest *descope.GroupRequest) (*descope.Group, error)

	// Update an existing custom group.
	//
	// IMPORTANT: The name, description, role names and FGA relations in groupRequest override
	// whatever values are currently set in the existing group, so pass the current values to keep
	// them. Use carefully.
	//
	// Update does not change the members of the group, and fails if groupRequest.UserIDs or
	// groupRequest.LoginIDs are set: use AddMembers and RemoveMembers instead.
	//
	// Returns the updated group, without its members.
	Update(ctx context.Context, tenantID, groupID string, groupRequest *descope.GroupRequest) (*descope.Group, error)

	// Delete an existing custom group, with its members and its role and FGA mappings. The members
	// lose the roles they only had through the group.
	//
	// IMPORTANT: This action is irreversible. Use carefully.
	Delete(ctx context.Context, tenantID, groupID string) error

	// Add members to an existing custom group, by their user IDs and/or login IDs.
	//
	// Every member must already be a member of the tenant. Adding a user that is already a member
	// of the group is not an error. A single call takes up to 1,000 members, so fill a bigger
	// group with several calls.
	//
	// Returns the updated group, without its members.
	AddMembers(ctx context.Context, tenantID, groupID string, userIDs, loginIDs []string) (*descope.Group, error)

	// Remove members from an existing custom group, by their user IDs and/or login IDs.
	//
	// Removing a user that is not a member of the group is not an error.
	//
	// Returns the updated group, without its members.
	RemoveMembers(ctx context.Context, tenantID, groupID string, userIDs, loginIDs []string) (*descope.Group, error)

	// Add roles to the ones that the members of an existing custom group get, by their names.
	//
	// Adding a role that the group already has is not an error.
	//
	// Returns the updated group, without its members.
	AddRoles(ctx context.Context, tenantID, groupID string, roleNames []string) (*descope.Group, error)

	// Remove roles from the ones that the members of an existing custom group get, by their names.
	//
	// Removing a role that the group does not have is not an error.
	//
	// Returns the updated group, without its members.
	RemoveRoles(ctx context.Context, tenantID, groupID string, roleNames []string) (*descope.Group, error)

	// Import custom groups, up to 100 in a single call, each with up to 1,000 members.
	//
	// A group whose name does not exist yet among the custom groups of its tenant is created.
	// Otherwise the existing group is updated additively: its description is replaced if a
	// non-empty one is given, the roles and members are added, and nothing is removed. So running
	// the same import again does not create duplicates.
	//
	// Returns a result for each of the given groups, in the same order. A group that could not be
	// imported has a non-empty Failure in its result, and does not fail the other groups.
	ImportGroups(ctx context.Context, groups []*descope.GroupImportRequest) ([]*descope.GroupImportResult, error)
}

// Provides functions for flow and theme management including export and import by ID.
type Flow interface {
	// Run a management flow by its flow ID.
	//
	// The flowID parameter specifies the ID of the management flow to run.
	// The options parameter allows passing input data and preview mode for the flow.
	// Returns the result of the flow execution as a map or an error if the operation fails.
	RunManagementFlow(ctx context.Context, flowID string, options *descope.MgmtFlowOptions) (map[string]any, error)

	// Run a management flow asynchronously by its flow ID.
	//
	// Similar to RunManagementFlow, but intended for asynchronous execution.
	// Instead of returning the result immediately, it returns an execution ID that can be used to
	// retrieve the result later using GetManagementFlowAsyncResult.
	RunManagementFlowAsync(ctx context.Context, flowID string, options *descope.MgmtFlowOptions) (string, error)

	// Get the result of an asynchronous management flow execution by its execution ID.
	//
	// The executionID parameter is the result of a previous RunManagementFlowAsync call.
	// Returns the result of the flow execution, same as the synchronous version, as a map or an error if the operation fails
	GetManagementFlowAsyncResult(ctx context.Context, executionID string) (map[string]any, error)

	// Returns metadata of all project flows
	ListFlows(ctx context.Context) (*descope.FlowList, error)

	// Delete flows by flow ids.
	//
	// IMPORTANT: This action is irreversible. Use carefully.
	DeleteFlows(ctx context.Context, flowIDs []string) error

	// Export a flow and its screens by the flow id.
	ExportFlow(ctx context.Context, flowID string) (map[string]any, error)

	// Import a flow and its screens as a given flow id. This will override the existing flow.
	//
	// The value of the flowID parameter will override whatever is set in the flow data.
	//
	// IMPORTANT: This action is irreversible. Use carefully.
	ImportFlow(ctx context.Context, flowID string, flow map[string]any) error

	// Export the project theme.
	ExportTheme(ctx context.Context) (map[string]any, error)

	// Import a given theme. This will override the existing project theme.
	// Returns the new theme after a successful import or an error on failure.
	//
	// IMPORTANT: This action is irreversible. Use carefully.
	ImportTheme(ctx context.Context, theme map[string]any) error
}

// Provides functions for exporting and importing project settings, flows, styles, etc.
type Project interface {
	// Lists all projects for a company.
	//
	// IMPORTANT: Requires a company management key that's not limited to specific projects.
	ListProjects(ctx context.Context) ([]*descope.Project, error)

	// Clone the current project, including its settings and configurations.
	// - This action is supported only with a pro license or above.
	// - Users, tenants and access keys are not cloned.
	// Returns The new project details (name, id, environment and tags).
	Clone(ctx context.Context, name string, environment descope.ProjectEnvironment, tags []string) (*descope.CloneProjectResponse, error)

	// Update the current project name.
	UpdateName(ctx context.Context, name string) error

	// Update the current project tags.
	UpdateTags(ctx context.Context, tags []string) error

	// Delete the current project.
	Delete(ctx context.Context) error

	// Rotates the project signing key. A nil request rotates with the default RS256 algorithm.
	RotateSignKey(ctx context.Context, req *descope.RotateSignKeyRequest) (*descope.SignKey, error)

	// Creates an additional signing key with the given algorithm (RS384, ES384, ES256 or ML-DSA-44).
	CreateAdditionalSignKey(ctx context.Context, algorithm string) (*descope.SignKey, error)

	// Revokes the signing key with the given key ID.
	RevokeSignKey(ctx context.Context, keyID string) error

	// Lists the unrevoked project signing keys, newest first.
	ListSignKeys(ctx context.Context) ([]*descope.SignKey, error)

	// Exports a snapshot of all the settings and configurations for a project and returns
	// the raw JSON files response as a map.
	//
	// Note: The values for secrets such as tokens and keys are left blank in the snapshot.
	// When a snapshot is imported into a project, the secrets for entities that already
	// exist such as connectors or OAuth providers are preserved if the matching values
	// in the snapshot are left blank. See below for more details.
	//
	// This API is meant to be used via the 'descopecli' command line tool that can be
	// found at https://github.com/descope/descopecli
	ExportSnapshot(ctx context.Context, req *descope.ExportSnapshotRequest) (*descope.ExportSnapshotResponse, error)

	// Imports a snapshot of all settings and configurations into a project, overriding any
	// current configuration.
	//
	// The input is expected to be a request with a raw JSON map of files in the same format
	// as the one returned by calls to ExportSnapshot.
	//
	// Note: The values for secrets such as tokens and keys are left blank in exported
	// snapshots. When a snapshot is imported into a project, the secrets for entities that
	// already exist such as connectors or OAuth providers are preserved if the matching values
	// in the snapshot are left blank. However, new entities that need to be created during
	// the import operation must any required secrets provided in the request, otherwise the
	// import operation will fail. The ValidateImport method can be used to get a human and
	// machine readable JSON of missing secrets that be passed to the ImportSnapshot call.
	//
	// This API is meant to be used via the 'descopecli' command line tool that can be
	// found at https://github.com/descope/descopecli
	ImportSnapshot(ctx context.Context, req *descope.ImportSnapshotRequest) error

	// Starts importing a snapshot like ImportSnapshot without waiting for it to finish, and
	// returns an import ID to pass to GetImportSnapshotProcess.
	//
	// Only one import runs per project at a time, so starting another one while an import is
	// running fails with a conflict. To retry a failed import, send the full snapshot again.
	ImportSnapshotAsync(ctx context.Context, req *descope.ImportSnapshotRequest) (*descope.ImportSnapshotAsyncResponse, error)

	// Returns the status of an import started with ImportSnapshotAsync and each step that
	// started. Only the caller that started the import can read its status. Once the status
	// is completed or failed it can be read only once.
	GetImportSnapshotProcess(ctx context.Context, importID string) (*descope.ImportSnapshotProcess, error)

	// Validates a snapshot by performing an import dry run and reporting any validation
	// failures or missing data. This should be called right before ImportSnapshot to
	// minimize the risk of the import failing.
	//
	// The response will have `Ok: true` if the validation passes. Otherwise, a list of
	// failures will be provided in the `Failures` field, and any missing secrets will
	// be listed along with details about which entity requires them.
	//
	// Validation can be retried by setting the required cleartext secret values in the
	// `Value` field of each missing secret and setting this object as the `InputSecrets`
	// field of the validate request. The same `inputSecrets` object should then be
	// provided to the `ImportSnapshot` call afterwards so it doesn't fail as well.
	//
	// This API is meant to be used via the 'descopecli' command line tool that can be
	// found at https://github.com/descope/descopecli
	ValidateSnapshot(ctx context.Context, req *descope.ValidateSnapshotRequest) (*descope.ValidateSnapshotResponse, error)
}

// Provides search project audit trail
type Audit interface {
	Search(ctx context.Context, options *descope.AuditSearchOptions) ([]*descope.AuditRecord, error) // Deprecated: replaced by Audit.SearchAll
	SearchAll(ctx context.Context, options *descope.AuditSearchOptions) ([]*descope.AuditRecord, int, error)
	CreateEvent(ctx context.Context, options *descope.AuditCreateOptions) error
	CreateAuditWebhook(ctx context.Context, options *descope.AuditWebhook) error
}

type Analytics interface {
	Search(ctx context.Context, options *descope.AnalyticsSearchOptions) ([]*descope.AnalyticRecord, error)
}

// Provides authorization ReBAC capabilities
type Authz interface {
	// SaveSchema creating or updating it.
	// In case of update, will update only given namespaces and will not delete namespaces unless upgrade flag is true.
	// Schema name can be used for projects to track versioning.
	SaveSchema(ctx context.Context, schema *descope.AuthzSchema, upgrade bool) error

	// DeleteSchema for the project which will also delete all relations.
	DeleteSchema(ctx context.Context) error

	// LoadSchema for the project.
	LoadSchema(ctx context.Context) (*descope.AuthzSchema, error)

	// SaveNamespace creating or updating the given namespace
	// Will not delete relation definitions not mentioned in the namespace.
	// oldName is used if we are changing the namespace name
	// schemaName is optional and can be used to track the current schema version.
	SaveNamespace(ctx context.Context, namespace *descope.AuthzNamespace, oldName, schemaName string) error

	// DeleteNamespace will also delete the relevant relations.
	// schemaName is optional and used to track the current schema version.
	DeleteNamespace(ctx context.Context, name, schemaName string) error

	// SaveRelationDefinition creating or updating the given relation definition.
	// Provide oldName if we are changing the relation definition name, what was the old name we are updating.
	// schemaName is optional and can be used to track the current schema version.
	SaveRelationDefinition(ctx context.Context, relationDefinition *descope.AuthzRelationDefinition, namespace, oldName, schemaName string) error

	// DeleteRelationDefinition will also delete the relevant relations.
	// schemaName is optional and can be used to track the current schema version.
	DeleteRelationDefinition(ctx context.Context, name, namespace, schemaName string) error

	// CreateRelations based on the existing schema
	CreateRelations(ctx context.Context, relations []*descope.AuthzRelation) error

	// DeleteRelations based on the existing schema
	DeleteRelations(ctx context.Context, relations []*descope.AuthzRelation) error

	// DeleteRelationsForResources will delete all relations to the given resources
	DeleteRelationsForResources(ctx context.Context, resources []string) error

	// HasRelations check queries given relations to see if they exist returning true if they do
	HasRelations(ctx context.Context, relationQueries []*descope.AuthzRelationQuery) ([]*descope.AuthzRelationQuery, error)

	// WhoCanAccess the given resource returns the list of targets with the given relation definition
	WhoCanAccess(ctx context.Context, resource, relationDefinition, namespace string) ([]string, error)

	// WhoCanAccessWithContext is like WhoCanAccess but threads an ABAC context
	WhoCanAccessWithContext(ctx context.Context, resource, relationDefinition, namespace string, extraContext map[string]any) ([]string, error)

	// ResourceRelations returns the list of all defined relations (not recursive) on the given resource, including target sets relations
	ResourceRelations(ctx context.Context, resource string) ([]*descope.AuthzRelation, error)

	// TargetRelations returns the list of all defined relations (not recursive) for the given targets, excluding target sets relations
	TargetsRelations(ctx context.Context, targets []string) ([]*descope.AuthzRelation, error)

	// ResourceRelations returns the list of all defined relations (not recursive) on the given resource, with an option to include target set relations or not
	ResourceRelationsWithTargetSetsFilter(ctx context.Context, resource string, includeTargetSetRelations bool) ([]*descope.AuthzRelation, error)

	// TargetRelations returns the list of all defined relations (not recursive) for the given targets, with an option to include target set relations or not
	TargetsRelationsWithTargetSetsFilter(ctx context.Context, targets []string, includeTargetSetRelations bool) ([]*descope.AuthzRelation, error)

	// WhatCanTargetAccess returns the list of all relations for the given target including derived relations from the schema tree.
	WhatCanTargetAccess(ctx context.Context, target string) ([]*descope.AuthzRelation, error)

	// WhatCanTargetAccessWithContext is like WhatCanTargetAccess but threads an ABAC context
	WhatCanTargetAccessWithContext(ctx context.Context, target string, extraContext map[string]any) ([]*descope.AuthzRelation, error)

	// WhatCanTargetAccessWithRelation returns the list of all resources that the target has the given relation to including all derived relations
	WhatCanTargetAccessWithRelation(ctx context.Context, target, relationDefinition, namespace string) ([]*descope.AuthzRelation, error)

	// GetModified list of targets and resources changed since the given date
	// Should be used to invalidate local caches
	GetModified(ctx context.Context, since time.Time) (*descope.AuthzModified, error)
}

type FGA interface {
	// SaveSchema creates a new schema for the project.
	SaveSchema(ctx context.Context, schema *descope.FGASchema) error

	// LoadSchema loads the schema for the project.
	LoadSchema(ctx context.Context) (*descope.FGASchema, error)

	// DryRunSchema validates a schema without saving it and returns what would be deleted from the current schema.
	DryRunSchema(ctx context.Context, schema *descope.FGASchema) (*descope.FGASchemaDryRunResponse, error)

	// CreateRelation creates new relations for the project.
	CreateRelations(ctx context.Context, relations []*descope.FGARelation) error

	// DeleteRelations deletes relations for the project.
	DeleteRelations(ctx context.Context, relations []*descope.FGARelation) error

	// Check checks if the given relations are satisfied. Conditions in the schema are evaluated
	// against any attributes the backend already has on hand.
	Check(ctx context.Context, relations []*descope.FGARelation) ([]*descope.FGACheck, error)

	// CheckWithContext is like Check but additionally threads a caller-supplied context map to CEL
	// conditions defined in the schema. Keys become available as context variables during evaluation
	// (merged on top of any attributes the backend already has); values must be JSON-marshalable.
	// Pass a nil or empty map if you do not need to supply any extra context.
	CheckWithContext(ctx context.Context, relations []*descope.FGARelation, extraContext map[string]any) ([]*descope.FGACheck, error)

	// SetListConditions toggles whether Check requests per-condition evaluation results (the deciding-path
	// condition IDs and schema version). Off by default; only an edge cache that builds condition
	// certificates needs it — normal callers should leave it disabled.
	SetListConditions(listConditions bool)

	// LoadMappableSchema loads the mappable schema for the project (only listing the RDs for a Namespace), along with a list of mappable resources.
	LoadMappableSchema(ctx context.Context, tenantID string, options *descope.FGAMappableResourcesOptions) (*descope.FGAMappableSchema, error)

	// SearchMappableResources searches for mappable resources based on the given queries.
	SearchMappableResources(ctx context.Context, tenantID string, resourcesQueries []*descope.FGAMappableResourcesQuery, options *descope.FGAMappableResourcesOptions) ([]*descope.FGAMappableResources, error)

	// SaveResourcesDetails saves details for resources
	SaveResourcesDetails(ctx context.Context, resourcesDetails []*descope.ResourceDetails) error

	// LoadResourcesDetails loads details for given resource identifiers
	LoadResourcesDetails(ctx context.Context, resourceIdentifiers []*descope.ResourceIdentifier) ([]*descope.ResourceDetails, error)
}

// Provides functions for managing third party applications in a project.
type ThirdPartyApplication interface {
	// Create a new third party application with the given name.
	//
	// ThirdPartyApplicationRequest fields:
	// Name: The third party application's name.
	// Description: Optional third party application description.
	// Logo: Optional third party application logo.
	// LoginPageURL: The URL where login page is hosted.
	// ApprovedCallbackUrls: List of approved callback URLs.
	// PermissionsScopes: List of permissions scopes.
	// ScopeClaimMapping: List of scope→claim mapping entries.
	// JWTBearerSettings: Optional JWT Bearer settings which used to validate external token.
	// ClientType: Optional client authentication model, "confidential" or "public". If empty on create, the
	// account's default applies; the created app's ClientType shows which.
	// ForceDpop: Optional, requires a DPoP proof at the token endpoint. Needs a ClientType.
	// Agentic: Optional, makes the application a client in the Agentic Identity Hub.
	// CreatedBy: Optional project user (user ID or login ID) who owns the application; the application stores
	// that user's display name. Defaults to the caller.
	//
	// The argument appRequest.Name must be unique per project.
	CreateApplication(ctx context.Context, appRequest *descope.ThirdPartyApplicationRequest) (id string, secret string, err error)

	// Update an existing third party application.
	//
	// IMPORTANT: All parameters are required and will override whatever value is currently
	// set in the existing sso application. Use carefully. The exceptions are Agentic and CreatedBy:
	// left unset they keep the stored value; use PatchApplication to turn Agentic off or clear CreatedBy.
	UpdateApplication(ctx context.Context, appRequest *descope.ThirdPartyApplicationRequest) error

	// Patch an existing third party application.
	//
	// ID is required to identify the application to be patched. Every other field is
	// optional: only the fields that are set are sent, and any field left nil keeps
	// its current value on the application.
	PatchApplication(ctx context.Context, appRequest *descope.PatchThirdPartyApplicationRequest) error

	// Delete an existing third party application.
	//
	// IMPORTANT: This action is irreversible. Use carefully.
	DeleteApplication(ctx context.Context, id string) error

	// DeleteApplicationBatch deletes multiple third party applications by id in a single request.
	//
	// IMPORTANT: This action is irreversible. Use carefully.
	DeleteApplicationBatch(ctx context.Context, ids []string) error

	// Load a third party application by id.
	LoadApplication(ctx context.Context, id string) (*descope.ThirdPartyApplication, error)

	// Get a third party application by the application id.
	GetApplicationSecret(ctx context.Context, id string) (string, error)

	// Add a new client secret to a third party (inbound) application.
	// name is a human-readable UI label used to identify the secret; the returned cleartext is the
	// actual authentication credential and is only exposed here, so store it securely.
	// expireTime is the secret's expiration as epoch seconds; 0 means the secret never expires.
	// Returns the new secret's metadata together with its cleartext value.
	AddApplicationSecret(ctx context.Context, id string, name string, expireTime int32) (meta *descope.ClientSecretMeta, cleartext string, err error)

	// Reveal the cleartext value of a third party application client secret, selecting it by its UI label name.
	// When secretName is empty the backend returns the application's single secret, or errors if more
	// than one secret exists.
	RevealApplicationSecret(ctx context.Context, id string, secretName string) (string, error)

	// Revoke a client secret of a third party application, selecting it by its UI label name.
	// Returns the metadata of the application's remaining secrets.
	RevokeApplicationSecret(ctx context.Context, id string, name string) (secrets []*descope.ClientSecretMeta, err error)

	// Rotate the application secret for a third party application by the application id.
	RotateApplicationSecret(ctx context.Context, id string) (string, error)

	// Load all project third party applications.
	LoadAllApplications(ctx context.Context, options *descope.ThirdPartyApplicationSearchOptions) ([]*descope.ThirdPartyApplication, int, error)

	// Create a user consent for a third party application, e.g. to migrate consents a user
	// already granted in another system so they are not asked to consent again.
	// The request's AppID and UserID are required. The scopes are merged into the user's
	// existing consent for the same application and tenant, if one exists.
	// Consents of agentic applications cannot be created.
	// Returns the resulting consent.
	CreateConsent(ctx context.Context, request *descope.ThirdPartyApplicationConsentCreateRequest) (*descope.ThirdPartyApplicationConsent, error)

	// Delete a consent for a third party application.
	// (Note: this will not delete tenant level consents)
	DeleteConsents(ctx context.Context, options *descope.ThirdPartyApplicationConsentDeleteOptions) error

	// Delete a tenant level consent for a third party application.
	DeleteTenantConsents(ctx context.Context, options *descope.ThirdPartyApplicationTenantConsentDeleteOptions) error

	// Search consents for a third party application.
	SearchConsents(ctx context.Context, options *descope.ThirdPartyApplicationConsentSearchOptions) ([]*descope.ThirdPartyApplicationConsent, int, error)
}

// Provides functions for managing outbound applications in a project.
type OutboundApplication interface {
	// Create a new outbound application with the given name.
	CreateApplication(ctx context.Context, appRequest *descope.CreateOutboundAppRequest) (app *descope.OutboundApp, err error)

	// Update an existing outbound application.
	//
	// IMPORTANT: All parameters are required and will override whatever value is currently
	// set in the existing sso application. Use carefully.
	// leave clientSecret as nil if you don't want to update the client secret
	UpdateApplication(ctx context.Context, appRequest *descope.OutboundApp, clientSecret *string) (app *descope.OutboundApp, err error)

	// Delete an existing outbound application.
	//
	// IMPORTANT: This action is irreversible. Use carefully.
	DeleteApplication(ctx context.Context, id string) error

	// Load an outbound application by id.
	LoadApplication(ctx context.Context, id string) (*descope.OutboundApp, error)

	// Load all project outbound applications.
	LoadAllApplications(ctx context.Context) ([]*descope.OutboundApp, error)

	// Fetch an outbound application user token with the specified scopes.
	// The token can be used to access external resources on behalf of the user.
	FetchUserToken(ctx context.Context, request *descope.FetchOutboundAppUserTokenRequest) (*descope.OutboundAppUserToken, error)

	// Fetch the last created outbound application user token (ignores scopes).
	// The token can be used to access external resources on behalf of the user.
	FetchLatestUserToken(ctx context.Context, request *descope.FetchOutboundAppUserTokenRequest) (*descope.OutboundAppUserToken, error)

	// Fetch an outbound application tenant token with the specified scopes.
	// The token can be used to access external resources on behalf of the tenant.
	FetchTenantToken(ctx context.Context, request *descope.FetchOutboundAppTenantTokenRequest) (*descope.OutboundAppUserToken, error)

	// Fetch the last created outbound application tenant token (ignores scopes).
	// The token can be used to access external resources on behalf of the tenant.
	FetchLatestTenantToken(ctx context.Context, request *descope.FetchOutboundAppTenantTokenRequest) (*descope.OutboundAppUserToken, error)

	// List the IDs of the outbound applications the given user currently holds a valid token for.
	// An optional tenantID scopes the lookup to tokens associated with that tenant.
	ListAppsWithUserToken(ctx context.Context, userID, tenantID string) ([]string, error)

	// Upload (set) a static API key for a user on an apikey-type outbound application.
	UploadUserAPIKey(ctx context.Context, request *descope.UploadOutboundAppUserAPIKeyRequest) error

	// Upload (set) a static API key for a tenant on an apikey-type outbound application.
	UploadTenantAPIKey(ctx context.Context, request *descope.UploadOutboundAppTenantAPIKeyRequest) error

	// Upload (migrate) an existing OAuth token for a user on an oauth-type outbound application.
	// Used to import tokens managed outside of Descope without requiring the user to re-run the OAuth flow.
	UploadUserToken(ctx context.Context, request *descope.UploadOutboundAppUserTokenRequest) error

	// Upload (migrate) an existing OAuth token for a tenant on an oauth-type outbound application.
	UploadTenantToken(ctx context.Context, request *descope.UploadOutboundAppTenantTokenRequest) error

	// Batch upload (migrate) existing OAuth tokens for users. All-or-nothing: if any item fails
	// per-item validation, the returned failures are populated and no tokens are committed.
	BatchUploadUserTokens(ctx context.Context, tokens []*descope.OutboundAppUserTokenToUpload) (*descope.BatchUploadOutboundAppTokensResponse, error)

	// Batch upload (migrate) existing OAuth tokens for tenants. All-or-nothing: if any item fails
	// per-item validation, the returned failures are populated and no tokens are committed.
	BatchUploadTenantTokens(ctx context.Context, tokens []*descope.OutboundAppTenantTokenToUpload) (*descope.BatchUploadOutboundAppTokensResponse, error)

	// Delete outbound application user tokens by appID or userID.
	// At least one of appID or userID must be provided.
	DeleteUserTokens(ctx context.Context, appID, userID string) error

	// Delete an outbound application token by its ID.
	DeleteTokenByID(ctx context.Context, id string) error
}

// Provides functions for managing engines in a project.
type Engine interface {
	// Create a new engine with the given name. The returned engine includes its generated
	// ID and secret. The secret is only returned here (and on RotateSecret) — store it
	// securely, as it cannot be retrieved again afterwards.
	Create(ctx context.Context, name string) (*descope.Engine, error)

	// Update an existing engine's name. Returns the updated engine (secret not included).
	Update(ctx context.Context, id, name string) (*descope.Engine, error)

	// Delete an engine by ID.
	Delete(ctx context.Context, id string) error

	// Load an engine by ID. The returned engine's secret is always empty.
	Load(ctx context.Context, id string) (*descope.Engine, error)

	// Load all engines for the project. The returned engines' secrets are always empty.
	LoadAll(ctx context.Context) ([]*descope.Engine, error)

	// RotateSecret generates a new secret for the engine, invalidating the previous one,
	// and returns the new secret in cleartext. Store it securely — it cannot be retrieved again.
	RotateSecret(ctx context.Context, id string) (string, error)
}

// Provides functions for managing management keys in a project.
type ManagementKey interface {
	// Create a new management key.
	//
	// The name parameter is required and shown on the Descope console.
	// The description parameter is an optional description.
	// The expiresIn parameter specifies the expiration time in seconds (0 for no expiration).
	// The permittedIPs parameter is an optional list of IP addresses or CIDR ranges that are allowed to use this key.
	// The reBac parameter specifies the role-based access control configuration for the key.
	//
	// The key object is returned along with its token and an optional error.
	Create(ctx context.Context, name, description string, expiresIn uint64, permittedIPs []string, reBac *descope.MgmtKeyReBac) (*descope.MgmtKey, string, error)

	// Update an existing management key.
	//
	// The id parameter is used to identify the management key.
	//
	// The reBac parameter is optional. When nil, the key keeps its current roles. When
	// non-nil, it replaces the key's roles without rotating the key's secret.
	//
	// IMPORTANT: All other parameters will override whatever values are currently set
	// in the existing management key. Use carefully.
	Update(ctx context.Context, id, name, description string, permittedIPs []string, status descope.MgmtKeyStatus, reBac *descope.MgmtKeyReBac) (*descope.MgmtKey, error)

	// Get a management key by ID.
	Get(ctx context.Context, id string) (*descope.MgmtKey, error)

	// Delete an existing management key. Returns number of keys deleted.
	//
	// IMPORTANT: This action is irreversible. Use carefully.
	Delete(ctx context.Context, ids []string) (int, error)

	// Search for management keys.
	Search(ctx context.Context, options *descope.MgmtKeySearchOptions) ([]*descope.MgmtKey, error)
}

type Descoper interface {
	// Create a new Descoper.
	//
	// The descopers parameter takes a list of DescoperCreate's.
	// Note that tags are referred to by name, without the company ID prefix.
	//
	// The newly-created descopers are returned along with the total.
	Create(ctx context.Context, descopers []*descope.DescoperCreate) ([]*descope.Descoper, int, error)

	// Update an existing Descoper's RBAC and/or Attributes.
	//
	// IMPORTANT: All parameter *fields*, if set, will override whatever values are currently set
	// in the existing descoper. Use carefully.
	Update(ctx context.Context, id string, attributes *descope.DescoperAttributes, rbac *descope.DescoperRBAC) (*descope.Descoper, error)

	// Get a Descoper by ID.
	Get(ctx context.Context, id string) (*descope.Descoper, error)

	// Delete an existing Descoper.
	//
	// IMPORTANT: This action is irreversible. Use carefully.
	Delete(ctx context.Context, id string) error

	// List all descopers
	List(ctx context.Context, options *descope.DescoperLoadOptions) ([]*descope.Descoper, int, error)
}

// Provides functions for managing lists in a project.
type List interface {
	// Create a new list with the given name and type.
	//
	// ListRequest fields:
	// Name: The list's name (required).
	// Description: Optional list description.
	// Type: The list type - one of "texts", "ips", or "json" (required).
	// Data: The list data - format depends on type:
	//   - For "texts" and "ips": array of strings
	//   - For "json": map[string]any
	//
	// The name must be unique per project.
	Create(ctx context.Context, request *descope.ListRequest) (*descope.List, error)

	// Update an existing list.
	//
	// IMPORTANT: All parameters are required and will override whatever value is currently
	// set in the existing list. Use carefully.
	Update(ctx context.Context, id string, request *descope.ListRequest) (*descope.List, error)

	// Delete an existing list.
	//
	// IMPORTANT: This action is irreversible. Use carefully.
	Delete(ctx context.Context, id string) error

	// Load a list by ID.
	Load(ctx context.Context, id string) (*descope.List, error)

	// Load a list by name.
	LoadByName(ctx context.Context, name string) (*descope.List, error)

	// Load all lists in the project.
	LoadAll(ctx context.Context) ([]*descope.List, error)

	// Import multiple lists into the project.
	//
	// This will create or update lists based on their ID.
	Import(ctx context.Context, lists []*descope.List) error

	// Add IP addresses to an IP list.
	//
	// The list must be of type "ips". Duplicate IPs are automatically ignored.
	// The order of existing IPs is preserved and new IPs are appended.
	AddIPs(ctx context.Context, id string, ips []string) error

	// Remove IP addresses from an IP list.
	//
	// The list must be of type "ips". Non-existent IPs are silently ignored.
	RemoveIPs(ctx context.Context, id string, ips []string) error

	// Check if an IP address exists in an IP list.
	//
	// The list must be of type "ips".
	// Returns true if the IP exists in the list, false otherwise.
	CheckIP(ctx context.Context, id string, ip string) (bool, error)

	// Add text items to a text list.
	//
	// The list must be of type "texts". Duplicate texts are automatically ignored.
	// The order of existing texts is preserved and new texts are appended.
	AddTexts(ctx context.Context, id string, texts []string) error

	// Remove text items from a text list.
	//
	// The list must be of type "texts". Non-existent texts are silently ignored.
	RemoveTexts(ctx context.Context, id string, texts []string) error

	// Check if a text exists in a text list.
	//
	// The list must be of type "texts".
	// Returns true if the text exists in the list, false otherwise.
	CheckText(ctx context.Context, id string, text string) (bool, error)

	// Check if texts exist in a text list.
	//
	// The list must be of type "texts". Up to 100 texts can be checked in a single call.
	// When matchAll is false, returns true if any of the texts exists in the list.
	// When matchAll is true, returns true only if all of the texts exist in the list.
	CheckTexts(ctx context.Context, id string, texts []string, matchAll bool) (bool, error)

	// Clear all data from a list.
	//
	// The list metadata (name, description, type) is preserved.
	// For "json" type lists, sets data to empty object.
	// For "texts" and "ips" type lists, sets data to empty array.
	Clear(ctx context.Context, id string) error
}

// Provides various APIs for managing a Descope project programmatically. A management key must
// be provided in the DecopeClient configuration or by setting the DESCOPE_MANAGEMENT_KEY
// environment variable. Management keys can be generated in the Descope console.
type Management interface {
	// Provides functions for managing tenants in a project.
	Tenant() Tenant

	// Provides functions for managing sso applications in a project.
	SSOApplication() SSOApplication

	// Provides functions for managing users in a project.
	User() User

	// Provides functions for managing access keys in a project.
	AccessKey() AccessKey

	// Provides functions for managing the SCIM access keys of tenants.
	SCIMKey() SCIMKey

	// Provides functions for configuring SSO for a project.
	SSO() SSO

	// Provides functions for password settings for a project or tenant.
	Password() PasswordManagement

	// Provide functions for manipulating valid JWT
	JWT() JWT

	// Provide functions for managing permissions in a project
	Permission() Permission

	// Provide functions for managing roles in a project
	Role() Role

	// Provide functions for querying SSO groups in a project
	Group() Group

	// Provide functions for managing flows and theme in a project
	Flow() Flow

	// Provides functions for managing audit
	Audit() Audit

	// Provides functions for searching analytics
	Analytics() Analytics

	// Provide functions for managing projects
	Project() Project

	// Provides functions for ReBAC authz management
	Authz() Authz

	// Provides functions for FGA authz management
	FGA() FGA

	// Provides functions for managing third party applications in a project.
	ThirdPartyApplication() ThirdPartyApplication

	// Provides functions for managing outbound applications in a project.
	OutboundApplication() OutboundApplication

	// Provides functions for management key management.
	ManagementKey() ManagementKey

	// Provides functions for managing descopers.
	Descoper() Descoper

	// Provides functions for managing lists in a project.
	List() List

	// Provides functions for managing engines in a project.
	Engine() Engine

	// Provides functions for managing the project-wide OIDC scope-to-claim mapping.
	ScopeClaimMapping() ScopeClaimMapping

	// Provides functions for managing JWT templates in a project.
	JWTTemplate() JWTTemplate

	// Provides functions for managing families (family accounts) in a project.
	Family() Family
}

// JWTTemplate provides functions for managing JWT templates in a project.
type JWTTemplate interface {
	// Create a new JWT template and return the created template.
	Create(ctx context.Context, template *descope.JWTTemplate) (*descope.JWTTemplate, error)

	// Update an existing JWT template (identified by its ID) and return the updated template.
	//
	// IMPORTANT: All fields will override whatever values are currently set
	// in the existing template. Use carefully.
	Update(ctx context.Context, template *descope.JWTTemplate) (*descope.JWTTemplate, error)

	// Delete an existing JWT template by id.
	//
	// IMPORTANT: This action is irreversible. Use carefully.
	Delete(ctx context.Context, id string) error

	// List all JWT templates in the project.
	List(ctx context.Context) ([]*descope.JWTTemplate, error)

	// Load a JWT template by id.
	Load(ctx context.Context, id string) (*descope.JWTTemplate, error)

	// Validate a JWT template. Either an existing template id or an inline template
	// (or both) may be provided. Returns the validation result and any issues found.
	Validate(ctx context.Context, id string, template *descope.JWTTemplate) (*descope.JWTTemplateValidationResult, error)

	// ListLibrary lists the read-only starter JWT templates shipped by Descope.
	ListLibrary(ctx context.Context) ([]*descope.JWTTemplateLibraryEntry, error)

	// LoadLibraryEntry loads a single library entry by id.
	LoadLibraryEntry(ctx context.Context, id string) (*descope.JWTTemplateLibraryEntry, error)

	// ApplyFromLibrary creates a new JWT template from a library entry, applying any
	// provided overrides, and returns the created template.
	ApplyFromLibrary(ctx context.Context, request *descope.ApplyJWTTemplateFromLibraryRequest) (*descope.JWTTemplate, error)
}

// ScopeClaimMapping provides functions for managing the project-wide mapping of
// OIDC scopes to JWT claims.
type ScopeClaimMapping interface {
	// Get returns the project-wide ordered list of scope→claim mappings.
	//
	// Returns an empty slice when no mapping has been configured.
	Get(ctx context.Context) ([]*descope.ScopeClaimMappingEntry, error)

	// Set replaces the project-wide scope→claim mapping with the given entries.
	//
	// When two entries set the same claim name, the entry appearing later in the
	// list wins. Passing an empty slice clears the mapping, though the dedicated
	// Delete function is preferred when fully removing it.
	Set(ctx context.Context, mappings []*descope.ScopeClaimMappingEntry) error

	// Delete removes the project-wide scope→claim mapping.
	//
	// IMPORTANT: This action is irreversible. Use carefully.
	Delete(ctx context.Context) error
}

// Family provides functions for managing families (family accounts) in a project.
//
// A family groups a set of users, e.g. a guardian and their dependents. Regular users are added to
// and removed from families with User().AddFamilies and User().RemoveFamilies, or by setting
// FamilyAssociations when creating or updating a user.
type Family interface {
	// Create a new family. familyRequest.Name is required. The family ID is generated automatically.
	//
	// Returns the created family.
	Create(ctx context.Context, familyRequest *descope.FamilyRequest) (*descope.Family, error)

	// Create a new family with the given ID. Both the ID and familyRequest.Name are required.
	//
	// Returns the created family.
	CreateWithID(ctx context.Context, id string, familyRequest *descope.FamilyRequest) (*descope.Family, error)

	// Update an existing family.
	//
	// Only the fields that are set (non-nil) in the request are updated; everything else is left
	// as-is. CustomAttributes replaces all of the family's custom attributes, it is not merged.
	// Returns the updated family.
	Update(ctx context.Context, id string, familyRequest *descope.UpdateFamilyRequest) (*descope.Family, error)

	// Delete an existing family.
	//
	// IMPORTANT: This action is irreversible. Use carefully.
	Delete(ctx context.Context, id string) error

	// Search families according to the given options.
	//
	// Using nil options returns all families.
	SearchAll(ctx context.Context, options *descope.FamilySearchOptions) ([]*descope.Family, error)

	// Create a dependent (shadow profile) user in a family, i.e. a user with no login
	// credentials of their own.
	//
	// The familyID is required, dependent is optional. See descope.FamilyDependentRequest
	// for how the login ID is determined. Returns the created user.
	CreateDependent(ctx context.Context, familyID string, dependent *descope.FamilyDependentRequest) (*descope.UserResponse, error)

	// Delete a dependent user by user ID. The family is inferred from the dependent.
	//
	// Regular (non-dependent) family members are removed with User().RemoveFamilies instead.
	//
	// IMPORTANT: This action is irreversible. Use carefully.
	DeleteDependent(ctx context.Context, userID string) error

	// Impersonate a family dependent and return the impersonated session JWT.
	//
	// The impersonator (by user ID or login ID) must be a member of the dependent's family and hold
	// the "Family Impersonate Dependents" permission there. selectedFamily is optional, and when set
	// scopes the impersonated session to that family (it must be the dependent's family).
	ImpersonateDependent(ctx context.Context, impersonatorUserIDOrLoginID string, dependentLoginID string, selectedFamily string) (string, error)

	// Stop impersonating a family dependent and return a JWT for the acting user's own session.
	//
	// customClaims and refreshDuration are optional.
	StopImpersonation(ctx context.Context, jwt string, customClaims map[string]any, refreshDuration int32) (string, error)

	// Load the project's family account settings.
	GetSettings(ctx context.Context) (*descope.FamilySettings, error)

	// Update the project's family account settings.
	//
	// Only the fields that are set (non-nil) are updated. Returns the settings after the change.
	ConfigureSettings(ctx context.Context, settings *descope.FamilySettingsRequest) (*descope.FamilySettings, error)

	// GetCustomAttributes loads all custom attribute definitions configured on the family entity.
	//
	// These are distinct from the family-scoped user attributes managed with
	// User().GetFamilyScopedCustomAttributes.
	GetCustomAttributes(ctx context.Context) ([]*descope.CustomAttribute, error)

	// CreateCustomAttributes creates custom attribute definitions on the family entity
	// and returns the full set of family custom attributes after the change.
	CreateCustomAttributes(ctx context.Context, attributes []*descope.CustomAttribute) ([]*descope.CustomAttribute, error)

	// DeleteCustomAttributes deletes custom attribute definitions from the family entity by name
	// and returns the full set of family custom attributes after the change.
	DeleteCustomAttributes(ctx context.Context, names []string) ([]*descope.CustomAttribute, error)
}
