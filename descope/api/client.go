package api

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	urlpkg "net/url"
	"path"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"time"

	"github.com/descope/go-sdk/descope"
	"github.com/descope/go-sdk/descope/internal/utils"
	"github.com/descope/go-sdk/descope/logger"
	"github.com/google/uuid"
)

const (
	defaultAPIPrefix          = "https://api"
	defaultDomainName         = "descope.com"
	defaultURL                = defaultAPIPrefix + "." + defaultDomainName
	AuthorizationHeaderName   = "Authorization"
	BearerAuthorizationPrefix = "Bearer "
	nullString                = "null"
)

var (
	Routes = endpoints{
		version:   "/v1/",
		versionV2: "/v2/",
		versionV3: "/v3/",
		auth: authEndpoints{
			signInOTP:                    "auth/otp/signin",
			signUpOTP:                    "auth/otp/signup",
			signUpOrInOTP:                "auth/otp/signup-in",
			signUpTOTP:                   "auth/totp/signup",
			updateTOTP:                   "auth/totp/update",
			verifyTOTPCode:               "auth/totp/verify",
			signUpNOTP:                   "auth/notp/whatsapp/signup",
			signInNOTP:                   "auth/notp/whatsapp/signin",
			signUpOrInNOTP:               "auth/notp/whatsapp/signup-in",
			updateUserNOTP:               "auth/notp/whatsapp/update",
			getNOTPSession:               "auth/notp/pending-session",
			verifyCode:                   "auth/otp/verify",
			signUpPassword:               "auth/password/signup",
			signInPassword:               "auth/password/signin",
			sendResetPassword:            "auth/password/reset",
			updateUserPassword:           "auth/password/update",
			replaceUserPassword:          "auth/password/replace",
			passwordPolicy:               "auth/password/policy",
			signInMagicLink:              "auth/magiclink/signin",
			signUpMagicLink:              "auth/magiclink/signup",
			signUpOrInMagicLink:          "auth/magiclink/signup-in",
			verifyMagicLink:              "auth/magiclink/verify",
			signInEnchantedLink:          "auth/enchantedlink/signin",
			signUpEnchantedLink:          "auth/enchantedlink/signup",
			signUpOrInEnchantedLink:      "auth/enchantedlink/signup-in",
			verifyEnchantedLink:          "auth/enchantedlink/verify",
			getEnchantedLinkSession:      "auth/enchantedlink/pending-session",
			updateUserEmailEnchantedLink: "auth/enchantedlink/update/email",
			updateUserPhoneEnchantedLink: "auth/enchantedlink/update/phone",
			oauthSignUpOrIn:              "auth/oauth/authorize",
			oauthSignUp:                  "auth/oauth/authorize/signup",
			oauthSignIn:                  "auth/oauth/authorize/signin",
			oauthUpdateUser:              "auth/oauth/authorize/update",
			exchangeTokenOAuth:           "auth/oauth/exchange",
			samlStart:                    "auth/saml/authorize",
			exchangeTokenSAML:            "auth/saml/exchange",
			ssoStart:                     "auth/sso/authorize",
			exchangeTokenSSO:             "auth/sso/exchange",
			webauthnSignUpStart:          "auth/webauthn/signup/start",
			webauthnSignUpFinish:         "auth/webauthn/signup/finish",
			webauthnSignInStart:          "auth/webauthn/signin/start",
			webauthnSignInFinish:         "auth/webauthn/signin/finish",
			webauthnSignUpOrInStart:      "auth/webauthn/signup-in/start",
			webauthnUpdateStart:          "auth/webauthn/update/start",
			webauthnUpdateFinish:         "auth/webauthn/update/finish",
			updateUserEmailMagicLink:     "auth/magiclink/update/email",
			updateUserEmailOTP:           "auth/otp/update/email",
			updateUserPhoneMagicLink:     "auth/magiclink/update/phone",
			updateUserPhoneOTP:           "auth/otp/update/phone",
			exchangeAccessKey:            "auth/accesskey/exchange",
		},
		mgmt: mgmtEndpoints{
			license:                               "mgmt/license",
			tenantCreate:                          "mgmt/tenant/create",
			tenantUpdate:                          "mgmt/tenant/update",
			tenantPatch:                           "mgmt/tenant/patch",
			tenantDelete:                          "mgmt/tenant/delete",
			tenantLoad:                            "mgmt/tenant",
			tenantLoadAll:                         "mgmt/tenant/all",
			tenantSearchAll:                       "mgmt/tenant/search",
			tenantSettings:                        "mgmt/tenant/settings",
			tenantUpdateDefaultRoles:              "mgmt/tenant/updateDefaultRoles",
			tenantGenerateSSOConfigurationLink:    "mgmt/tenant/adminlinks/sso/generate",
			tenantRevokeSSOConfigurationLink:      "mgmt/tenant/adminlinks/sso/revoke",
			tenantDomainVerificationRecord:        "mgmt/tenant/domain/verification/record",
			tenantVerifyDomain:                    "mgmt/tenant/domain/verify",
			ssoApplicationOIDCCreate:              "mgmt/sso/idp/app/oidc/create",
			ssoApplicationSAMLCreate:              "mgmt/sso/idp/app/saml/create",
			ssoApplicationWSFedCreate:             "mgmt/sso/idp/app/wsfed/create",
			ssoApplicationOIDCUpdate:              "mgmt/sso/idp/app/oidc/update",
			ssoApplicationSAMLUpdate:              "mgmt/sso/idp/app/saml/update",
			ssoApplicationWSFedUpdate:             "mgmt/sso/idp/app/wsfed/update",
			ssoApplicationDelete:                  "mgmt/sso/idp/app/delete",
			ssoApplicationLoad:                    "mgmt/sso/idp/app/load",
			ssoApplicationLoadAll:                 "mgmt/sso/idp/apps/load",
			ssoApplicationSecret:                  "mgmt/sso/idp/app/secret",
			ssoApplicationSecretAdd:               "mgmt/sso/idp/app/secret/add",
			ssoApplicationSecretRevoke:            "mgmt/sso/idp/app/secret/revoke",
			ssoApplicationRotate:                  "mgmt/sso/idp/app/rotate",
			ssoApplicationCreateCustomAttributes:  "mgmt/sso/idp/app/customattribute/create",
			ssoApplicationDeleteCustomAttributes:  "mgmt/sso/idp/app/customattribute/delete",
			ssoApplicationCustomAttributes:        "mgmt/sso/idp/app/customattributes",
			userCreate:                            "mgmt/user/create",
			testUserCreate:                        "mgmt/user/create/test",
			userCreateBatch:                       "mgmt/user/create/batch",
			userUpdate:                            "mgmt/user/update",
			userPatch:                             "mgmt/user/patch",
			userPatchBatch:                        "mgmt/user/patch/batch",
			userDelete:                            "mgmt/user/delete",
			userDeleteBatch:                       "mgmt/user/delete/batch",
			userDeleteAllTestUsers:                "mgmt/user/test/delete/all",
			userImport:                            "mgmt/user/import",
			userLoad:                              "mgmt/user",
			usersLoad:                             "mgmt/users/load",
			userSearchAll:                         "mgmt/user/search",
			testUserSearchAll:                     "mgmt/user/search/test",
			userUpdateStatus:                      "mgmt/user/update/status",
			userUpdateLoginID:                     "mgmt/user/update/loginid",
			userUpdateEmail:                       "mgmt/user/update/email",
			userUpdatePhone:                       "mgmt/user/update/phone",
			userUpdateRecoveryEmail:               "mgmt/user/update/recovery/email",
			userUpdateRecoveryPhone:               "mgmt/user/update/recovery/phone",
			userCustomAttributes:                  "mgmt/user/customattributes",
			userCustomAttributeCreate:             "mgmt/user/customattribute/create",
			userCustomAttributeDelete:             "mgmt/user/customattribute/delete",
			userUpdateName:                        "mgmt/user/update/name",
			userUpdatePicture:                     "mgmt/user/update/picture",
			userUpdateCustomAttribute:             "mgmt/user/update/customAttribute",
			userAddTenant:                         "mgmt/user/update/tenant/add",
			userRemoveTenant:                      "mgmt/user/update/tenant/remove",
			userAddFamilies:                       "mgmt/user/update/family/add",
			userRemoveFamilies:                    "mgmt/user/update/family/remove",
			userFamilyScopedCustomAttributes:      "mgmt/user/families/customattributes",
			userFamilyScopedCustomAttributeCreate: "mgmt/user/families/customattribute/create",
			userFamilyScopedCustomAttributeDelete: "mgmt/user/families/customattribute/delete",
			userSetRole:                           "mgmt/user/update/role/set",
			userAddRole:                           "mgmt/user/update/role/add",
			userRemoveRole:                        "mgmt/user/update/role/remove",
			userAddSsoApps:                        "mgmt/user/update/ssoapp/add",
			userSetSsoApps:                        "mgmt/user/update/ssoapp/set",
			userRemoveSsoApps:                     "mgmt/user/update/ssoapp/remove",
			userSetPassword:                       "mgmt/user/password/set",
			userSetTemporaryPassword:              "mgmt/user/password/set/temporary",
			userSetActivePassword:                 "mgmt/user/password/set/active",
			userExpirePassword:                    "mgmt/user/password/expire",
			userRemoveAllPasskeys:                 "mgmt/user/passkeys/delete",
			userRemovePasskey:                     "mgmt/user/passkey/delete",
			userListPasskeys:                      "mgmt/user/passkeys/list",
			userListLastTenants:                   "mgmt/user/lasttenants/list",
			userSetLastTenant:                     "mgmt/user/lasttenant/set",
			userDeleteLastTenant:                  "mgmt/user/lasttenant/delete",
			userRemoveTOTPSeed:                    "mgmt/user/totp/delete",
			userRemoveRecoveryCodes:               "mgmt/user/recovery-codes/delete",
			userListTrustedDevices:                "mgmt/user/trusteddevices/list",
			userRemoveTrustedDevices:              "mgmt/user/trusteddevices/remove",
			userGetProviderToken:                  "mgmt/user/provider/token",
			userLogoutAllDevices:                  "mgmt/user/logout",
			userLogoutSessions:                    "mgmt/user/logout/sessions",
			userLogoutSessionsList:                "mgmt/user/logout/sessions/list",
			userLogoutSessionsDelete:              "mgmt/user/logout/sessions/delete",
			userGenerateOTPForTest:                "mgmt/tests/generate/otp",
			userGenerateMagicLinkForTest:          "mgmt/tests/generate/magiclink",
			userGenerateEnchantedLinkForTest:      "mgmt/tests/generate/enchantedlink",
			userCreateSigninEmbeddedLink:          "mgmt/user/signin/embeddedlink",
			userCreateSignUpEmbeddedLink:          "mgmt/user/signup/embeddedlink",
			userHistory:                           "mgmt/user/history",
			accessKeyCreate:                       "mgmt/accesskey/create",
			accessKeyLoad:                         "mgmt/accesskey",
			accessKeySearchAll:                    "mgmt/accesskey/search",
			accessKeyUpdate:                       "mgmt/accesskey/update",
			accessKeyDeactivate:                   "mgmt/accesskey/deactivate",
			accessKeyDeactivateBatch:              "mgmt/accesskey/deactivate/batch",
			accessKeyActivate:                     "mgmt/accesskey/activate",
			accessKeyActivateBatch:                "mgmt/accesskey/activate/batch",
			accessKeyDelete:                       "mgmt/accesskey/delete",
			accessKeyDeleteBatch:                  "mgmt/accesskey/delete/batch",
			accessKeyRotate:                       "mgmt/accesskey/rotate",
			scimKeyCreate:                         "mgmt/scim/key/create",
			scimKeyRotate:                         "mgmt/scim/key/rotate",
			scimKeyUpdate:                         "mgmt/scim/key/update",
			scimKeyRevoke:                         "mgmt/scim/key/revoke",
			scimKeyActivate:                       "mgmt/scim/key/activate",
			scimKeyLoad:                           "mgmt/scim/key",
			ssoSettings:                           "mgmt/sso/settings",
			ssoLoadSettings:                       "mgmt/sso/settings",     // v2 only
			ssoLoadAllSettings:                    "mgmt/sso/settings/all", // v2 only
			ssoSettingsNew:                        "mgmt/sso/settings/new",
			ssoAuthType:                           "mgmt/sso/settings/authtype",
			ssoSAMLSettings:                       "mgmt/sso/saml",
			ssoSAMLSettingsByMetadata:             "mgmt/sso/saml/metadata",
			ssoRedirectURL:                        "mgmt/sso/redirect",
			ssoOIDCSettings:                       "mgmt/sso/oidc",
			ssoXAASettings:                        "mgmt/sso/xaa/settings",
			ssoXAALoadAllSettings:                 "mgmt/sso/xaa/settings/all",
			ssoMetadata:                           "mgmt/sso/metadata",
			ssoMapping:                            "mgmt/sso/mapping",
			ssoRecalculateMappings:                "mgmt/sso/recalculate-mappings",
			passwordSettings:                      "mgmt/password/settings",
			updateJWT:                             "mgmt/jwt/update",
			impersonate:                           "mgmt/impersonate",
			impersonateStepup:                     "mgmt/impersonate/stepup",
			stopImpersonation:                     "mgmt/stop/impersonation",
			mgmtSignIn:                            "mgmt/auth/signin",
			mgmtSignUp:                            "mgmt/auth/signup",
			mgmtSignUpOrIn:                        "mgmt/auth/signup-in",
			anonymous:                             "mgmt/auth/anonymous",
			permissionCreate:                      "mgmt/permission/create",
			permissionCreateBatch:                 "mgmt/permission/create/batch",
			permissionUpdate:                      "mgmt/permission/update",
			permissionUpdateBatch:                 "mgmt/permission/update/batch",
			permissionDelete:                      "mgmt/permission/delete",
			permissionDeleteBatch:                 "mgmt/permission/delete/batch",
			permissionLoadAll:                     "mgmt/permission/all",
			roleCreate:                            "mgmt/role/create",
			roleCreateBatch:                       "mgmt/role/create/batch",
			roleUpdate:                            "mgmt/role/update",
			roleUpdateBatch:                       "mgmt/role/update/batch",
			roleDelete:                            "mgmt/role/delete",
			roleDeleteBatch:                       "mgmt/role/delete/batch",
			roleLoadAll:                           "mgmt/role/all",
			roleSearch:                            "mgmt/role/search",
			groupLoadAllGroups:                    "mgmt/group/all",
			groupLoadAllGroupsForMember:           "mgmt/group/member/all",
			groupLoadAllGroupMembers:              "mgmt/group/members",
			groupCreate:                           "mgmt/group/create",
			groupUpdate:                           "mgmt/group/update",
			groupDelete:                           "mgmt/group/delete",
			groupAddMembers:                       "mgmt/group/update/member/add",
			groupRemoveMembers:                    "mgmt/group/update/member/remove",
			groupAddRoles:                         "mgmt/group/update/role/add",
			groupRemoveRoles:                      "mgmt/group/update/role/remove",
			groupImport:                           "mgmt/group/import",
			runManagementFlow:                     "mgmt/flow/run",
			runManagementFlowAsync:                "mgmt/flow/async/run",
			getManagementFlowAsyncResult:          "mgmt/flow/async/result",
			listFlows:                             "mgmt/flow/list",
			deleteFlows:                           "mgmt/flow/delete",
			flowExport:                            "mgmt/flow/export",
			flowImport:                            "mgmt/flow/import",
			themeExport:                           "mgmt/theme/export",
			themeImport:                           "mgmt/theme/import",
			projectsList:                          "mgmt/projects/list",
			projectClone:                          "mgmt/project/clone",
			projectUpdateName:                     "mgmt/project/update/name",
			projectUpdateTags:                     "mgmt/project/update/tags",
			projectDelete:                         "mgmt/project/delete",
			projectExportSnapshot:                 "mgmt/project/snapshot/export",
			projectImportSnapshot:                 "mgmt/project/snapshot/import",
			projectImportAsync:                    "mgmt/project/snapshot/import/async",
			projectValidateSnapshot:               "mgmt/project/snapshot/validate",

			projectSignKeyRotate: "mgmt/project/signkey/rotate",
			projectSignKeyAdd:    "mgmt/project/signkey/additional/create",
			projectSignKeyRevoke: "mgmt/project/signkey/revoke",
			projectSignKeyList:   "mgmt/project/signkey/all",

			auditSearch:                                "mgmt/audit/search",
			auditCreate:                                "mgmt/audit/event",
			analyticsSearch:                            "mgmt/analytics/search",
			auditWebhookCreate:                         "mgmt/connector/audit/web/set",
			authzSchemaSave:                            "mgmt/authz/schema/save",
			authzSchemaDelete:                          "mgmt/authz/schema/delete",
			authzSchemaLoad:                            "mgmt/authz/schema/load",
			authzNSSave:                                "mgmt/authz/ns/save",
			authzNSDelete:                              "mgmt/authz/ns/delete",
			authzRDSave:                                "mgmt/authz/rd/save",
			authzRDDelete:                              "mgmt/authz/rd/delete",
			authzRECreate:                              "mgmt/authz/re/create",
			authzREDelete:                              "mgmt/authz/re/delete",
			authzREDeleteResources:                     "mgmt/authz/re/deleteresources",
			authzREHasRelations:                        "mgmt/authz/re/has",
			authzREWho:                                 "mgmt/authz/re/who",
			authzREResource:                            "mgmt/authz/re/resource",
			authzRETargets:                             "mgmt/authz/re/targets",
			authzRETargetAll:                           "mgmt/authz/re/targetall",
			authzRETargetWithRelation:                  "mgmt/authz/re/targetwithrelation",
			authzGetModified:                           "mgmt/authz/getmodified",
			fgaSchemaDryRun:                            "mgmt/fga/schema/dryrun",
			fgaSaveSchema:                              "mgmt/fga/schema",
			fgaLoadSchema:                              "mgmt/fga/schema",
			fgaCreateRelations:                         "mgmt/fga/relations",
			fgaDeleteRelations:                         "mgmt/fga/relations/delete",
			fgaCheck:                                   "mgmt/fga/check",
			fgaLoadMappableSchema:                      "mgmt/fga/mappable/schema",
			fgaSearchMappableResources:                 "mgmt/fga/mappable/resources",
			fgaResourcesLoad:                           "mgmt/fga/resources/load",
			fgaResourcesSave:                           "mgmt/fga/resources/save",
			outboundApplicationCreate:                  "mgmt/outbound/app/create",
			outboundApplicationUpdate:                  "mgmt/outbound/app/update",
			outboundApplicationDelete:                  "mgmt/outbound/app/delete",
			outboundApplicationLoad:                    "mgmt/outbound/app",
			outboundApplicationLoadAll:                 "mgmt/outbound/apps",
			outboundApplicationListAppsWithUserToken:   "mgmt/outbound/apps-with-user-token",
			outboundApplicationFetchUserToken:          "mgmt/outbound/app/user/token",
			outboundApplicationFetchLatestUserToken:    "mgmt/outbound/app/user/token/latest",
			outboundApplicationFetchTenantToken:        "mgmt/outbound/app/tenant/token",
			outboundApplicationFetchLatestTenantToken:  "mgmt/outbound/app/tenant/token/latest",
			outboundApplicationDeleteUserTokens:        "mgmt/outbound/user/tokens",
			outboundApplicationDeleteTokenByID:         "mgmt/outbound/token",
			outboundApplicationUploadUserAPIKey:        "mgmt/outbound/app/user/apikey/upload",
			outboundApplicationUploadTenantAPIKey:      "mgmt/outbound/app/tenant/apikey/upload",
			outboundApplicationUploadUserToken:         "mgmt/outbound/app/user/oauthtoken/upload",
			outboundApplicationUploadTenantToken:       "mgmt/outbound/app/tenant/oauthtoken/upload",
			outboundApplicationBatchUploadUserTokens:   "mgmt/outbound/app/user/oauthtoken/batch/upload",
			outboundApplicationBatchUploadTenantTokens: "mgmt/outbound/app/tenant/oauthtoken/batch/upload",
			thirdPartyApplicationCreate:                "mgmt/thirdparty/app/create",
			thirdPartyApplicationUpdate:                "mgmt/thirdparty/app/update",
			thirdPartyApplicationPatch:                 "mgmt/thirdparty/app/patch",
			thirdPartyApplicationDelete:                "mgmt/thirdparty/app/delete",
			thirdPartyApplicationDeleteBatch:           "mgmt/thirdparty/app/delete/batch",
			thirdPartyApplicationLoad:                  "mgmt/thirdparty/app/load",
			thirdPartyApplicationLoadAll:               "mgmt/thirdparty/apps/load",
			thirdPartyApplicationSecret:                "mgmt/thirdparty/app/secret",
			thirdPartyApplicationSecretAdd:             "mgmt/thirdparty/app/secret/add",
			thirdPartyApplicationSecretRevoke:          "mgmt/thirdparty/app/secret/revoke",
			thirdPartyApplicationRotate:                "mgmt/thirdparty/app/rotate",
			thirdPartyApplicationConsentCreate:         "mgmt/thirdparty/consents/create",
			thirdPartyApplicationConsentDelete:         "mgmt/thirdparty/consents/delete",
			thirdPartyApplicationTenantConsentDelete:   "mgmt/thirdparty/consents/delete/tenant",
			thirdPartyApplicationConsentsSearch:        "mgmt/thirdparty/consents/search",
			mgmtKeyCreate:                              "mgmt/managementkey",
			mgmtKeyUpdate:                              "mgmt/managementkey",
			mgmtKeyGet:                                 "mgmt/managementkey",
			mgmtKeyDelete:                              "mgmt/managementkey/delete",
			mgmtKeySearch:                              "mgmt/managementkey/search",
			descoperCreate:                             "mgmt/descoper",
			descoperUpdate:                             "mgmt/descoper",
			descoperGet:                                "mgmt/descoper",
			descoperDelete:                             "mgmt/descoper",
			descoperSearch:                             "mgmt/descoper/list",
			listCreate:                                 "mgmt/list",
			listUpdate:                                 "mgmt/list/update",
			listDelete:                                 "mgmt/list/delete",
			listLoad:                                   "mgmt/list",
			listLoadByName:                             "mgmt/list/name",
			listLoadAll:                                "mgmt/list/all",
			listImport:                                 "mgmt/list/import",
			listAddIPs:                                 "mgmt/list/ip/add",
			listRemoveIPs:                              "mgmt/list/ip/remove",
			listCheckIP:                                "mgmt/list/ip/check",
			listAddTexts:                               "mgmt/list/text/add",
			listRemoveTexts:                            "mgmt/list/text/remove",
			listCheckText:                              "mgmt/list/text/check",
			listClear:                                  "mgmt/list/clear",
			engineCreate:                               "mgmt/engine/create",
			engineUpdate:                               "mgmt/engine/update",
			engineDelete:                               "mgmt/engine/delete",
			engineLoad:                                 "mgmt/engine/load",
			engineLoadAll:                              "mgmt/engines/load",
			engineRotateSecret:                         "mgmt/engine/rotate",
			jwtTemplateCreate:                          "mgmt/jwt/templates/create",
			jwtTemplateUpdate:                          "mgmt/jwt/templates/update",
			jwtTemplateDelete:                          "mgmt/jwt/templates/delete",
			jwtTemplateList:                            "mgmt/jwt/templates/list",
			jwtTemplateLoad:                            "mgmt/jwt/templates/load",
			jwtTemplateValidate:                        "mgmt/jwt/templates/validate",
			jwtTemplateLibraryList:                     "mgmt/jwt/templates/library/list",
			jwtTemplateLibraryLoad:                     "mgmt/jwt/templates/library/load",
			jwtTemplateLibraryApply:                    "mgmt/jwt/templates/library/apply",
			scopeClaimMappingGet:                       "mgmt/scopeClaimMapping/get",
			scopeClaimMappingSet:                       "mgmt/scopeClaimMapping/set",
			scopeClaimMappingDelete:                    "mgmt/scopeClaimMapping/delete",
			familyCreate:                               "mgmt/family/create",
			familyUpdate:                               "mgmt/family/update",
			familyDelete:                               "mgmt/family/delete",
			familySearch:                               "mgmt/family/search",
			familyDependentCreate:                      "mgmt/family/dependent/create",
			familyDependentDelete:                      "mgmt/family/dependent/delete",
			familyImpersonate:                          "mgmt/family/impersonate",
			familyStopImpersonation:                    "mgmt/family/impersonate/stop",
			familySettings:                             "mgmt/family/settings",
			familyCustomAttributes:                     "mgmt/family/customattributes",
			familyCustomAttributeCreate:                "mgmt/family/customattribute/create",
			familyCustomAttributeDelete:                "mgmt/family/customattribute/delete",
		},
		logout:       "auth/logout",
		logoutAll:    "auth/logoutall",
		keys:         "/keys/",
		refresh:      "auth/refresh",
		selectTenant: "auth/tenant/select",
		me:           "auth/me",
		meTenants:    "auth/me/tenants",
		history:      "auth/me/history",
	}

	instanceUUID = uuid.New().String()
)

type endpoints struct {
	version      string
	versionV2    string
	versionV3    string
	auth         authEndpoints
	mgmt         mgmtEndpoints
	logout       string
	logoutAll    string
	keys         string
	refresh      string
	selectTenant string
	me           string
	meTenants    string
	history      string
}

type authEndpoints struct {
	signInOTP                    string
	signUpOTP                    string
	signUpOrInOTP                string
	signUpTOTP                   string
	updateTOTP                   string
	verifyTOTPCode               string
	signUpNOTP                   string
	signInNOTP                   string
	signUpOrInNOTP               string
	updateUserNOTP               string
	getNOTPSession               string
	verifyCode                   string
	signUpPassword               string
	signInPassword               string
	sendResetPassword            string
	updateUserPassword           string
	replaceUserPassword          string
	passwordPolicy               string
	signInMagicLink              string
	signUpMagicLink              string
	signUpOrInMagicLink          string
	verifyMagicLink              string
	signInEnchantedLink          string
	signUpEnchantedLink          string
	signUpOrInEnchantedLink      string
	verifyEnchantedLink          string
	getEnchantedLinkSession      string
	updateUserEmailEnchantedLink string
	updateUserPhoneEnchantedLink string
	oauthSignUpOrIn              string
	oauthSignUp                  string
	oauthSignIn                  string
	oauthUpdateUser              string
	exchangeTokenOAuth           string
	samlStart                    string
	ssoStart                     string
	exchangeTokenSAML            string
	exchangeTokenSSO             string
	webauthnSignUpStart          string
	webauthnSignUpFinish         string
	webauthnSignInStart          string
	webauthnSignInFinish         string
	webauthnSignUpOrInStart      string
	webauthnUpdateStart          string
	webauthnUpdateFinish         string
	updateUserEmailMagicLink     string
	updateUserEmailOTP           string
	updateUserPhoneMagicLink     string
	updateUserPhoneOTP           string
	exchangeAccessKey            string
}

type mgmtEndpoints struct {
	license                  string
	tenantCreate             string
	tenantUpdate             string
	tenantPatch              string
	tenantDelete             string
	tenantLoad               string
	tenantLoadAll            string
	tenantSearchAll          string
	tenantSettings           string
	tenantUpdateDefaultRoles string

	tenantGenerateSSOConfigurationLink string
	tenantRevokeSSOConfigurationLink   string
	tenantDomainVerificationRecord     string
	tenantVerifyDomain                 string

	ssoApplicationOIDCCreate   string
	ssoApplicationSAMLCreate   string
	ssoApplicationWSFedCreate  string
	ssoApplicationOIDCUpdate   string
	ssoApplicationSAMLUpdate   string
	ssoApplicationWSFedUpdate  string
	ssoApplicationDelete       string
	ssoApplicationLoad         string
	ssoApplicationLoadAll      string
	ssoApplicationSecret       string
	ssoApplicationSecretAdd    string
	ssoApplicationSecretRevoke string
	ssoApplicationRotate       string

	ssoApplicationCreateCustomAttributes string
	ssoApplicationDeleteCustomAttributes string
	ssoApplicationCustomAttributes       string

	userCreate                string
	testUserCreate            string
	userCreateBatch           string
	userUpdate                string
	userPatch                 string
	userPatchBatch            string
	userDelete                string
	userDeleteBatch           string
	userDeleteAllTestUsers    string
	userImport                string
	userLoad                  string
	usersLoad                 string
	userSearchAll             string
	testUserSearchAll         string
	userUpdateStatus          string
	userUpdateLoginID         string
	userUpdateEmail           string
	userUpdatePhone           string
	userUpdateRecoveryEmail   string
	userUpdateRecoveryPhone   string
	userCustomAttributes      string
	userCustomAttributeCreate string
	userCustomAttributeDelete string
	userUpdateName            string
	userUpdatePicture         string
	userUpdateCustomAttribute string
	userAddTenant             string
	userRemoveTenant          string
	userAddRole               string
	userSetRole               string
	userRemoveRole            string
	userSetPassword           string
	userSetTemporaryPassword  string
	userSetActivePassword     string
	userExpirePassword        string
	userRemoveAllPasskeys     string
	userRemovePasskey         string
	userListPasskeys          string
	userListLastTenants       string
	userSetLastTenant         string
	userDeleteLastTenant      string
	userRemoveTOTPSeed        string
	userRemoveRecoveryCodes   string
	userGetProviderToken      string
	userLogoutAllDevices      string
	userLogoutSessions        string
	userLogoutSessionsList    string
	userLogoutSessionsDelete  string
	userAddSsoApps            string
	userSetSsoApps            string
	userRemoveSsoApps         string
	userListTrustedDevices    string
	userRemoveTrustedDevices  string

	userGenerateOTPForTest           string
	userGenerateMagicLinkForTest     string
	userGenerateEnchantedLinkForTest string
	userCreateSigninEmbeddedLink     string
	userCreateSignUpEmbeddedLink     string

	userHistory string

	accessKeyCreate          string
	accessKeyLoad            string
	accessKeySearchAll       string
	accessKeyUpdate          string
	accessKeyDeactivate      string
	accessKeyDeactivateBatch string
	accessKeyActivate        string
	accessKeyActivateBatch   string
	accessKeyDelete          string
	accessKeyDeleteBatch     string
	accessKeyRotate          string

	scimKeyCreate   string
	scimKeyRotate   string
	scimKeyUpdate   string
	scimKeyRevoke   string
	scimKeyActivate string
	scimKeyLoad     string

	//* Deprecated (use the below value instead) *//
	ssoSettings string
	ssoMetadata string
	ssoMapping  string
	///////////////////

	ssoLoadSettings           string
	ssoLoadAllSettings        string
	ssoSettingsNew            string
	ssoAuthType               string
	ssoSAMLSettings           string
	ssoSAMLSettingsByMetadata string
	ssoRedirectURL            string
	ssoOIDCSettings           string
	ssoXAASettings            string
	ssoXAALoadAllSettings     string
	ssoRecalculateMappings    string
	updateJWT                 string
	impersonate               string
	impersonateStepup         string
	stopImpersonation         string
	mgmtSignIn                string
	mgmtSignUp                string
	mgmtSignUpOrIn            string
	anonymous                 string

	passwordSettings string

	permissionCreate      string
	permissionCreateBatch string
	permissionUpdate      string
	permissionUpdateBatch string
	permissionDelete      string
	permissionDeleteBatch string
	permissionLoadAll     string

	roleCreate      string
	roleCreateBatch string
	roleUpdate      string
	roleUpdateBatch string
	roleDelete      string
	roleDeleteBatch string
	roleLoadAll     string
	roleSearch      string

	groupLoadAllGroups          string
	groupLoadAllGroupsForMember string
	groupLoadAllGroupMembers    string
	groupCreate                 string
	groupUpdate                 string
	groupDelete                 string
	groupAddMembers             string
	groupRemoveMembers          string
	groupAddRoles               string
	groupRemoveRoles            string
	groupImport                 string

	runManagementFlow            string
	runManagementFlowAsync       string
	getManagementFlowAsyncResult string
	listFlows                    string
	deleteFlows                  string
	flowExport                   string
	flowImport                   string
	themeExport                  string
	themeImport                  string

	projectsList            string
	projectClone            string
	projectUpdateName       string
	projectUpdateTags       string
	projectDelete           string
	projectExportSnapshot   string
	projectImportSnapshot   string
	projectImportAsync      string
	projectValidateSnapshot string

	projectSignKeyRotate string
	projectSignKeyAdd    string
	projectSignKeyRevoke string
	projectSignKeyList   string

	auditSearch        string
	auditCreate        string
	analyticsSearch    string
	auditWebhookCreate string

	authzSchemaSave           string
	authzSchemaDelete         string
	authzSchemaLoad           string
	authzNSSave               string
	authzNSDelete             string
	authzRDSave               string
	authzRDDelete             string
	authzRECreate             string
	authzREDelete             string
	authzREDeleteResources    string
	authzREHasRelations       string
	authzREWho                string
	authzREResource           string
	authzRETargets            string
	authzRETargetAll          string
	authzRETargetWithRelation string
	authzGetModified          string

	fgaSaveSchema              string
	fgaSchemaDryRun            string
	fgaLoadSchema              string
	fgaCreateRelations         string
	fgaDeleteRelations         string
	fgaCheck                   string
	fgaLoadMappableSchema      string
	fgaSearchMappableResources string
	fgaResourcesLoad           string
	fgaResourcesSave           string

	outboundApplicationCreate                  string
	outboundApplicationUpdate                  string
	outboundApplicationDelete                  string
	outboundApplicationLoad                    string
	outboundApplicationLoadAll                 string
	outboundApplicationListAppsWithUserToken   string
	outboundApplicationFetchUserToken          string
	outboundApplicationFetchLatestUserToken    string
	outboundApplicationFetchTenantToken        string
	outboundApplicationFetchLatestTenantToken  string
	outboundApplicationDeleteUserTokens        string
	outboundApplicationDeleteTokenByID         string
	outboundApplicationUploadUserAPIKey        string
	outboundApplicationUploadTenantAPIKey      string
	outboundApplicationUploadUserToken         string
	outboundApplicationUploadTenantToken       string
	outboundApplicationBatchUploadUserTokens   string
	outboundApplicationBatchUploadTenantTokens string

	thirdPartyApplicationCreate              string
	thirdPartyApplicationUpdate              string
	thirdPartyApplicationPatch               string
	thirdPartyApplicationDelete              string
	thirdPartyApplicationDeleteBatch         string
	thirdPartyApplicationLoad                string
	thirdPartyApplicationLoadAll             string
	thirdPartyApplicationSecret              string
	thirdPartyApplicationSecretAdd           string
	thirdPartyApplicationSecretRevoke        string
	thirdPartyApplicationRotate              string
	thirdPartyApplicationConsentCreate       string
	thirdPartyApplicationConsentDelete       string
	thirdPartyApplicationTenantConsentDelete string
	thirdPartyApplicationConsentsSearch      string

	mgmtKeyCreate string
	mgmtKeyUpdate string
	mgmtKeyGet    string
	mgmtKeyDelete string
	mgmtKeySearch string

	descoperCreate string
	descoperUpdate string
	descoperGet    string
	descoperDelete string
	descoperSearch string

	listCreate      string
	listUpdate      string
	listDelete      string
	listLoad        string
	listLoadByName  string
	listLoadAll     string
	listImport      string
	listAddIPs      string
	listRemoveIPs   string
	listCheckIP     string
	listAddTexts    string
	listRemoveTexts string
	listCheckText   string
	listClear       string

	engineCreate       string
	engineUpdate       string
	engineDelete       string
	engineLoad         string
	engineLoadAll      string
	engineRotateSecret string

	jwtTemplateCreate       string
	jwtTemplateUpdate       string
	jwtTemplateDelete       string
	jwtTemplateList         string
	jwtTemplateLoad         string
	jwtTemplateValidate     string
	jwtTemplateLibraryList  string
	jwtTemplateLibraryLoad  string
	jwtTemplateLibraryApply string

	scopeClaimMappingGet    string
	scopeClaimMappingSet    string
	scopeClaimMappingDelete string

	userAddFamilies                       string
	userRemoveFamilies                    string
	userFamilyScopedCustomAttributes      string
	userFamilyScopedCustomAttributeCreate string
	userFamilyScopedCustomAttributeDelete string

	familyCreate                string
	familyUpdate                string
	familyDelete                string
	familySearch                string
	familyDependentCreate       string
	familyDependentDelete       string
	familyImpersonate           string
	familyStopImpersonation     string
	familySettings              string
	familyCustomAttributes      string
	familyCustomAttributeCreate string
	familyCustomAttributeDelete string
}

func (e *endpoints) SignInOTP() string {
	return path.Join(e.version, e.auth.signInOTP)
}

func (e *endpoints) SignUpOTP() string {
	return path.Join(e.version, e.auth.signUpOTP)
}

func (e *endpoints) SignUpOrInOTP() string {
	return path.Join(e.version, e.auth.signUpOrInOTP)
}

func (e *endpoints) SignUpTOTP() string {
	return path.Join(e.version, e.auth.signUpTOTP)
}

func (e *endpoints) UpdateTOTP() string {
	return path.Join(e.version, e.auth.updateTOTP)
}

func (e *endpoints) SignUpNOTP() string {
	return path.Join(e.version, e.auth.signUpNOTP)
}

func (e *endpoints) SignInNOTP() string {
	return path.Join(e.version, e.auth.signInNOTP)
}

func (e *endpoints) SignUpOrInNOTP() string {
	return path.Join(e.version, e.auth.signUpOrInNOTP)
}

func (e *endpoints) UpdateUserNOTP() string {
	return path.Join(e.version, e.auth.updateUserNOTP)
}

func (e *endpoints) GetNOTPSession() string {
	return path.Join(e.version, e.auth.getNOTPSession)
}

func (e *endpoints) VerifyCode() string {
	return path.Join(e.version, e.auth.verifyCode)
}

func (e *endpoints) VerifyTOTPCode() string {
	return path.Join(e.version, e.auth.verifyTOTPCode)
}

func (e *endpoints) SignUpPassword() string {
	return path.Join(e.version, e.auth.signUpPassword)
}

func (e *endpoints) SignInPassword() string {
	return path.Join(e.version, e.auth.signInPassword)
}

func (e *endpoints) SendResetPassword() string {
	return path.Join(e.version, e.auth.sendResetPassword)
}

func (e *endpoints) UpdateUserPassword() string {
	return path.Join(e.version, e.auth.updateUserPassword)
}

func (e *endpoints) ReplaceUserPassword() string {
	return path.Join(e.version, e.auth.replaceUserPassword)
}

func (e *endpoints) PasswordPolicy() string {
	return path.Join(e.version, e.auth.passwordPolicy)
}

func (e *endpoints) SignInMagicLink() string {
	return path.Join(e.version, e.auth.signInMagicLink)
}

func (e *endpoints) SignUpMagicLink() string {
	return path.Join(e.version, e.auth.signUpMagicLink)
}

func (e *endpoints) SignUpOrInMagicLink() string {
	return path.Join(e.version, e.auth.signUpOrInMagicLink)
}

func (e *endpoints) VerifyMagicLink() string {
	return path.Join(e.version, e.auth.verifyMagicLink)
}

func (e *endpoints) SignInEnchantedLink() string {
	return path.Join(e.version, e.auth.signInEnchantedLink)
}

func (e *endpoints) SignUpEnchantedLink() string {
	return path.Join(e.version, e.auth.signUpEnchantedLink)
}

func (e *endpoints) SignUpOrInEnchantedLink() string {
	return path.Join(e.version, e.auth.signUpOrInEnchantedLink)
}

func (e *endpoints) UpdateUserEmailEnchantedlink() string {
	return path.Join(e.version, e.auth.updateUserEmailEnchantedLink)
}

func (e *endpoints) UpdateUserPhoneEnchantedlink() string {
	return path.Join(e.version, e.auth.updateUserPhoneEnchantedLink)
}

func (e *endpoints) VerifyEnchantedLink() string {
	return path.Join(e.version, e.auth.verifyEnchantedLink)
}

func (e *endpoints) GetEnchantedLinkSession() string {
	return path.Join(e.version, e.auth.getEnchantedLinkSession)
}

func (e *endpoints) OAuthSignUpOrIn() string {
	return path.Join(e.version, e.auth.oauthSignUpOrIn)
}

func (e *endpoints) OAuthSignIn() string {
	return path.Join(e.version, e.auth.oauthSignIn)
}

func (e *endpoints) OAuthSignUp() string {
	return path.Join(e.version, e.auth.oauthSignUp)
}

func (e *endpoints) OAuthUpdateUser() string {
	return path.Join(e.version, e.auth.oauthUpdateUser)
}

func (e *endpoints) ExchangeTokenOAuth() string {
	return path.Join(e.version, e.auth.exchangeTokenOAuth)
}

/* Deprecated (use SSOStart(..) instead) */
func (e *endpoints) SAMLStart() string {
	return path.Join(e.version, e.auth.samlStart)
}

/* Deprecated (use ExchangeTokenSSO(..) instead) */
func (e *endpoints) ExchangeTokenSAML() string {
	return path.Join(e.version, e.auth.exchangeTokenSAML)
}

func (e *endpoints) SSOStart() string {
	return path.Join(e.version, e.auth.ssoStart)
}

func (e *endpoints) ExchangeTokenSSO() string {
	return path.Join(e.version, e.auth.exchangeTokenSSO)
}

func (e *endpoints) WebAuthnSignUpStart() string {
	return path.Join(e.version, e.auth.webauthnSignUpStart)
}

func (e *endpoints) WebAuthnSignUpFinish() string {
	return path.Join(e.version, e.auth.webauthnSignUpFinish)
}

func (e *endpoints) WebAuthnSignInStart() string {
	return path.Join(e.version, e.auth.webauthnSignInStart)
}

func (e *endpoints) WebAuthnSignInFinish() string {
	return path.Join(e.version, e.auth.webauthnSignInFinish)
}

func (e *endpoints) WebAuthnSignUpOrInStart() string {
	return path.Join(e.version, e.auth.webauthnSignUpOrInStart)
}

func (e *endpoints) WebAuthnUpdateUserDeviceStart() string {
	return path.Join(e.version, e.auth.webauthnUpdateStart)
}

func (e *endpoints) WebAuthnUpdateUserDeviceFinish() string {
	return path.Join(e.version, e.auth.webauthnUpdateFinish)
}

func (e *endpoints) Logout() string {
	return path.Join(e.version, e.logout)
}

func (e *endpoints) LogoutAll() string {
	return path.Join(e.version, e.logoutAll)
}

func (e *endpoints) Me() string {
	return path.Join(e.version, e.me)
}

func (e *endpoints) MeTenants() string {
	return path.Join(e.version, e.meTenants)
}

func (e *endpoints) History() string {
	return path.Join(e.version, e.history)
}

func (e *endpoints) GetKeys() string {
	return path.Join(e.versionV2, e.keys)
}

func (e *endpoints) GetKeysV3() string {
	return path.Join(e.versionV3, e.keys)
}

func (e *endpoints) RefreshToken() string {
	return path.Join(e.version, e.refresh)
}

func (e *endpoints) SelectTenant() string {
	return path.Join(e.version, e.selectTenant)
}

func (e *endpoints) UpdateUserEmailMagiclink() string {
	return path.Join(e.version, e.auth.updateUserEmailMagicLink)
}

func (e *endpoints) UpdateUserEmailOTP() string {
	return path.Join(e.version, e.auth.updateUserEmailOTP)
}

func (e *endpoints) UpdateUserPhoneMagicLink() string {
	return path.Join(e.version, e.auth.updateUserPhoneMagicLink)
}

func (e *endpoints) UpdateUserPhoneOTP() string {
	return path.Join(e.version, e.auth.updateUserPhoneOTP)
}

func (e *endpoints) ExchangeAccessKey() string {
	return path.Join(e.version, e.auth.exchangeAccessKey)
}

func (e *endpoints) ManagementTenantCreate() string {
	return path.Join(e.version, e.mgmt.tenantCreate)
}

func (e *endpoints) ManagementTenantUpdate() string {
	return path.Join(e.version, e.mgmt.tenantUpdate)
}

func (e *endpoints) ManagementTenantPatch() string {
	return path.Join(e.version, e.mgmt.tenantPatch)
}

func (e *endpoints) ManagementTenantDelete() string {
	return path.Join(e.version, e.mgmt.tenantDelete)
}

func (e *endpoints) ManagementTenantLoad() string {
	return path.Join(e.version, e.mgmt.tenantLoad)
}

func (e *endpoints) ManagementTenantLoadAll() string {
	return path.Join(e.version, e.mgmt.tenantLoadAll)
}

func (e *endpoints) ManagementTenantSearchAll() string {
	return path.Join(e.version, e.mgmt.tenantSearchAll)
}

func (e *endpoints) ManagementTenantSettings() string {
	return path.Join(e.version, e.mgmt.tenantSettings)
}

func (e *endpoints) ManagementTenantUpdateDefaultRoles() string {
	return path.Join(e.version, e.mgmt.tenantUpdateDefaultRoles)
}

func (e *endpoints) ManagementTenantGenerateSSOConfigurationLink() string {
	return path.Join(e.versionV2, e.mgmt.tenantGenerateSSOConfigurationLink)
}

func (e *endpoints) ManagementTenantRevokeSSOConfigurationLink() string {
	return path.Join(e.version, e.mgmt.tenantRevokeSSOConfigurationLink)
}

func (e *endpoints) ManagementTenantDomainVerificationRecord() string {
	return path.Join(e.version, e.mgmt.tenantDomainVerificationRecord)
}

func (e *endpoints) ManagementTenantVerifyDomain() string {
	return path.Join(e.version, e.mgmt.tenantVerifyDomain)
}

func (e *endpoints) ManagementSSOApplicationOIDCCreate() string {
	return path.Join(e.version, e.mgmt.ssoApplicationOIDCCreate)
}

func (e *endpoints) ManagementSSOApplicationSAMLCreate() string {
	return path.Join(e.version, e.mgmt.ssoApplicationSAMLCreate)
}

func (e *endpoints) ManagementSSOApplicationOIDCUpdate() string {
	return path.Join(e.version, e.mgmt.ssoApplicationOIDCUpdate)
}

func (e *endpoints) ManagementSSOApplicationSAMLUpdate() string {
	return path.Join(e.version, e.mgmt.ssoApplicationSAMLUpdate)
}

func (e *endpoints) ManagementSSOApplicationWSFedCreate() string {
	return path.Join(e.version, e.mgmt.ssoApplicationWSFedCreate)
}

func (e *endpoints) ManagementSSOApplicationWSFedUpdate() string {
	return path.Join(e.version, e.mgmt.ssoApplicationWSFedUpdate)
}

func (e *endpoints) ManagementSSOApplicationDelete() string {
	return path.Join(e.version, e.mgmt.ssoApplicationDelete)
}

func (e *endpoints) ManagementSSOApplicationLoad() string {
	return path.Join(e.version, e.mgmt.ssoApplicationLoad)
}

func (e *endpoints) ManagementSSOApplicationLoadAll() string {
	return path.Join(e.version, e.mgmt.ssoApplicationLoadAll)
}

func (e *endpoints) ManagementSSOApplicationSecret() string {
	return path.Join(e.version, e.mgmt.ssoApplicationSecret)
}

func (e *endpoints) ManagementSSOApplicationSecretAdd() string {
	return path.Join(e.version, e.mgmt.ssoApplicationSecretAdd)
}

func (e *endpoints) ManagementSSOApplicationSecretRevoke() string {
	return path.Join(e.version, e.mgmt.ssoApplicationSecretRevoke)
}

func (e *endpoints) ManagementSSOApplicationRotate() string {
	return path.Join(e.version, e.mgmt.ssoApplicationRotate)
}

func (e *endpoints) ManagementSSOApplicationCreateCustomAttributes() string {
	return path.Join(e.version, e.mgmt.ssoApplicationCreateCustomAttributes)
}

func (e *endpoints) ManagementSSOApplicationDeleteCustomAttributes() string {
	return path.Join(e.version, e.mgmt.ssoApplicationDeleteCustomAttributes)
}

func (e *endpoints) ManagementSSOApplicationCustomAttributes() string {
	return path.Join(e.version, e.mgmt.ssoApplicationCustomAttributes)
}

func (e *endpoints) ManagementUserCreate() string {
	return path.Join(e.version, e.mgmt.userCreate)
}

func (e *endpoints) ManagementTestUserCreate() string {
	return path.Join(e.version, e.mgmt.testUserCreate)
}

func (e *endpoints) ManagementUserCreateBatch() string {
	return path.Join(e.version, e.mgmt.userCreateBatch)
}

func (e *endpoints) ManagementUserUpdate() string {
	return path.Join(e.version, e.mgmt.userUpdate)
}

func (e *endpoints) ManagementUserPatch() string {
	return path.Join(e.version, e.mgmt.userPatch)
}
func (e *endpoints) ManagementUserPatchBatch() string {
	return path.Join(e.version, e.mgmt.userPatchBatch)
}

func (e *endpoints) ManagementUserDelete() string {
	return path.Join(e.version, e.mgmt.userDelete)
}

func (e *endpoints) ManagementUserDeleteBatch() string {
	return path.Join(e.version, e.mgmt.userDeleteBatch)
}

func (e *endpoints) ManagementUserDeleteAllTestUsers() string {
	return path.Join(e.version, e.mgmt.userDeleteAllTestUsers)
}

func (e *endpoints) ManagementUserImport() string {
	return path.Join(e.version, e.mgmt.userImport)
}

func (e *endpoints) ManagementUserLoad() string {
	return path.Join(e.version, e.mgmt.userLoad)
}

func (e *endpoints) ManagementUsersLoad() string {
	return path.Join(e.version, e.mgmt.usersLoad)
}

func (e *endpoints) ManagementUserSearchAll() string {
	return path.Join(e.versionV2, e.mgmt.userSearchAll)
}

func (e *endpoints) ManagementTestUserSearchAll() string {
	return path.Join(e.versionV2, e.mgmt.testUserSearchAll)
}

func (e *endpoints) ManagementUserUpdateStatus() string {
	return path.Join(e.version, e.mgmt.userUpdateStatus)
}

func (e *endpoints) ManagementUserUpdateLoginID() string {
	return path.Join(e.version, e.mgmt.userUpdateLoginID)
}

func (e *endpoints) ManagementUserUpdateEmail() string {
	return path.Join(e.version, e.mgmt.userUpdateEmail)
}

func (e *endpoints) ManagementUserUpdatePhone() string {
	return path.Join(e.version, e.mgmt.userUpdatePhone)
}

func (e *endpoints) ManagementUserUpdateRecoveryEmail() string {
	return path.Join(e.version, e.mgmt.userUpdateRecoveryEmail)
}

func (e *endpoints) ManagementUserUpdateRecoveryPhone() string {
	return path.Join(e.version, e.mgmt.userUpdateRecoveryPhone)
}

func (e *endpoints) ManagementUserCustomAttributes() string {
	return path.Join(e.version, e.mgmt.userCustomAttributes)
}

func (e *endpoints) ManagementUserCustomAttributeCreate() string {
	return path.Join(e.version, e.mgmt.userCustomAttributeCreate)
}

func (e *endpoints) ManagementUserCustomAttributeDelete() string {
	return path.Join(e.version, e.mgmt.userCustomAttributeDelete)
}

func (e *endpoints) ManagementUserUpdateDisplayName() string {
	return path.Join(e.version, e.mgmt.userUpdateName)
}

func (e *endpoints) ManagementUserUpdatePicture() string {
	return path.Join(e.version, e.mgmt.userUpdatePicture)
}

func (e *endpoints) ManagementUserUpdateCustomAttribute() string {
	return path.Join(e.version, e.mgmt.userUpdateCustomAttribute)
}

func (e *endpoints) ManagementUserAddTenant() string {
	return path.Join(e.version, e.mgmt.userAddTenant)
}

func (e *endpoints) ManagementUserRemoveTenant() string {
	return path.Join(e.version, e.mgmt.userRemoveTenant)
}

func (e *endpoints) ManagementUserAddFamilies() string {
	return path.Join(e.version, e.mgmt.userAddFamilies)
}

func (e *endpoints) ManagementUserRemoveFamilies() string {
	return path.Join(e.version, e.mgmt.userRemoveFamilies)
}

func (e *endpoints) ManagementUserFamilyScopedCustomAttributes() string {
	return path.Join(e.version, e.mgmt.userFamilyScopedCustomAttributes)
}

func (e *endpoints) ManagementUserFamilyScopedCustomAttributeCreate() string {
	return path.Join(e.version, e.mgmt.userFamilyScopedCustomAttributeCreate)
}

func (e *endpoints) ManagementUserFamilyScopedCustomAttributeDelete() string {
	return path.Join(e.version, e.mgmt.userFamilyScopedCustomAttributeDelete)
}

func (e *endpoints) ManagementUserSetRole() string {
	return path.Join(e.version, e.mgmt.userSetRole)
}

func (e *endpoints) ManagementUserAddRole() string {
	return path.Join(e.versionV2, e.mgmt.userAddRole)
}

func (e *endpoints) ManagementUserRemoveRole() string {
	return path.Join(e.version, e.mgmt.userRemoveRole)
}

func (e *endpoints) ManagementUserAddSSOApps() string {
	return path.Join(e.version, e.mgmt.userAddSsoApps)
}

func (e *endpoints) ManagementUserSetSSOApps() string {
	return path.Join(e.version, e.mgmt.userSetSsoApps)
}

func (e *endpoints) ManagementUserRemoveSSOApps() string {
	return path.Join(e.version, e.mgmt.userRemoveSsoApps)
}

// Deprecated
func (e *endpoints) ManagementUserSetPassword() string {
	return path.Join(e.version, e.mgmt.userSetPassword)
}

func (e *endpoints) ManagementUserSetTemporaryPassword() string {
	return path.Join(e.version, e.mgmt.userSetTemporaryPassword)
}

func (e *endpoints) ManagementUserSetActivePassword() string {
	return path.Join(e.version, e.mgmt.userSetActivePassword)
}

func (e *endpoints) ManagementUserExpirePassword() string {
	return path.Join(e.version, e.mgmt.userExpirePassword)
}

func (e *endpoints) ManagementUserRemoveAllPasskeys() string {
	return path.Join(e.version, e.mgmt.userRemoveAllPasskeys)
}

func (e *endpoints) ManagementUserRemovePasskey() string {
	return path.Join(e.version, e.mgmt.userRemovePasskey)
}

func (e *endpoints) ManagementUserListPasskeys() string {
	return path.Join(e.version, e.mgmt.userListPasskeys)
}

func (e *endpoints) ManagementUserListLastTenants() string {
	return path.Join(e.version, e.mgmt.userListLastTenants)
}

func (e *endpoints) ManagementUserSetLastTenant() string {
	return path.Join(e.version, e.mgmt.userSetLastTenant)
}

func (e *endpoints) ManagementUserDeleteLastTenant() string {
	return path.Join(e.version, e.mgmt.userDeleteLastTenant)
}

func (e *endpoints) ManagementUserRemoveTOTPSeed() string {
	return path.Join(e.version, e.mgmt.userRemoveTOTPSeed)
}

func (e *endpoints) ManagementUserRemoveRecoveryCodes() string {
	return path.Join(e.version, e.mgmt.userRemoveRecoveryCodes)
}

func (e *endpoints) ManagementUserListTrustedDevices() string {
	return path.Join(e.version, e.mgmt.userListTrustedDevices)
}

func (e *endpoints) ManagementUserRemoveTrustedDevices() string {
	return path.Join(e.version, e.mgmt.userRemoveTrustedDevices)
}

func (e *endpoints) ManagementUserGetProviderToken() string {
	return path.Join(e.version, e.mgmt.userGetProviderToken)
}

func (e *endpoints) ManagementUserLogoutAllDevices() string {
	return path.Join(e.version, e.mgmt.userLogoutAllDevices)
}

func (e *endpoints) ManagementUserLogoutSessions() string {
	return path.Join(e.version, e.mgmt.userLogoutSessions)
}

func (e *endpoints) ManagementUserLogoutSessionsList() string {
	return path.Join(e.version, e.mgmt.userLogoutSessionsList)
}

func (e *endpoints) ManagementUserLogoutSessionsDelete() string {
	return path.Join(e.version, e.mgmt.userLogoutSessionsDelete)
}

func (e *endpoints) ManagementUserGenerateOTPForTest() string {
	return path.Join(e.version, e.mgmt.userGenerateOTPForTest)
}

func (e *endpoints) ManagementUserGenerateMagicLinkForTest() string {
	return path.Join(e.version, e.mgmt.userGenerateMagicLinkForTest)
}

func (e *endpoints) ManagementUserGenerateEnchantedLinkForTest() string {
	return path.Join(e.version, e.mgmt.userGenerateEnchantedLinkForTest)
}

func (e *endpoints) ManagementUserHistory() string {
	return path.Join(e.version, e.mgmt.userHistory)
}

func (e *endpoints) ManagementAccessKeyCreate() string {
	return path.Join(e.version, e.mgmt.accessKeyCreate)
}

func (e *endpoints) ManagementAccessKeyLoad() string {
	return path.Join(e.version, e.mgmt.accessKeyLoad)
}

func (e *endpoints) ManagementAccessKeySearchAll() string {
	return path.Join(e.version, e.mgmt.accessKeySearchAll)
}

func (e *endpoints) ManagementAccessKeyUpdate() string {
	return path.Join(e.version, e.mgmt.accessKeyUpdate)
}

func (e *endpoints) ManagementAccessKeyDeactivate() string {
	return path.Join(e.version, e.mgmt.accessKeyDeactivate)
}

func (e *endpoints) ManagementAccessKeyDeactivateBatch() string {
	return path.Join(e.version, e.mgmt.accessKeyDeactivateBatch)
}

func (e *endpoints) ManagementAccessKeyActivate() string {
	return path.Join(e.version, e.mgmt.accessKeyActivate)
}

func (e *endpoints) ManagementAccessKeyActivateBatch() string {
	return path.Join(e.version, e.mgmt.accessKeyActivateBatch)
}

func (e *endpoints) ManagementAccessKeyDelete() string {
	return path.Join(e.version, e.mgmt.accessKeyDelete)
}

func (e *endpoints) ManagementAccessKeyDeleteBatch() string {
	return path.Join(e.version, e.mgmt.accessKeyDeleteBatch)
}

func (e *endpoints) ManagementAccessKeyRotate() string {
	return path.Join(e.version, e.mgmt.accessKeyRotate)
}

func (e *endpoints) ManagementSCIMKeyCreate() string {
	return path.Join(e.version, e.mgmt.scimKeyCreate)
}

func (e *endpoints) ManagementSCIMKeyRotate() string {
	return path.Join(e.version, e.mgmt.scimKeyRotate)
}

func (e *endpoints) ManagementSCIMKeyUpdate() string {
	return path.Join(e.version, e.mgmt.scimKeyUpdate)
}

func (e *endpoints) ManagementSCIMKeyRevoke() string {
	return path.Join(e.version, e.mgmt.scimKeyRevoke)
}

func (e *endpoints) ManagementSCIMKeyActivate() string {
	return path.Join(e.version, e.mgmt.scimKeyActivate)
}

func (e *endpoints) ManagementSCIMKeyLoad() string {
	return path.Join(e.version, e.mgmt.scimKeyLoad)
}

func (e *endpoints) ManagementSSOLoadSettings() string {
	return path.Join(e.versionV2, e.mgmt.ssoLoadSettings)
}

func (e *endpoints) ManagementSSOLoadAllSettings() string {
	return path.Join(e.versionV2, e.mgmt.ssoLoadAllSettings)
}

func (e *endpoints) ManagementNewSSOSettings() string {
	return path.Join(e.version, e.mgmt.ssoSettingsNew)
}

func (e *endpoints) ManagementSSOAuthType() string {
	return path.Join(e.version, e.mgmt.ssoAuthType)
}

func (e *endpoints) ManagementSSOSAMLSettings() string {
	return path.Join(e.version, e.mgmt.ssoSAMLSettings)
}

func (e *endpoints) ManagementSSOSAMLSettingsByMetadata() string {
	return path.Join(e.version, e.mgmt.ssoSAMLSettingsByMetadata)
}

func (e *endpoints) ManagementSSORedirectURL() string {
	return path.Join(e.version, e.mgmt.ssoRedirectURL)
}

func (e *endpoints) ManagementSSOOIDCSettings() string {
	return path.Join(e.version, e.mgmt.ssoOIDCSettings)
}

func (e *endpoints) ManagementXAASettings() string {
	return path.Join(e.version, e.mgmt.ssoXAASettings)
}

func (e *endpoints) ManagementXAALoadAllSettings() string {
	return path.Join(e.version, e.mgmt.ssoXAALoadAllSettings)
}

// // Deprecated
func (e *endpoints) ManagementSSOSettings() string {
	return path.Join(e.version, e.mgmt.ssoSettings)
}

func (e *endpoints) ManagementSSOMetadata() string {
	return path.Join(e.version, e.mgmt.ssoMetadata)
}

func (e *endpoints) ManagementSSOMapping() string {
	return path.Join(e.version, e.mgmt.ssoMapping)
}

func (e *endpoints) ManagementSSORecalculateMappings() string {
	return path.Join(e.version, e.mgmt.ssoRecalculateMappings)
}

func (e *endpoints) ManagementPasswordSettings() string {
	return path.Join(e.version, e.mgmt.passwordSettings)
}

func (e *endpoints) ManagementUpdateJWT() string {
	return path.Join(e.version, e.mgmt.updateJWT)
}

func (e *endpoints) ManagementImpersonate() string {
	return path.Join(e.version, e.mgmt.impersonate)
}

func (e *endpoints) ManagementImpersonateStepup() string {
	return path.Join(e.version, e.mgmt.impersonateStepup)
}

func (e *endpoints) ManagementStopImpersonation() string {
	return path.Join(e.version, e.mgmt.stopImpersonation)
}

func (e *endpoints) ManagementSignIn() string {
	return path.Join(e.version, e.mgmt.mgmtSignIn)
}

func (e *endpoints) ManagementSignUp() string {
	return path.Join(e.version, e.mgmt.mgmtSignUp)
}

func (e *endpoints) ManagementSignUpOrIn() string {
	return path.Join(e.version, e.mgmt.mgmtSignUpOrIn)
}

func (e *endpoints) Anonymous() string {
	return path.Join(e.version, e.mgmt.anonymous)
}

func (e *endpoints) ManagementGenerateSigninEmbeddedLink() string {
	return path.Join(e.version, e.mgmt.userCreateSigninEmbeddedLink)
}

func (e *endpoints) ManagementGenerateSignUpEmbeddedLink() string {
	return path.Join(e.version, e.mgmt.userCreateSignUpEmbeddedLink)
}

func (e *endpoints) ManagementPermissionCreate() string {
	return path.Join(e.version, e.mgmt.permissionCreate)
}

func (e *endpoints) ManagementPermissionCreateBatch() string {
	return path.Join(e.version, e.mgmt.permissionCreateBatch)
}

func (e *endpoints) ManagementPermissionUpdate() string {
	return path.Join(e.version, e.mgmt.permissionUpdate)
}

func (e *endpoints) ManagementPermissionUpdateBatch() string {
	return path.Join(e.version, e.mgmt.permissionUpdateBatch)
}

func (e *endpoints) ManagementPermissionDelete() string {
	return path.Join(e.version, e.mgmt.permissionDelete)
}

func (e *endpoints) ManagementPermissionDeleteBatch() string {
	return path.Join(e.version, e.mgmt.permissionDeleteBatch)
}

func (e *endpoints) ManagementPermissionLoadAll() string {
	return path.Join(e.version, e.mgmt.permissionLoadAll)
}

func (e *endpoints) ManagementRoleCreate() string {
	return path.Join(e.version, e.mgmt.roleCreate)
}

func (e *endpoints) ManagementRoleCreateBatch() string {
	return path.Join(e.version, e.mgmt.roleCreateBatch)
}

func (e *endpoints) ManagementRoleUpdate() string {
	return path.Join(e.version, e.mgmt.roleUpdate)
}

func (e *endpoints) ManagementRoleUpdateBatch() string {
	return path.Join(e.version, e.mgmt.roleUpdateBatch)
}

func (e *endpoints) ManagementRoleDelete() string {
	return path.Join(e.version, e.mgmt.roleDelete)
}

func (e *endpoints) ManagementRoleDeleteBatch() string {
	return path.Join(e.version, e.mgmt.roleDeleteBatch)
}

func (e *endpoints) ManagementRoleLoadAll() string {
	return path.Join(e.version, e.mgmt.roleLoadAll)
}

func (e *endpoints) ManagementRoleSearch() string {
	return path.Join(e.version, e.mgmt.roleSearch)
}

func (e *endpoints) ManagementGroupLoadAllGroups() string {
	return path.Join(e.version, e.mgmt.groupLoadAllGroups)
}

func (e *endpoints) ManagementGroupLoadAllGroupsForMember() string {
	return path.Join(e.version, e.mgmt.groupLoadAllGroupsForMember)
}

func (e *endpoints) ManagementGroupLoadAllGroupMembers() string {
	return path.Join(e.version, e.mgmt.groupLoadAllGroupMembers)
}

func (e *endpoints) ManagementGroupCreate() string {
	return path.Join(e.version, e.mgmt.groupCreate)
}

func (e *endpoints) ManagementGroupUpdate() string {
	return path.Join(e.version, e.mgmt.groupUpdate)
}

func (e *endpoints) ManagementGroupDelete() string {
	return path.Join(e.version, e.mgmt.groupDelete)
}

func (e *endpoints) ManagementGroupAddMembers() string {
	return path.Join(e.version, e.mgmt.groupAddMembers)
}

func (e *endpoints) ManagementGroupRemoveMembers() string {
	return path.Join(e.version, e.mgmt.groupRemoveMembers)
}

func (e *endpoints) ManagementGroupAddRoles() string {
	return path.Join(e.version, e.mgmt.groupAddRoles)
}

func (e *endpoints) ManagementGroupRemoveRoles() string {
	return path.Join(e.version, e.mgmt.groupRemoveRoles)
}

func (e *endpoints) ManagementGroupImport() string {
	return path.Join(e.version, e.mgmt.groupImport)
}

func (e *endpoints) ManagementRunManagementFlow() string {
	return path.Join(e.version, e.mgmt.runManagementFlow)
}

func (e *endpoints) ManagementRunManagementFlowAsync() string {
	return path.Join(e.version, e.mgmt.runManagementFlowAsync)
}

func (e *endpoints) ManagementGetManagementFlowAsyncResult() string {
	return path.Join(e.version, e.mgmt.getManagementFlowAsyncResult)
}

func (e *endpoints) ManagementListFlows() string {
	return path.Join(e.version, e.mgmt.listFlows)
}

func (e *endpoints) ManagementDeleteFlows() string {
	return path.Join(e.version, e.mgmt.deleteFlows)
}

func (e *endpoints) ManagementFlowExport() string {
	return path.Join(e.versionV2, e.mgmt.flowExport)
}

func (e *endpoints) ManagementFlowImport() string {
	return path.Join(e.versionV2, e.mgmt.flowImport)
}

func (e *endpoints) ManagementThemeExport() string {
	return path.Join(e.versionV2, e.mgmt.themeExport)
}

func (e *endpoints) ManagementThemeImport() string {
	return path.Join(e.versionV2, e.mgmt.themeImport)
}

func (e *endpoints) ManagementProjectsList() string {
	return path.Join(e.version, e.mgmt.projectsList)
}

func (e *endpoints) ManagementProjectClone() string {
	return path.Join(e.version, e.mgmt.projectClone)
}

func (e *endpoints) ManagementProjectUpdateName() string {
	return path.Join(e.version, e.mgmt.projectUpdateName)
}

func (e *endpoints) ManagementProjectUpdateTags() string {
	return path.Join(e.version, e.mgmt.projectUpdateTags)
}

func (e *endpoints) ManagementProjectDelete() string {
	return path.Join(e.version, e.mgmt.projectDelete)
}

func (e *endpoints) ManagementProjectExportSnapshot() string {
	return path.Join(e.version, e.mgmt.projectExportSnapshot)
}

func (e *endpoints) ManagementProjectImportSnapshot() string {
	return path.Join(e.version, e.mgmt.projectImportSnapshot)
}

func (e *endpoints) ManagementProjectImportSnapshotAsync() string {
	return path.Join(e.version, e.mgmt.projectImportAsync)
}

func (e *endpoints) ManagementProjectValidateSnapshot() string {
	return path.Join(e.version, e.mgmt.projectValidateSnapshot)
}

func (e *endpoints) ManagementProjectSignKeyRotate() string {
	return path.Join(e.version, e.mgmt.projectSignKeyRotate)
}

func (e *endpoints) ManagementProjectSignKeyCreateAdditional() string {
	return path.Join(e.version, e.mgmt.projectSignKeyAdd)
}

func (e *endpoints) ManagementProjectSignKeyRevoke() string {
	return path.Join(e.version, e.mgmt.projectSignKeyRevoke)
}

func (e *endpoints) ManagementProjectSignKeyList() string {
	return path.Join(e.version, e.mgmt.projectSignKeyList)
}

func (e *endpoints) ManagementAuditSearch() string {
	return path.Join(e.version, e.mgmt.auditSearch)
}

func (e *endpoints) ManagementAuditCreate() string {
	return path.Join(e.version, e.mgmt.auditCreate)
}

func (e *endpoints) ManagementAuditWebhookCreate() string {
	return path.Join(e.versionV2, e.mgmt.auditWebhookCreate)
}

func (e *endpoints) ManagementAnalyticsSearch() string {
	return path.Join(e.version, e.mgmt.analyticsSearch)
}

func (e *endpoints) ManagementAuthzSchemaSave() string {
	return path.Join(e.version, e.mgmt.authzSchemaSave)
}

func (e *endpoints) ManagementAuthzSchemaDelete() string {
	return path.Join(e.version, e.mgmt.authzSchemaDelete)
}

func (e *endpoints) ManagementAuthzSchemaLoad() string {
	return path.Join(e.version, e.mgmt.authzSchemaLoad)
}

func (e *endpoints) ManagementAuthzNSSave() string {
	return path.Join(e.version, e.mgmt.authzNSSave)
}

func (e *endpoints) ManagementAuthzNSDelete() string {
	return path.Join(e.version, e.mgmt.authzNSDelete)
}

func (e *endpoints) ManagementAuthzRDSave() string {
	return path.Join(e.version, e.mgmt.authzRDSave)
}

func (e *endpoints) ManagementAuthzRDDelete() string {
	return path.Join(e.version, e.mgmt.authzRDDelete)
}

func (e *endpoints) ManagementAuthzRECreate() string {
	return path.Join(e.version, e.mgmt.authzRECreate)
}

func (e *endpoints) ManagementAuthzREDelete() string {
	return path.Join(e.version, e.mgmt.authzREDelete)
}

func (e *endpoints) ManagementAuthzREDeleteResources() string {
	return path.Join(e.version, e.mgmt.authzREDeleteResources)
}

func (e *endpoints) ManagementAuthzREHasRelations() string {
	return path.Join(e.version, e.mgmt.authzREHasRelations)
}

func (e *endpoints) ManagementAuthzREWho() string {
	return path.Join(e.version, e.mgmt.authzREWho)
}

func (e *endpoints) ManagementAuthzREResource() string {
	return path.Join(e.version, e.mgmt.authzREResource)
}

func (e *endpoints) ManagementAuthzRETargets() string {
	return path.Join(e.version, e.mgmt.authzRETargets)
}

func (e *endpoints) ManagementAuthzRETargetAll() string {
	return path.Join(e.version, e.mgmt.authzRETargetAll)
}

func (e *endpoints) ManagementAuthzRETargetWithRelation() string {
	return path.Join(e.version, e.mgmt.authzRETargetWithRelation)
}

func (e *endpoints) ManagementAuthzGetModified() string {
	return path.Join(e.version, e.mgmt.authzGetModified)
}

func (e *endpoints) ManagementFGASaveSchema() string {
	return path.Join(e.version, e.mgmt.fgaSaveSchema)
}

func (e *endpoints) ManagementFGASchemaDryRun() string {
	return path.Join(e.version, e.mgmt.fgaSchemaDryRun)
}

func (e *endpoints) ManagementFGALoadSchema() string {
	return path.Join(e.version, e.mgmt.fgaLoadSchema)
}

func (e *endpoints) ManagementFGACreateRelations() string {
	return path.Join(e.version, e.mgmt.fgaCreateRelations)
}

func (e *endpoints) ManagementFGADeleteRelations() string {
	return path.Join(e.version, e.mgmt.fgaDeleteRelations)
}

func (e *endpoints) ManagementFGALoadMappableSchema() string {
	return path.Join(e.version, e.mgmt.fgaLoadMappableSchema)
}

func (e *endpoints) ManagementFGASearchMappableResources() string {
	return path.Join(e.version, e.mgmt.fgaSearchMappableResources)
}

func (e *endpoints) ManagementFGACheck() string {
	return path.Join(e.version, e.mgmt.fgaCheck)
}

func (e *endpoints) ManagementFGAResourcesLoad() string {
	return path.Join(e.version, e.mgmt.fgaResourcesLoad)
}

func (e *endpoints) ManagementFGAResourcesSave() string {
	return path.Join(e.version, e.mgmt.fgaResourcesSave)
}

func (e *endpoints) ManagementOutboundApplicationCreate() string {
	return path.Join(e.version, e.mgmt.outboundApplicationCreate)
}

func (e *endpoints) ManagementOutboundApplicationUpdate() string {
	return path.Join(e.version, e.mgmt.outboundApplicationUpdate)
}

func (e *endpoints) ManagementOutboundApplicationDelete() string {
	return path.Join(e.version, e.mgmt.outboundApplicationDelete)
}

func (e *endpoints) ManagementOutboundApplicationLoad() string {
	return path.Join(e.version, e.mgmt.outboundApplicationLoad)
}

func (e *endpoints) ManagementOutboundApplicationLoadAll() string {
	return path.Join(e.version, e.mgmt.outboundApplicationLoadAll)
}

func (e *endpoints) ManagementOutboundApplicationFetchUserToken() string {
	return path.Join(e.version, e.mgmt.outboundApplicationFetchUserToken)
}

func (e *endpoints) ManagementOutboundApplicationDeleteUserTokens() string {
	return path.Join(e.version, e.mgmt.outboundApplicationDeleteUserTokens)
}

func (e *endpoints) ManagementOutboundApplicationDeleteTokenByID() string {
	return path.Join(e.version, e.mgmt.outboundApplicationDeleteTokenByID)
}

func (e *endpoints) ManagementOutboundApplicationListAppsWithUserToken() string {
	return path.Join(e.version, e.mgmt.outboundApplicationListAppsWithUserToken)
}

func (e *endpoints) ManagementOutboundApplicationFetchLatestUserToken() string {
	return path.Join(e.version, e.mgmt.outboundApplicationFetchLatestUserToken)
}

func (e *endpoints) ManagementOutboundApplicationFetchTenantToken() string {
	return path.Join(e.version, e.mgmt.outboundApplicationFetchTenantToken)
}

func (e *endpoints) ManagementOutboundApplicationFetchLatestTenantToken() string {
	return path.Join(e.version, e.mgmt.outboundApplicationFetchLatestTenantToken)
}

func (e *endpoints) ManagementOutboundApplicationUploadUserAPIKey() string {
	return path.Join(e.version, e.mgmt.outboundApplicationUploadUserAPIKey)
}

func (e *endpoints) ManagementOutboundApplicationUploadTenantAPIKey() string {
	return path.Join(e.version, e.mgmt.outboundApplicationUploadTenantAPIKey)
}

func (e *endpoints) ManagementOutboundApplicationUploadUserToken() string {
	return path.Join(e.version, e.mgmt.outboundApplicationUploadUserToken)
}

func (e *endpoints) ManagementOutboundApplicationUploadTenantToken() string {
	return path.Join(e.version, e.mgmt.outboundApplicationUploadTenantToken)
}

func (e *endpoints) ManagementOutboundApplicationBatchUploadUserTokens() string {
	return path.Join(e.version, e.mgmt.outboundApplicationBatchUploadUserTokens)
}

func (e *endpoints) ManagementOutboundApplicationBatchUploadTenantTokens() string {
	return path.Join(e.version, e.mgmt.outboundApplicationBatchUploadTenantTokens)
}

func (e *endpoints) ManagementThirdPartyApplicationCreate() string {
	return path.Join(e.versionV2, e.mgmt.thirdPartyApplicationCreate)
}

func (e *endpoints) ManagementThirdPartyApplicationUpdate() string {
	return path.Join(e.versionV2, e.mgmt.thirdPartyApplicationUpdate)
}

func (e *endpoints) ManagementThirdPartyApplicationDelete() string {
	return path.Join(e.version, e.mgmt.thirdPartyApplicationDelete)
}

func (e *endpoints) ManagementThirdPartyApplicationDeleteBatch() string {
	return path.Join(e.version, e.mgmt.thirdPartyApplicationDeleteBatch)
}

func (e *endpoints) ManagementThirdPartyApplicationLoad() string {
	return path.Join(e.versionV2, e.mgmt.thirdPartyApplicationLoad)
}

func (e *endpoints) ManagementThirdPartyApplicationLoadAll() string {
	return path.Join(e.versionV2, e.mgmt.thirdPartyApplicationLoadAll)
}

func (e *endpoints) ManagementThirdPartyApplicationPatch() string {
	return path.Join(e.versionV2, e.mgmt.thirdPartyApplicationPatch)
}

func (e *endpoints) ManagementThirdPartyApplicationSecret() string {
	return path.Join(e.version, e.mgmt.thirdPartyApplicationSecret)
}

func (e *endpoints) ManagementThirdPartyApplicationSecretAdd() string {
	return path.Join(e.version, e.mgmt.thirdPartyApplicationSecretAdd)
}

func (e *endpoints) ManagementThirdPartyApplicationSecretRevoke() string {
	return path.Join(e.version, e.mgmt.thirdPartyApplicationSecretRevoke)
}

func (e *endpoints) ManagementThirdPartyApplicationRotate() string {
	return path.Join(e.version, e.mgmt.thirdPartyApplicationRotate)
}

func (e *endpoints) ManagementThirdPartyApplicationCreateConsent() string {
	return path.Join(e.version, e.mgmt.thirdPartyApplicationConsentCreate)
}

func (e *endpoints) ManagementThirdPartyApplicationDeleteConsent() string {
	return path.Join(e.version, e.mgmt.thirdPartyApplicationConsentDelete)
}

func (e *endpoints) ManagementThirdPartyApplicationDeleteTenantConsent() string {
	return path.Join(e.version, e.mgmt.thirdPartyApplicationTenantConsentDelete)
}

func (e *endpoints) ManagementThirdPartyApplicationSearchConsents() string {
	return path.Join(e.version, e.mgmt.thirdPartyApplicationConsentsSearch)
}

func (e *endpoints) ManagementMgmtKeyCreate() string {
	return path.Join(e.version, e.mgmt.mgmtKeyCreate)
}

func (e *endpoints) ManagementMgmtKeyUpdate() string {
	return path.Join(e.version, e.mgmt.mgmtKeyUpdate)
}

func (e *endpoints) ManagementMgmtKeyGet() string {
	return path.Join(e.version, e.mgmt.mgmtKeyGet)
}

func (e *endpoints) ManagementMgmtKeyDelete() string {
	return path.Join(e.version, e.mgmt.mgmtKeyDelete)
}

func (e *endpoints) ManagementMgmtKeySearch() string {
	return path.Join(e.version, e.mgmt.mgmtKeySearch)
}

func (e *endpoints) ManagementDescoperCreate() string {
	return path.Join(e.version, e.mgmt.descoperCreate)
}

func (e *endpoints) ManagementDescoperUpdate() string {
	return path.Join(e.version, e.mgmt.descoperUpdate)
}

func (e *endpoints) ManagementDescoperGet() string {
	return path.Join(e.version, e.mgmt.descoperGet)
}

func (e *endpoints) ManagementDescoperDelete() string {
	return path.Join(e.version, e.mgmt.descoperDelete)
}

func (e *endpoints) ManagementDescoperSearch() string {
	return path.Join(e.version, e.mgmt.descoperSearch)
}

func (e *endpoints) ManagementListCreate() string {
	return path.Join(e.version, e.mgmt.listCreate)
}

func (e *endpoints) ManagementListUpdate() string {
	return path.Join(e.version, e.mgmt.listUpdate)
}

func (e *endpoints) ManagementListDelete() string {
	return path.Join(e.version, e.mgmt.listDelete)
}

func (e *endpoints) ManagementListLoad(id string) string {
	return path.Join(e.version, e.mgmt.listLoad, id)
}

func (e *endpoints) ManagementListLoadByName(name string) string {
	return path.Join(e.version, e.mgmt.listLoadByName, urlpkg.PathEscape(name))
}

func (e *endpoints) ManagementListLoadAll() string {
	return path.Join(e.version, e.mgmt.listLoadAll)
}

func (e *endpoints) ManagementListImport() string {
	return path.Join(e.version, e.mgmt.listImport)
}

func (e *endpoints) ManagementListAddIPs() string {
	return path.Join(e.version, e.mgmt.listAddIPs)
}

func (e *endpoints) ManagementListRemoveIPs() string {
	return path.Join(e.version, e.mgmt.listRemoveIPs)
}

func (e *endpoints) ManagementListCheckIP() string {
	return path.Join(e.version, e.mgmt.listCheckIP)
}

func (e *endpoints) ManagementListAddTexts() string {
	return path.Join(e.version, e.mgmt.listAddTexts)
}

func (e *endpoints) ManagementListRemoveTexts() string {
	return path.Join(e.version, e.mgmt.listRemoveTexts)
}

func (e *endpoints) ManagementListCheckText() string {
	return path.Join(e.version, e.mgmt.listCheckText)
}

func (e *endpoints) ManagementListClear() string {
	return path.Join(e.version, e.mgmt.listClear)
}

func (e *endpoints) ManagementEngineCreate() string {
	return path.Join(e.version, e.mgmt.engineCreate)
}

func (e *endpoints) ManagementEngineUpdate() string {
	return path.Join(e.version, e.mgmt.engineUpdate)
}

func (e *endpoints) ManagementEngineDelete() string {
	return path.Join(e.version, e.mgmt.engineDelete)
}

func (e *endpoints) ManagementEngineLoad() string {
	return path.Join(e.version, e.mgmt.engineLoad)
}

func (e *endpoints) ManagementEngineLoadAll() string {
	return path.Join(e.version, e.mgmt.engineLoadAll)
}

func (e *endpoints) ManagementEngineRotateSecret() string {
	return path.Join(e.version, e.mgmt.engineRotateSecret)
}

func (e *endpoints) ManagementJWTTemplateCreate() string {
	return path.Join(e.version, e.mgmt.jwtTemplateCreate)
}

func (e *endpoints) ManagementJWTTemplateUpdate() string {
	return path.Join(e.version, e.mgmt.jwtTemplateUpdate)
}

func (e *endpoints) ManagementJWTTemplateDelete() string {
	return path.Join(e.version, e.mgmt.jwtTemplateDelete)
}

func (e *endpoints) ManagementJWTTemplateList() string {
	return path.Join(e.version, e.mgmt.jwtTemplateList)
}

func (e *endpoints) ManagementJWTTemplateLoad() string {
	return path.Join(e.version, e.mgmt.jwtTemplateLoad)
}

func (e *endpoints) ManagementJWTTemplateValidate() string {
	return path.Join(e.version, e.mgmt.jwtTemplateValidate)
}

func (e *endpoints) ManagementJWTTemplateLibraryList() string {
	return path.Join(e.version, e.mgmt.jwtTemplateLibraryList)
}

func (e *endpoints) ManagementJWTTemplateLibraryLoad() string {
	return path.Join(e.version, e.mgmt.jwtTemplateLibraryLoad)
}

func (e *endpoints) ManagementJWTTemplateLibraryApply() string {
	return path.Join(e.version, e.mgmt.jwtTemplateLibraryApply)
}

func (e *endpoints) ManagementScopeClaimMappingGet() string {
	return path.Join(e.version, e.mgmt.scopeClaimMappingGet)
}

func (e *endpoints) ManagementScopeClaimMappingSet() string {
	return path.Join(e.version, e.mgmt.scopeClaimMappingSet)
}

func (e *endpoints) ManagementScopeClaimMappingDelete() string {
	return path.Join(e.version, e.mgmt.scopeClaimMappingDelete)
}

func (e *endpoints) ManagementFamilyCreate() string {
	return path.Join(e.version, e.mgmt.familyCreate)
}

func (e *endpoints) ManagementFamilyUpdate() string {
	return path.Join(e.version, e.mgmt.familyUpdate)
}

func (e *endpoints) ManagementFamilyDelete() string {
	return path.Join(e.version, e.mgmt.familyDelete)
}

func (e *endpoints) ManagementFamilySearch() string {
	return path.Join(e.version, e.mgmt.familySearch)
}

func (e *endpoints) ManagementFamilyDependentCreate() string {
	return path.Join(e.version, e.mgmt.familyDependentCreate)
}

func (e *endpoints) ManagementFamilyDependentDelete() string {
	return path.Join(e.version, e.mgmt.familyDependentDelete)
}

func (e *endpoints) ManagementFamilyImpersonate() string {
	return path.Join(e.version, e.mgmt.familyImpersonate)
}

func (e *endpoints) ManagementFamilyStopImpersonation() string {
	return path.Join(e.version, e.mgmt.familyStopImpersonation)
}

func (e *endpoints) ManagementFamilySettings() string {
	return path.Join(e.version, e.mgmt.familySettings)
}

func (e *endpoints) ManagementFamilyCustomAttributes() string {
	return path.Join(e.version, e.mgmt.familyCustomAttributes)
}

func (e *endpoints) ManagementFamilyCustomAttributeCreate() string {
	return path.Join(e.version, e.mgmt.familyCustomAttributeCreate)
}

func (e *endpoints) ManagementFamilyCustomAttributeDelete() string {
	return path.Join(e.version, e.mgmt.familyCustomAttributeDelete)
}

func (e *endpoints) ManagementLicense() string {
	return path.Join(e.version, e.mgmt.license)
}

type sdkInfo struct {
	name      string
	version   string
	goVersion string
	sha       string
}

type CertificateVerifyMode int

const (
	// Default: Always verify server certificate, unless the BaseURL is overridden to a value
	// that uses an ip address, localhost, or a custom port
	CertificateVerifyAutomatic CertificateVerifyMode = iota

	// Secure: Always verify server certificate, this is only needed if you override
	// the default BaseURL and the automatic behavior isn't suitable
	CertificateVerifyAlways

	// Insecure: Never verify server certificate
	CertificateVerifyNever
)

type ClientParams struct {
	ProjectID            string
	BaseURL              string
	ManagementKey        string
	DefaultClient        IHttpClient
	CustomDefaultHeaders map[string]string
	ExternalRequestID    func(context.Context) string
	CertificateVerify    CertificateVerifyMode
	RequestTimeout       time.Duration
	// MinTLSVersion (optional) - minimum TLS version for connections. Defaults to TLS 1.2. Set to tls.VersionTLS13 for stricter security.
	MinTLSVersion       uint16
	SendProtocolVersion func() bool
}

type IHttpClient interface {
	Do(req *http.Request) (*http.Response, error)
}

// retryableStatusCodes are HTTP status codes that should trigger an automatic retry
var retryableStatusCodes = map[int]bool{
	503: true, // Service Unavailable
	520: true, // Web Server Returned an Unknown Error (Cloudflare)
	521: true, // Web Server Is Down (Cloudflare)
	522: true, // Connection Timed Out (Cloudflare)
	524: true, // A Timeout Occurred (Cloudflare)
	530: true, // Cloudflare error
}

// retryDelays defines the wait duration before each retry attempt.
// First retry after 100ms, subsequent retries after 5 seconds each.
var retryDelays = []time.Duration{
	100 * time.Millisecond,
	5 * time.Second,
	5 * time.Second,
}

type Client struct {
	httpClient        IHttpClient
	uri               string
	headers           map[string]string
	externalRequestID func(context.Context) string
	Conf              ClientParams
	sdkInfo           *sdkInfo
	rateLimitTier     string // Rate limit tier from handshake (tier1/tier2/tier3/tier4)
	fgaLicenseType    string
}
type HTTPResponse struct {
	Req     *http.Request
	Res     *http.Response
	BodyStr string
}
type HTTPRequest struct {
	Headers     map[string]string
	QueryParams map[string]string
	BaseURL     string
	ResBodyObj  any
	Request     *http.Request
	Cookies     []*http.Cookie
	// OmitManagementKey drops Conf.ManagementKey from the bearer (used by the access key exchange)
	OmitManagementKey bool
}

func baseURLForProjectID(projectID string) string {
	if len(projectID) >= 32 {
		region := projectID[1:5]
		return strings.Join([]string{defaultAPIPrefix, region, defaultDomainName}, ".")
	}
	return defaultURL
}

// InstanceUUID returns the ID sent as x-descope-sdk-uuid on every request, unique per process.
func InstanceUUID() string {
	return instanceUUID
}

func NewClient(conf ClientParams) *Client {
	// Must be resolved before the transport is built, which derives settings from it
	if conf.BaseURL == "" {
		conf.BaseURL = baseURLForProjectID(conf.ProjectID)
	}

	httpClient := conf.DefaultClient
	if httpClient == nil {
		var rt http.RoundTripper
		t, ok := http.DefaultTransport.(*http.Transport)
		if ok {
			t = t.Clone()
			t.MaxIdleConns = 100
			t.MaxConnsPerHost = 100
			t.MaxIdleConnsPerHost = 100

			// Enforce TLS 1.2+ by default for security
			minTLSVersion := conf.MinTLSVersion
			if minTLSVersion == 0 {
				minTLSVersion = tls.VersionTLS12
			}

			// Ensure TLS config exists with MinVersion set (satisfies gosec G402)
			if t.TLSClientConfig == nil {
				t.TLSClientConfig = &tls.Config{MinVersion: minTLSVersion} // #nosec G402
			} else if conf.MinTLSVersion != 0 || t.TLSClientConfig.MinVersion < minTLSVersion {
				t.TLSClientConfig.MinVersion = minTLSVersion
			}
			t.TLSClientConfig.InsecureSkipVerify = conf.CertificateVerify.SkipVerifyValue(conf.BaseURL)

			// Log warning if insecure TLS version is used
			if minTLSVersion < tls.VersionTLS12 {
				logger.LogInfo("WARNING: Using TLS version below 1.2 (MinVersion: 0x%04X). This is insecure and should only be used for testing/debugging.", minTLSVersion)
			}

			rt = t
		} else {
			// App has set a different transport layer, we will not change its attributes, and use it as is
			// this will include the tls config
			rt = http.DefaultTransport // notest
		}
		var timeout = time.Second * 60
		if conf.RequestTimeout != 0 {
			timeout = conf.RequestTimeout // notest
		}
		httpClient = &http.Client{
			Timeout:   timeout,
			Transport: rt,
			CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
				return http.ErrUseLastResponse // notest
			},
		}
	}
	defaultHeaders := map[string]string{}

	maps.Copy(defaultHeaders, conf.CustomDefaultHeaders)

	return &Client{
		uri:               conf.BaseURL,
		httpClient:        httpClient,
		headers:           defaultHeaders,
		externalRequestID: conf.ExternalRequestID,
		Conf:              conf,
		sdkInfo:           getSDKInfo(),
	}
}

func (c *Client) DoGetRequest(ctx context.Context, uri string, options *HTTPRequest, pswd string) (*HTTPResponse, error) {
	return c.DoRequest(ctx, http.MethodGet, uri, nil, options, pswd)
}

func (c *Client) DoDeleteRequest(ctx context.Context, uri string, options *HTTPRequest, pswd string) (*HTTPResponse, error) {
	return c.DoRequest(ctx, http.MethodDelete, uri, nil, options, pswd)
}

func (c *Client) DoPutRequest(ctx context.Context, uri string, body any, options *HTTPRequest, pswd string) (*HTTPResponse, error) {
	return c.doRequestWithBody(ctx, http.MethodPut, uri, body, options, pswd)
}

func (c *Client) DoPostRequest(ctx context.Context, uri string, body any, options *HTTPRequest, pswd string) (*HTTPResponse, error) {
	return c.doRequestWithBody(ctx, http.MethodPost, uri, body, options, pswd)
}

func (c *Client) DoPatchRequest(ctx context.Context, uri string, body any, options *HTTPRequest, pswd string) (*HTTPResponse, error) {
	return c.doRequestWithBody(ctx, http.MethodPatch, uri, body, options, pswd)
}

func (c *Client) doRequestWithBody(ctx context.Context, method string, uri string, body any, options *HTTPRequest, pswd string) (*HTTPResponse, error) {
	if options == nil {
		options = &HTTPRequest{}
	}
	if options.Headers == nil {
		options.Headers = map[string]string{}
	}
	if _, ok := options.Headers["Content-Type"]; !ok {
		options.Headers["Content-Type"] = "application/json"
	}

	var payload io.Reader
	// Originally this was an object, so nil comparison will not always work
	if body != nil {
		if b, err := utils.Marshal(body); err == nil {
			// According to the above comment, we might get here, and there are parsers that do not like this string
			// We prefer the body will be nil
			if string(b) != nullString {
				payload = bytes.NewBuffer(b)
			}
		} else {
			return nil, err
		}
	}

	return c.DoRequest(ctx, method, uri, payload, options, pswd)
}

func (c *Client) DoRequest(ctx context.Context, method, uriPath string, body io.Reader, options *HTTPRequest, pswd string) (*HTTPResponse, error) {
	if options == nil {
		options = &HTTPRequest{}
	}

	base := c.uri
	if options.BaseURL != "" {
		base = options.BaseURL
	}

	url := fmt.Sprintf("%s/%s", base, strings.TrimLeft(uriPath, "/"))

	// Buffer body bytes upfront to allow retrying requests with a body
	var bodyBytes []byte
	if body != nil {
		var readErr error
		bodyBytes, readErr = io.ReadAll(body)
		if readErr != nil {
			return nil, readErr
		}
	}

	// buildRequest creates a fresh HTTP request with all headers/cookies set
	buildRequest := func() (*http.Request, error) {
		var bodyReader io.Reader
		if bodyBytes != nil {
			bodyReader = bytes.NewReader(bodyBytes)
		}

		var req *http.Request
		if options.Request == nil {
			var err error
			req, err = http.NewRequest(method, url, bodyReader)
			if err != nil {
				return nil, err
			}
		} else {
			req = options.Request.Clone(ctx)
			reqURL := url
			query := req.URL.Query().Encode()
			if query != "" {
				reqURL = fmt.Sprintf("%s?%s", reqURL, query)
			}
			parsedURL, err := urlpkg.Parse(reqURL)
			if err != nil {
				return nil, err
			}
			parsedURL.Query().Encode()
			req.URL = parsedURL
			if bodyReader != nil {
				req.Body = io.NopCloser(bodyReader)
			}
		}

		queryString := req.URL.Query()
		for key, value := range options.QueryParams {
			queryString.Set(key, value)
		}
		req.URL.RawQuery = queryString.Encode()

		for key, value := range c.headers {
			req.Header.Add(key, value)
		}

		if c.externalRequestID != nil {
			req.Header.Add("x-external-rid", c.externalRequestID(ctx))
		}

		for key, value := range options.Headers {
			req.Header.Add(key, value)
		}
		for _, cookie := range options.Cookies {
			req.AddCookie(cookie)
		}

		bearerParts := []string{}
		if len(c.Conf.ProjectID) > 0 {
			bearerParts = append(bearerParts, c.Conf.ProjectID)
		}
		if len(pswd) > 0 {
			bearerParts = append(bearerParts, pswd)
		}
		if mgmtKey := c.Conf.ManagementKey; len(mgmtKey) > 0 && !options.OmitManagementKey {
			// append a management key if available, this is true for both management and authentication requests
			// only using the different provided keys in the client initialization
			bearerParts = append(bearerParts, mgmtKey)
		}
		if len(bearerParts) > 0 {
			req.Header.Set(AuthorizationHeaderName, BearerAuthorizationPrefix+strings.Join(bearerParts, ":"))
		}

		c.addDescopeHeaders(req)

		if ctx != nil {
			req = req.WithContext(ctx)
		}
		return req, nil
	}

	req, err := buildRequest()
	if err != nil {
		return nil, err
	}

	logger.LogDebug("Sending request to [%s]", url)

	response, err := c.httpClient.Do(req)
	if err != nil {
		logger.LogError("Failed sending request to [%s]", err, url)
		return nil, err
	}

	// Retry on specific status codes with configured delays
	for _, delay := range retryDelays {
		if !retryableStatusCodes[response.StatusCode] {
			break
		}
		if response.Body != nil {
			_ = response.Body.Close()
		}
		logger.LogInfo("Retrying request to [%s] after receiving status [%d]", url, response.StatusCode)
		// Respect context cancellation during the sleep between retries
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(delay):
		}
		retryReq, buildErr := buildRequest()
		if buildErr != nil {
			return nil, buildErr
		}
		response, err = c.httpClient.Do(retryReq)
		if err != nil {
			logger.LogError("Failed sending request to [%s]", err, url)
			return nil, err
		}
	}

	if response.Body != nil {
		defer func() { _ = response.Body.Close() }()
	}
	if !isResponseOK(response) {
		err = c.parseDescopeError(response).WithInfo(descope.ErrorInfoKeys.HTTPResponseStatusCode, response.StatusCode)
		logger.LogInfo("Failed sending request to [%s], error: [%s]", url, err)
		return nil, err
	}

	resBytes, err := c.parseBody(response)
	if err != nil { // notest
		logger.LogError("Failed processing body from request to [%s]", err, url)
		return nil, descope.ErrInvalidResponse
	}

	if options.ResBodyObj != nil {
		if err = utils.Unmarshal(resBytes, &options.ResBodyObj); err != nil {
			logger.LogError("Failed parsing body from request to [%s]", err, url)
			return nil, descope.ErrInvalidResponse
		}
	}

	return &HTTPResponse{
		Req:     req,
		Res:     response,
		BodyStr: string(resBytes),
	}, nil
}

func (c *Client) parseBody(response *http.Response) (resBytes []byte, err error) {
	if response.Body != nil {
		resBytes, err = io.ReadAll(response.Body)
		if err != nil {
			return nil, err
		}
	}
	return
}

func (c *Client) parseDescopeError(response *http.Response) *descope.Error {
	body, err := c.parseBody(response)
	if err != nil { // notest
		logger.LogError("Failed to process error from server response", err)
		return descope.ErrInvalidResponse
	}

	var descopeErr *descope.Error
	if err := json.Unmarshal(body, &descopeErr); err != nil || descopeErr.Code == "" {
		logger.LogError("Failed to parse error from server response", err)
		return descope.ErrInvalidResponse
	}

	if descopeErr.Is(descope.ErrRateLimitExceeded) {
		if seconds, _ := strconv.Atoi(response.Header.Get(descope.ErrorInfoKeys.RateLimitExceededRetryAfter)); seconds != 0 {
			descopeErr = descopeErr.WithInfo(descope.ErrorInfoKeys.RateLimitExceededRetryAfter, seconds)
		}
	}

	if descopeErr.Description == "" {
		descopeErr.Description = "Server error"
	}

	return descopeErr
}

func isResponseOK(response *http.Response) bool {
	return response.StatusCode >= http.StatusOK && response.StatusCode < http.StatusMultipleChoices || response.StatusCode == http.StatusTemporaryRedirect
}

func (c *Client) addDescopeHeaders(req *http.Request) {
	req.Header.Set("x-descope-sdk-name", c.sdkInfo.name)
	req.Header.Set("x-descope-sdk-go-version", c.sdkInfo.goVersion)
	req.Header.Set("x-descope-sdk-version", c.sdkInfo.version)
	req.Header.Set("x-descope-sdk-sha", c.sdkInfo.sha)
	req.Header.Set("x-descope-sdk-uuid", instanceUUID)
	req.Header.Set("x-descope-project-id", c.Conf.ProjectID)
	if c.Conf.SendProtocolVersion != nil && c.Conf.SendProtocolVersion() {
		req.Header.Set("x-descope-protocol-version", "2")
	}
	if c.rateLimitTier != "" {
		req.Header.Set("x-descope-license", c.rateLimitTier)
	}
	if c.fgaLicenseType != "" && (strings.Contains(req.URL.Path, "/mgmt/fga/") || strings.Contains(req.URL.Path, "/mgmt/authz/")) {
		req.Header.Set("x-descope-fga-license", c.fgaLicenseType)
	}
}

func (c *Client) FetchLicense(ctx context.Context) (string, error) {
	var resp struct {
		RateLimitTier  string `json:"rateLimitTier"`
		FGALicenseType string `json:"fgaLicenseType"`
	}
	opts := &HTTPRequest{ResBodyObj: &resp}
	_, err := c.DoGetRequest(ctx, Routes.ManagementLicense(), opts, "")
	if err != nil {
		return "", err
	}
	c.fgaLicenseType = resp.FGALicenseType
	if resp.RateLimitTier == "" {
		return "", fmt.Errorf("empty rate limit tier returned from server")
	}
	return resp.RateLimitTier, nil
}

func (c *Client) SetRateLimitTier(rateLimitTier string) {
	c.rateLimitTier = rateLimitTier
}

func getSDKInfo() *sdkInfo {
	bi, _ := debug.ReadBuildInfo()
	return sdkInfoFromBuildInfo(bi)
}

func sdkInfoFromBuildInfo(bi *debug.BuildInfo) *sdkInfo {
	info := &sdkInfo{
		name:      "golang",
		goVersion: runtime.Version(),
	}
	if bi == nil {
		return info
	}

	const sdkModulePath = "github.com/descope/go-sdk"
	if bi.Main.Path == sdkModulePath {
		info.version = bi.Main.Version
		info.sha = bi.Main.Sum
		return info
	}
	for _, dep := range bi.Deps {
		if dep.Path != sdkModulePath {
			continue
		}
		info.version = dep.Version
		info.sha = dep.Sum
		if dep.Replace != nil {
			if dep.Replace.Version != "" {
				info.version = dep.Replace.Version
			}
			if dep.Replace.Sum != "" {
				info.sha = dep.Replace.Sum
			}
		}
		break
	}
	return info
}

func (mode CertificateVerifyMode) SkipVerifyValue(baseURL string) bool {
	if mode == CertificateVerifyAlways {
		return false
	}
	if mode == CertificateVerifyNever {
		return true
	}
	if url, err := urlpkg.Parse(baseURL); err == nil {
		if !strings.Contains(url.Hostname(), ".") || url.Port() != "" {
			return true
		}
		if ip := net.ParseIP(url.Hostname()); ip != nil {
			return true
		}
	}
	return false
}
