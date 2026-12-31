package descope

import (
	"strings"
	"time"

	"github.com/descope/go-sdk/descope/logger"
	"github.com/lestrrat-go/jwx/v3/jwt"
	"golang.org/x/exp/maps"
)

// TOTPResponse - returns all relevant data to complete a TOTP registration
// One can select which method of registration to use for handshaking with an Authenticator app
type TOTPResponse struct {
	ProvisioningURL string `json:"provisioningURL,omitempty"`
	Image           string `json:"image,omitempty"`
	Key             string `json:"key,omitempty"`
}

type NOTPResponse struct {
	RedirectURL string `json:"redirectUrl,omitempty"`
	Image       string `json:"image,omitempty"`
	PendingRef  string `json:"pendingRef,omitempty"` // Pending referral code used to poll the authentication info
}

type AuthenticationInfo struct {
	SessionToken *Token        `json:"token,omitempty"`
	RefreshToken *Token        `json:"refreshToken,omitempty"`
	User         *UserResponse `json:"user,omitempty"`
	FirstSeen    bool          `json:"firstSeen,omitempty"`
	IDPResponse  *IDPResponse  `json:"idpResponse,omitempty"`
	TenantSSOID  string        `json:"tenantSSOID,omitempty"` // the id of the tenant SSO configuration that performed the authentication (populated on SSO exchange)
}

// IDPResponse contains IDP groups, SAML attributes, and OIDC claims returned from SSO authentication.
type IDPResponse struct {
	IDPGroups         []string       `json:"idpGroups,omitempty"`
	IDPSAMLAttributes map[string]any `json:"idpSAMLAttributes,omitempty"`
	IDPOIDCClaims     map[string]any `json:"idpOIDCClaims,omitempty"`
}

type AnonymousAuthenticationInfo struct {
	SessionToken *Token `json:"token,omitempty"`
	RefreshToken *Token `json:"refreshToken,omitempty"`
}

// UserTrustedDevice represents a device trusted for a user (i.e. remembered device for MFA bypass).
type UserTrustedDevice struct {
	ID             string    `json:"id,omitempty"`
	Name           string    `json:"name,omitempty"`
	DeviceType     string    `json:"deviceType,omitempty"`
	LastLoginTime  time.Time `json:"lastLoginTime,omitempty"`
	ExpirationTime time.Time `json:"expirationTime,omitempty"`
	LastLocation   string    `json:"lastLocation,omitempty"`
}

// LogoutSessionRange represents a time range of session creation times whose sessions are logged out.
// It is the range the server stored; the server may store a later After than requested, since a
// range cannot start before the capability's rollout in the environment.
type LogoutSessionRange struct {
	ID           string    `json:"id,omitempty"`
	After        time.Time `json:"after,omitempty"`
	Before       time.Time `json:"before,omitempty"`
	SessionTypes []string  `json:"sessionTypes,omitempty"`
}

// UserPasskey represents a registered passkey (WebAuthn credential) for a user.
type UserPasskey struct {
	ID          string    `json:"id,omitempty"`
	RPID        string    `json:"rpId,omitempty"`
	Kind        string    `json:"kind,omitempty"`
	DisplayName string    `json:"displayName,omitempty"`
	CreatedTime time.Time `json:"createdTime,omitempty"`
}

// UserLastTenant is the tenant a user last selected in an application. When the project's
// restoreLastTenant setting is on, this tenant is selected again at the user's next sign-in
// to that application when no tenant is specified.
type UserLastTenant struct {
	AppID        string    `json:"appId,omitempty"`
	TenantID     string    `json:"tenantId,omitempty"`
	ModifiedTime time.Time `json:"modifiedTime,omitempty"`
}

// SelectTenantOptions are optional parameters for selecting a tenant.
type SelectTenantOptions struct {
	// SSOAppID is the application the selection is remembered for when the project's
	// restoreLastTenant setting is on. Without it, the selection is not remembered.
	SSOAppID string `json:"ssoAppId,omitempty"`
}

type WebAuthnTransactionResponse struct {
	TransactionID string `json:"transactionId,omitempty"`
	Options       string `json:"options,omitempty"`
	Create        bool   `json:"create,omitempty"`
}

type WebAuthnFinishRequest struct {
	TransactionID string `json:"transactionID,omitempty"`
	Response      string `json:"response,omitempty"`
}

type UserMapping struct {
	Name        string `json:"name,omitempty"`
	Email       string `json:"email,omitempty"`
	Username    string `json:"username,omitempty"`
	PhoneNumber string `json:"phoneNumber,omitempty"`
	Group       string `json:"group,omitempty"`
}

type RoleItem struct {
	ID   string `json:"id,omitempty"`
	Name string `json:"name,omitempty"`
}

type GroupsMapping struct {
	Role   *RoleItem `json:"role,omitempty"`
	Groups []string  `json:"groups,omitempty"`
}

type SSOSettingsResponse struct {
	TenantID       string           `json:"tenantId,omitempty"`
	IdpEntityID    string           `json:"idpEntityId,omitempty"`
	IdpSSOURL      string           `json:"idpSSOUrl,omitempty"`
	IdpCertificate string           `json:"idpCertificate,omitempty"`
	IdpMetadataURL string           `json:"idpMetadataUrl,omitempty"`
	SpEntityID     string           `json:"spEntityId,omitempty"`
	SpACSUrl       string           `json:"spACSUrl,omitempty"`
	SpCertificate  string           `json:"spCertificate,omitempty"`
	UserMapping    *UserMapping     `json:"userMapping,omitempty"`
	GroupsMapping  []*GroupsMapping `json:"groupsMapping,omitempty"`
	RedirectURL    string           `json:"redirectUrl,omitempty"`
	Domains        []string         `json:"domains,omitempty"`
	// Deprecated - prefer using domains
	Domain string `json:"domain,omitempty"`
}

type PasswordSettings struct {
	Enabled         bool  `json:"enabled,omitempty"`
	MinLength       int32 `json:"minLength,omitempty"`
	Lowercase       bool  `json:"lowercase,omitempty"`
	Uppercase       bool  `json:"uppercase,omitempty"`
	Number          bool  `json:"number,omitempty"`
	NonAlphanumeric bool  `json:"nonAlphanumeric,omitempty"`
	Expiration      bool  `json:"expiration,omitempty"`
	ExpirationWeeks int32 `json:"expirationWeeks,omitempty"`
	Reuse           bool  `json:"reuse,omitempty"`
	ReuseAmount     int32 `json:"reuseAmount,omitempty"`
	Lock            bool  `json:"lock,omitempty"`
	LockAttempts    int32 `json:"lockAttempts,omitempty"`
}

type FGAGroupMappingRelation struct {
	Resource           string `json:"resource,omitempty"`
	RelationDefinition string `json:"relationDefinition,omitempty"`
	Namespace          string `json:"namespace,omitempty"`
}

type FGAGroupMapping struct {
	Relations []*FGAGroupMappingRelation `json:"relations,omitempty"`
}

type SSOSAMLSettingsResponse struct {
	IdpEntityID                     string                      `json:"idpEntityId,omitempty"`
	IdpSSOURL                       string                      `json:"idpSSOUrl,omitempty"`
	IdpCertificate                  string                      `json:"idpCertificate,omitempty"`
	IdpMetadataURL                  string                      `json:"idpMetadataUrl,omitempty"`
	SpEntityID                      string                      `json:"spEntityId,omitempty"`
	SpACSUrl                        string                      `json:"spACSUrl,omitempty"`
	SpCertificate                   string                      `json:"spCertificate,omitempty"`
	AttributeMapping                *AttributeMapping           `json:"attributeMapping,omitempty"`
	GroupsMapping                   []*GroupsMapping            `json:"groupsMapping,omitempty"`
	DefaultSSORoles                 []string                    `json:"defaultSSORoles,omitempty"`
	GroupsPriority                  []string                    `json:"groupsPriority,omitempty"` // list of group names in priority order (first = highest priority)
	RedirectURL                     string                      `json:"redirectUrl,omitempty"`
	FgaMappings                     map[string]*FGAGroupMapping `json:"fgaMappings,omitempty"`
	DefaultFgaRelations             []*FGAGroupMappingRelation  `json:"defaultFgaRelations,omitempty"` // granted on login when no FGA group mapping applies
	ConfigFGATenantIDResourcePrefix string                      `json:"configFGATenantIDResourcePrefix,omitempty"`
	ConfigFGATenantIDResourceSuffix string                      `json:"configFGATenantIDResourceSuffix,omitempty"`
	LastSuccessTestTime             int32                       `json:"lastSuccessTestTime,omitempty"` // epoch seconds of the last successful SSO test login on this configuration (read-only)
	DisableSignRequest              bool                        `json:"disableSignRequest,omitempty"`  // true when Descope sends the SAML AuthnRequest to this IdP unsigned
	AcceptedAudiences               []string                    `json:"acceptedAudiences,omitempty"`   // audience values a SAML assertion may carry in place of the SP entity ID (see SSOSAMLSettings.AcceptedAudiences)
	SingleLogoutEnabled             bool                        `json:"singleLogoutEnabled,omitempty"` // true when SAML single logout is on for this configuration
	IdpSingleLogoutURL              string                      `json:"idpSingleLogoutUrl,omitempty"`  // the IdP's SingleLogoutService URL set on the configuration; empty when it is taken from the IdP metadata
	SpSingleLogoutURL               string                      `json:"spSingleLogoutUrl,omitempty"`   // Descope's single logout URL for this configuration, to set as the Single Logout URL in the IdP
}

type SSOSAMLSettings struct {
	IdpURL                          string                      `json:"idpUrl,omitempty"`
	IdpEntityID                     string                      `json:"entityId,omitempty"`
	IdpCert                         string                      `json:"idpCert,omitempty"`
	AttributeMapping                *AttributeMapping           `json:"attributeMapping,omitempty"`
	RoleMappings                    []*RoleMapping              `json:"roleMappings,omitempty"`
	DefaultSSORoles                 []string                    `json:"defaultSSORoles,omitempty"` // roles names; nil keeps the stored roles, an empty non-nil slice clears them
	GroupsPriority                  []string                    `json:"groupsPriority,omitempty"`  // list of group names in priority order (first = highest priority)
	FgaMappings                     map[string]*FGAGroupMapping `json:"fgaMappings,omitempty"`
	DefaultFgaRelations             []*FGAGroupMappingRelation  `json:"defaultFgaRelations,omitempty"` // granted on login when no FGA group mapping applies; on configure nil keeps the stored relations, an empty non-nil slice clears them
	ConfigFGATenantIDResourcePrefix string                      `json:"configFGATenantIDResourcePrefix,omitempty"`
	ConfigFGATenantIDResourceSuffix string                      `json:"configFGATenantIDResourceSuffix,omitempty"`

	// DisableSignRequest leaves the SAML AuthnRequest Descope sends to the IdP unsigned. Set it only for
	// IdPs that reject a signed request because their trusted provider entry holds no signing certificate
	// for Descope. Defaults to false, i.e. requests are signed.
	DisableSignRequest bool `json:"disableSignRequest,omitempty"`

	// AuthenticationOnly classifies the configuration as verifying identity only: a login through it
	// does not create, update or sign in a user, and returns the IdP response instead of a session.
	//
	// It is a pointer because, unlike the rest of this object, the server treats it as optional rather
	// than as part of the full replacement: nil is not sent and leaves whatever is stored, so an
	// ordinary settings save cannot clear a classification by omission. False clears it.
	AuthenticationOnly *bool `json:"authenticationOnly,omitempty"`

	// JITDisabled turns off JIT provisioning for this SSO configuration: a login through it signs in
	// only users who already exist and refuses anyone else instead of creating them. It applies to the
	// configuration named by the ssoID argument, or to the tenant's default configuration when ssoID
	// is empty. A pointer for the same reason as AuthenticationOnly: nil is not sent and keeps the
	// stored value, false turns JIT back on. Read it back from SSOTenantSettingsResponse.JITDisabled.
	JITDisabled *bool `json:"jitDisabled,omitempty"`

	// AcceptedAudiences lists audience values a SAML assertion from the IdP may carry in place of the
	// configuration's SP entity ID, for IdPs that send a different audience and can't be changed. A value
	// matches exactly, ignoring surrounding whitespace, and an empty string accepts an empty audience.
	// Up to 20 values of up to 1000 characters each.
	//
	// nil keeps the stored values. Any non-nil slice replaces them, so an empty non-nil slice clears
	// them. Read them back from SSOSAMLSettingsResponse.AcceptedAudiences.
	AcceptedAudiences []string `json:"acceptedAudiences,omitempty"`

	// SingleLogoutEnabled turns SAML single logout on for this SSO configuration: a logout with
	// LogoutOptions.SSOLogout then also logs the user out of the IdP. Off by default. The IdP must have
	// single logout set up with Descope's single logout URL (SSOSAMLSettingsResponse.SpSingleLogoutURL)
	// and SP signing certificate. A pointer for the same reason as AuthenticationOnly: nil is not sent
	// and keeps the stored value, false turns it off.
	SingleLogoutEnabled *bool `json:"singleLogoutEnabled,omitempty"`

	// IdpSingleLogoutURL is the IdP's SingleLogoutService URL (HTTP-Redirect binding) used for single
	// logout. nil is not sent and keeps the stored value; an empty string clears it, and the URL is
	// then taken from the IdP metadata.
	IdpSingleLogoutURL *string `json:"idpSingleLogoutUrl,omitempty"`

	// NOTICE - the following fields should be overridden only in case of SSO migration, otherwise, do not modify these fields
	SpACSUrl   string `json:"spACSUrl,omitempty"`
	SpEntityID string `json:"spEntityId,omitempty"`

	// IgnoreDomainVerification skips the DNS TXT record check for the SSO domains this request adds, even
	// when the project requires verified SSO domains. It is sent only when true and is not part of the
	// stored settings.
	IgnoreDomainVerification bool `json:"-"`
}

type SSOSAMLSettingsByMetadata struct {
	IdpMetadataURL                  string                      `json:"idpMetadataUrl,omitempty"`
	IdpEntityID                     string                      `json:"entityId,omitempty"` // IdP entity ID - set so IdP-initiated login can resolve the tenant by the SAML response issuer
	AttributeMapping                *AttributeMapping           `json:"attributeMapping,omitempty"`
	RoleMappings                    []*RoleMapping              `json:"roleMappings,omitempty"`
	DefaultSSORoles                 []string                    `json:"defaultSSORoles,omitempty"` // roles names; nil keeps the stored roles, an empty non-nil slice clears them
	GroupsPriority                  []string                    `json:"groupsPriority,omitempty"`  // list of group names in priority order (first = highest priority)
	FgaMappings                     map[string]*FGAGroupMapping `json:"fgaMappings,omitempty"`
	DefaultFgaRelations             []*FGAGroupMappingRelation  `json:"defaultFgaRelations,omitempty"` // granted on login when no FGA group mapping applies; on configure nil keeps the stored relations, an empty non-nil slice clears them
	ConfigFGATenantIDResourcePrefix string                      `json:"configFGATenantIDResourcePrefix,omitempty"`
	ConfigFGATenantIDResourceSuffix string                      `json:"configFGATenantIDResourceSuffix,omitempty"`

	// DisableSignRequest leaves the SAML AuthnRequest Descope sends to the IdP unsigned. Set it only for
	// IdPs that reject a signed request because their trusted provider entry holds no signing certificate
	// for Descope. Defaults to false, i.e. requests are signed.
	DisableSignRequest bool `json:"disableSignRequest,omitempty"`

	// AuthenticationOnly classifies the configuration as verifying identity only: a login through it
	// does not create, update or sign in a user, and returns the IdP response instead of a session.
	//
	// It is a pointer because, unlike the rest of this object, the server treats it as optional rather
	// than as part of the full replacement: nil is not sent and leaves whatever is stored, so an
	// ordinary settings save cannot clear a classification by omission. False clears it.
	AuthenticationOnly *bool `json:"authenticationOnly,omitempty"`

	// JITDisabled turns off JIT provisioning for this SSO configuration: a login through it signs in
	// only users who already exist and refuses anyone else instead of creating them. It applies to the
	// configuration named by the ssoID argument, or to the tenant's default configuration when ssoID
	// is empty. A pointer for the same reason as AuthenticationOnly: nil is not sent and keeps the
	// stored value, false turns JIT back on. Read it back from SSOTenantSettingsResponse.JITDisabled.
	JITDisabled *bool `json:"jitDisabled,omitempty"`

	// AcceptedAudiences lists audience values a SAML assertion from the IdP may carry in place of the
	// configuration's SP entity ID, for IdPs that send a different audience and can't be changed. A value
	// matches exactly, ignoring surrounding whitespace, and an empty string accepts an empty audience.
	// Up to 20 values of up to 1000 characters each.
	//
	// nil keeps the stored values. Any non-nil slice replaces them, so an empty non-nil slice clears
	// them. Read them back from SSOSAMLSettingsResponse.AcceptedAudiences.
	AcceptedAudiences []string `json:"acceptedAudiences,omitempty"`

	// SingleLogoutEnabled turns SAML single logout on for this SSO configuration: a logout with
	// LogoutOptions.SSOLogout then also logs the user out of the IdP. Off by default. The IdP must have
	// single logout set up with Descope's single logout URL (SSOSAMLSettingsResponse.SpSingleLogoutURL)
	// and SP signing certificate. A pointer for the same reason as AuthenticationOnly: nil is not sent
	// and keeps the stored value, false turns it off.
	SingleLogoutEnabled *bool `json:"singleLogoutEnabled,omitempty"`

	// IdpSingleLogoutURL is the IdP's SingleLogoutService URL (HTTP-Redirect binding) used for single
	// logout. nil is not sent and keeps the stored value; an empty string clears it, and the URL is
	// then taken from the IdP metadata.
	IdpSingleLogoutURL *string `json:"idpSingleLogoutUrl,omitempty"`

	// NOTICE - the following fields should be overridden only in case of SSO migration, otherwise, do not modify these fields
	SpACSUrl   string `json:"spACSUrl,omitempty"`
	SpEntityID string `json:"spEntityId,omitempty"`

	// IgnoreDomainVerification skips the DNS TXT record check for the SSO domains this request adds, even
	// when the project requires verified SSO domains. It is sent only when true and is not part of the
	// stored settings.
	IgnoreDomainVerification bool `json:"-"`
}

type OIDCAttributeMapping struct {
	LoginID       string `json:"loginId,omitempty"`
	Name          string `json:"name,omitempty"`
	GivenName     string `json:"givenName,omitempty"`
	MiddleName    string `json:"middleName,omitempty"`
	FamilyName    string `json:"familyName,omitempty"`
	Email         string `json:"email,omitempty"`
	VerifiedEmail string `json:"verifiedEmail,omitempty"`
	Username      string `json:"username,omitempty"`
	PhoneNumber   string `json:"phoneNumber,omitempty"`
	VerifiedPhone string `json:"verifiedPhone,omitempty"`
	Picture       string `json:"picture,omitempty"`
}

type SSOOIDCSettings struct {
	Name                 string                      `json:"name,omitempty"`
	ClientID             string                      `json:"clientId,omitempty"`
	ClientSecret         string                      `json:"clientSecret,omitempty"` // will be empty on response
	RedirectURL          string                      `json:"redirectUrl,omitempty"`
	AuthURL              string                      `json:"authUrl,omitempty"`
	TokenURL             string                      `json:"tokenUrl,omitempty"`
	UserDataURL          string                      `json:"userDataUrl,omitempty"`
	Scope                []string                    `json:"scope,omitempty"`
	JWKsURL              string                      `json:"JWKsUrl,omitempty"`
	AttributeMapping     *OIDCAttributeMapping       `json:"userAttrMapping,omitempty"`
	ManageProviderTokens bool                        `json:"manageProviderTokens,omitempty"`
	CallbackDomain       string                      `json:"callbackDomain,omitempty"`
	Prompt               []string                    `json:"prompt,omitempty"`
	GrantType            string                      `json:"grantType,omitempty"`
	Issuer               string                      `json:"issuer,omitempty"`
	GroupsMapping        []*GroupsMapping            `json:"groupsMapping,omitempty"`
	DefaultSSORoles      []string                    `json:"defaultSSORoles,omitempty"` // roles names; on configure nil keeps the stored roles, an empty non-nil slice clears them
	GroupsPriority       []string                    `json:"groupsPriority,omitempty"`  // list of group names in priority order (first = highest priority)
	FgaMappings          map[string]*FGAGroupMapping `json:"fgaMappings,omitempty"`
	DefaultFgaRelations  []*FGAGroupMappingRelation  `json:"defaultFgaRelations,omitempty"` // granted on login when no FGA group mapping applies; on configure nil keeps the stored relations, an empty non-nil slice clears them
	LastSuccessTestTime  int32                       `json:"lastSuccessTestTime,omitempty"` // epoch seconds of the last successful SSO test login on this configuration (read-only, ignored on configure)

	// AuthenticationOnly classifies the configuration as verifying identity only: a login through it
	// does not create, update or sign in a user, and returns the IdP response instead of a session.
	//
	// It is a pointer because, unlike the rest of this object, the server treats it as optional rather
	// than as part of the full replacement: nil is not sent and leaves whatever is stored, so an
	// ordinary settings save cannot clear a classification by omission. False clears it.
	//
	// Write-only. This struct is also the Oidc field of SSOTenantSettingsResponse, where the server
	// never sets it - read SSOTenantSettingsResponse.AuthenticationOnly instead, which answers for the
	// whole configuration rather than one protocol.
	AuthenticationOnly *bool `json:"authenticationOnly,omitempty"`

	// UsePkce sends a PKCE (S256) code challenge to the IdP and the code verifier on the code exchange.
	// A pointer for the same reason as AuthenticationOnly: nil is not sent and keeps the stored value,
	// false turns it off. Not allowed with the implicit grant type. Set on load responses.
	UsePkce *bool `json:"usePkce,omitempty"`

	// JITDisabled turns off JIT provisioning for this SSO configuration: a login through it signs in
	// only users who already exist and refuses anyone else instead of creating them. It applies to the
	// configuration named by the ssoID argument, or to the tenant's default configuration when ssoID
	// is empty. A pointer for the same reason as AuthenticationOnly: nil is not sent and keeps the
	// stored value, false turns JIT back on. Write-only like AuthenticationOnly: read it back from
	// SSOTenantSettingsResponse.JITDisabled.
	JITDisabled *bool `json:"jitDisabled,omitempty"`

	// IgnoreDomainVerification skips the DNS TXT record check for the SSO domains this request adds, even
	// when the project requires verified SSO domains. It is sent only when true and is not part of the
	// stored settings.
	IgnoreDomainVerification bool `json:"-"`
}

type SSOTenantSettingsResponse struct {
	Tenant *Tenant                  `json:"tenant,omitempty"`
	Saml   *SSOSAMLSettingsResponse `json:"saml,omitempty"`
	Oidc   *SSOOIDCSettings         `json:"oidc,omitempty"`
	SSOID  string                   `json:"ssoId,omitempty"`
	// AuthenticationOnly marks the configuration as verifying identity only: a login through it
	// creates no user and issues no session. This is the field to read on a load; the one nested
	// under Oidc is write-only and the server never sets it.
	AuthenticationOnly bool `json:"authenticationOnly,omitempty"`
	// JITDisabled reports that JIT provisioning is off for this configuration: a login through it
	// signs in only users who already exist. This is the field to read on a load; the one nested
	// under Oidc is write-only and the server never sets it.
	JITDisabled bool `json:"jitDisabled,omitempty"`
}

type SSOTenantAllSettingsResponse struct {
	SSOSettings []*SSOTenantSettingsResponse `json:"SSOSettings,omitempty"`
}

type GenerateSSOConfigurationLinkResponse struct {
	AdminSSOConfigurationLink string `json:"adminSSOConfigurationLink,omitempty"`
}

// TenantDomainVerificationRecord is the DNS TXT record that proves a tenant owns a domain
type TenantDomainVerificationRecord struct {
	// The domain to publish the TXT record on
	Domain string `json:"domain,omitempty"`
	// The values the TXT record can hold: publishing any one of them verifies the domain
	TXTValues []string `json:"txtValues,omitempty"`
}

// TenantDomainVerification is the result of verifying a tenant domain
type TenantDomainVerification struct {
	// The checked domain
	Domain string `json:"domain,omitempty"`
	// Whether the domain's DNS TXT record proves the tenant owns it
	Verified bool `json:"verified,omitempty"`
}

type RecalculateSSOMappingsRequest struct {
	TenantID string `json:"tenantId,omitempty"`
	SSOID    string `json:"ssoId,omitempty"`
}

// PasswordPolicy - represents the rules for valid passwords configured in the policy
// in the Descope console. This can be used to implement client-side validation of new
// user passwords for a better user experience. Either way, the comprehensive
// policy is always enforced by Descope on the server side.
type PasswordPolicy struct {
	MinLength       int32 `json:"minLength,omitempty"`
	Lowercase       bool  `json:"lowercase,omitempty"`
	Uppercase       bool  `json:"uppercase,omitempty"`
	Number          bool  `json:"number,omitempty"`
	NonAlphanumeric bool  `json:"nonAlphanumeric,omitempty"`
}

type AuthFactor string

const (
	AuthFactorUnknown  AuthFactor = ""
	AuthFactorEmail    AuthFactor = "email"
	AuthFactorPhone    AuthFactor = "sms"
	AuthFactorSaml     AuthFactor = "fed"
	AuthFactorOAuth    AuthFactor = "oauth"
	AuthFactorWebauthn AuthFactor = "webauthn"
	AuthFactorTOTP     AuthFactor = "totp"
	AuthFactorMFA      AuthFactor = "mfa"
	AuthFactorPassword AuthFactor = "pwd"
)

type Token struct {
	RefreshExpiration int64  `json:"refreshExpiration,omitempty"`
	Expiration        int64  `json:"expiration,omitempty"`
	JWT               string `json:"jwt,omitempty"`
	ID                string `json:"id,omitempty"`
	ProjectID         string `json:"projectId,omitempty"`
	// Audience holds the values of the token's aud claim, which is not part of Claims.
	Audience []string       `json:"audience,omitempty"`
	Claims   map[string]any `json:"claims,omitempty"`
}

// SessionValidationOptions holds the options of a session validation or refresh call.
// Build it with SessionValidationOption functions such as WithAudience.
type SessionValidationOptions struct {
	// Audience holds the audience values the caller accepts.
	Audience []string
	// AudienceSet is true when WithAudience was passed, also with no values.
	AudienceSet bool
}

// SessionValidationOption is an option of the session validation and refresh functions.
type SessionValidationOption func(*SessionValidationOptions)

// WithAudience makes a session validation or refresh fail unless the aud claim of the session
// token holds at least one of the given values. It replaces the audience set in the client
// Config for this call. Passing no value, or only empty values, fails the call, so a missing
// setting never turns the check off.
func WithAudience(audience ...string) SessionValidationOption {
	return func(o *SessionValidationOptions) {
		o.Audience = audience
		o.AudienceSet = true
	}
}

// NewSessionValidationOptions applies the given options in order.
func NewSessionValidationOptions(options ...SessionValidationOption) *SessionValidationOptions {
	o := &SessionValidationOptions{}
	for _, option := range options {
		if option != nil {
			option(o)
		}
	}
	return o
}

// GetDPoPThumbprint returns the cnf.jkt claim from the token, or empty string if absent.
// A non-empty value means the token is DPoP-bound and a matching proof must be validated.
func (to *Token) GetDPoPThumbprint() string {
	if to.Claims == nil {
		return ""
	}
	cnf, ok := to.Claims["cnf"].(map[string]any)
	if !ok {
		return ""
	}
	jkt, _ := cnf["jkt"].(string)
	return jkt
}

func (to *Token) GetTenants() []string {
	tenants := to.getTenants()
	if len(tenants) == 0 && to.Claims != nil && to.Claims[ClaimDescopeCurrentTenant] != nil {
		return []string{to.Claims[ClaimDescopeCurrentTenant].(string)}
	}
	return maps.Keys(tenants)
}

func (to *Token) GetTenantValue(tenant, key string) any {
	tenants := to.getTenants()
	if info, ok := tenants[tenant].(map[string]any); ok {
		return info[key]
	}
	return nil
}

func (to *Token) IsPermitted(permission string) bool {
	permitted := false
	if to.Claims != nil {
		if rawPerm, ok := to.Claims[ClaimAuthorizedGlobalPermissions]; ok {
			if permissions, ok := rawPerm.([]any); ok {
				for i := range permissions {
					if permissions[i] == permission {
						permitted = true
						break
					}
				}
			}
		}
	}
	return permitted
}

func (to *Token) IsPermittedPerTenant(tenant string, permission string) bool {
	permitted := false
	tenants := to.getTenants()
	if to.Claims[ClaimDescopeCurrentTenant] == tenant && len(tenants) == 0 {
		return to.IsPermitted(permission)
	}
	tPermissions, ok := tenants[tenant]
	if ok {
		if tPermissionsMap, ok := tPermissions.(map[string]any); ok {
			if rawPerm, ok := tPermissionsMap[ClaimAuthorizedGlobalPermissions]; ok {
				if permissions, ok := rawPerm.([]any); ok {
					for i := range permissions {
						if permissions[i] == permission {
							permitted = true
							break
						}
					}
				}
			}
		}
	}
	return permitted
}

func (to *Token) getTenants() map[string]any {
	if to.Claims != nil {
		if tenants, ok := to.Claims[ClaimAuthorizedTenants].(map[string]any); ok {
			return tenants
		}
	}
	return make(map[string]any)
}

func (to *Token) CustomClaim(value string) any {
	if to.Claims != nil {
		return to.Claims[value]
	}
	return nil
}

func (to *Token) AuthFactors() []AuthFactor {
	if to.Claims == nil {
		return nil
	}
	var afs []AuthFactor
	factors, ok := to.Claims["amr"]
	if ok {
		factorsArr, ok := factors.([]any)
		if ok {
			for i := range factorsArr {
				af, ok := factorsArr[i].(string)
				if ok {
					afs = append(afs, AuthFactor(af))
				} else {
					logger.LogInfo("Unknown auth-factor type [%T]", factorsArr[i]) //notest
				}
			}
		} else {
			logger.LogInfo("Unknown amr value type [%T]", factors) //notest
		}
	}
	// cases of no factors are not interesting, so not going to log them
	return afs
}

func (to *Token) IsMFA() bool {
	return len(to.AuthFactors()) > 1
}

type LoginOptions struct {
	Stepup                   bool              `json:"stepup,omitempty"`
	MFA                      bool              `json:"mfa,omitempty"`
	RevokeOtherSessions      bool              `json:"revokeOtherSessions,omitempty"`
	RevokeOtherSessionsTypes []string          `json:"revokeOtherSessionsTypes,omitempty"`
	CustomClaims             map[string]any    `json:"customClaims,omitempty"`
	TemplateID               string            `json:"templateId,omitempty"`      // for overriding the default messaging template
	TemplateOptions          map[string]string `json:"templateOptions,omitempty"` // for providing messaging template options (templates that are being sent via email / text message)
	TenantID                 string            `json:"tenantId,omitempty"`        // for associating the authentication with a specific tenant
	SSOAppID                 string            `json:"ssoAppId,omitempty"`        // the federated application the user signs in to; with the project's restoreLastTenant setting on, the session gets the tenant the user last selected in that application
}

func (lo *LoginOptions) IsJWTRequired() bool {
	return lo != nil && (lo.Stepup || lo.MFA)
}

type AccessKeyLoginOptions struct {
	CustomClaims   map[string]any `json:"customClaims,omitempty"`
	SelectedTenant string         `json:"selectedTenant,omitempty"`
	// Resource is optional, and only applies to an access key bound to a resource. When set, it must exactly
	// match one of the resource's URIs. The token audience is the resource's URIs either way.
	Resource string `json:"resource,omitempty"`
}

type SignUpOptions struct {
	CustomClaims    map[string]any    `json:"customClaims,omitempty"`
	TemplateID      string            `json:"templateId,omitempty"`      // for overriding the default messaging template
	TemplateOptions map[string]string `json:"templateOptions,omitempty"` // for providing messaging template options (templates that are being sent via email / text message)
	TenantID        string            `json:"-"`                         // for associating the authentication with a specific tenant
}

type EmbeddedLinkLoginOptions struct {
	LoginOptions
	Timeout int64 `json:"timeout,omitempty"` // timeout in seconds for the embedded link to be valid, default is 60 seconds
}

// LogoutOptions are the options of a logout or a logout of all devices.
type LogoutOptions struct {
	// SSOLogout also logs the user out of their SSO identity provider. When the session signed in through
	// a SAML SSO configuration with single logout on, LogoutResponse.SSOLogoutURL is set. The Descope
	// session ends either way.
	SSOLogout bool `json:"ssoLogout,omitempty"`
	// RedirectURL is where the browser lands once the identity provider has logged the user out. Used only
	// with SSOLogout, and must be in the project's approved domains. Empty uses the SSO configuration's
	// redirect URL.
	RedirectURL string `json:"redirectUrl,omitempty"`
}

// LogoutResponse is the result of a logout with LogoutOptions.
type LogoutResponse struct {
	// SSOLogoutURL is set by a logout with LogoutOptions.SSOLogout when the session signed in through a SAML
	// SSO configuration with single logout on: send the browser here to log the user out of the identity
	// provider too. Empty when there is nothing to do at the identity provider.
	SSOLogoutURL string `json:"ssoLogoutUrl,omitempty"`
}

type JWTResponse struct {
	SessionJwt       string        `json:"sessionJwt,omitempty"`
	RefreshJwt       string        `json:"refreshJwt,omitempty"`
	CookieDomain     string        `json:"cookieDomain,omitempty"`
	CookiePath       string        `json:"cookiePath,omitempty"`
	CookieMaxAge     int32         `json:"cookieMaxAge,omitempty"`
	CookieExpiration int32         `json:"cookieExpiration,omitempty"`
	User             *UserResponse `json:"user,omitempty"`
	FirstSeen        bool          `json:"firstSeen,omitempty"`
	IDPResponse      *IDPResponse  `json:"idpResponse,omitempty"`
	TenantSSOID      string        `json:"tenantSSOID,omitempty"`
}

type EnchantedLinkResponse struct {
	PendingRef  string `json:"pendingRef,omitempty"`  // Pending referral code used to poll enchanted link authentication status
	LinkID      string `json:"linkId,omitempty"`      // Link id, on which link the user should click
	MaskedEmail string `json:"maskedEmail,omitempty"` // Masked email to which the email was sent
}

type PhoneEnchantedLinkResponse struct {
	PendingRef  string `json:"pendingRef,omitempty"`  // Pending referral code used to poll enchanted link authentication status
	LinkID      string `json:"linkId,omitempty"`      // Link id, on which link the user should click
	MaskedPhone string `json:"maskedPhone,omitempty"` // Masked phone to which the text message was sent
}

func NewAuthenticationInfo(jRes *JWTResponse, sessionToken, refreshToken *Token) *AuthenticationInfo {
	if jRes == nil {
		jRes = &JWTResponse{}
	}

	if sessionToken == nil || refreshToken == nil {
		logger.LogDebug("Building new authentication info object with empty sessionToken(%t)/refreshToken(%t)", sessionToken == nil, refreshToken == nil)
	}

	return &AuthenticationInfo{
		SessionToken: sessionToken,
		RefreshToken: refreshToken,
		User:         jRes.User,
		FirstSeen:    jRes.FirstSeen,
		IDPResponse:  jRes.IDPResponse,
		TenantSSOID:  jRes.TenantSSOID,
	}
}

func NewToken(JWT string, token jwt.Token) *Token {
	if token == nil {
		return nil
	}

	issuer, _ := token.Issuer()
	parts := strings.Split(issuer, "/")
	projectID := parts[len(parts)-1]
	sub, _ := token.Subject()
	claims := privateClaims(token)
	subRaw, ok := claims["dsub"]
	if ok {
		subStr, ok := subRaw.(string)
		if ok {
			sub = subStr
		}
	}
	expiration, _ := token.Expiration()
	audience, _ := token.Audience()
	return &Token{
		JWT:        JWT,
		ID:         sub,
		ProjectID:  projectID,
		Expiration: expiration.Unix(),
		Audience:   audience,
		Claims:     claims,
	}
}

func privateClaims(token jwt.Token) map[string]any {
	claims := map[string]any{}
	for _, name := range token.Keys() {
		switch name {
		case jwt.IssuerKey, jwt.SubjectKey, jwt.AudienceKey, jwt.ExpirationKey, jwt.NotBeforeKey, jwt.IssuedAtKey, jwt.JwtIDKey:
			continue
		}
		var value any
		_ = token.Get(name, &value)
		claims[name] = value
	}
	return claims
}

type InviteOptions struct {
	InviteURL       string            `json:"inviteUrl,omitempty"`
	SendMail        *bool             `json:"sendMail,omitempty"`        // send invite via mail, default is according to project settings
	SendSMS         *bool             `json:"sendSMS,omitempty"`         // send invite via text message, default is according to project settings
	TemplateOptions map[string]string `json:"templateOptions,omitempty"` // for providing messaging template options (templates that are being sent via email / text message)
	TemplateID      string            `json:"-"`
	Locale          string            `json:"locale,omitempty"` // locale for the invite message
}

type User struct {
	Name       string `json:"name,omitempty"`
	GivenName  string `json:"givenName,omitempty"`
	MiddleName string `json:"middleName,omitempty"`
	FamilyName string `json:"familyName,omitempty"`
	Phone      string `json:"phone,omitempty"`
	Email      string `json:"email,omitempty"`
}

type UserRequest struct {
	User               `json:",inline"`
	Roles              []string            `json:"roles,omitempty"`
	Tenants            []*AssociatedTenant `json:"tenants,omitempty"`
	CustomAttributes   map[string]any      `json:"customAttributes,omitempty"`
	Picture            string              `json:"picture,omitempty"`
	VerifiedEmail      *bool               `json:"verifiedEmail,omitempty"`
	VerifiedPhone      *bool               `json:"verifiedPhone,omitempty"`
	AdditionalLoginIDs []string            `json:"additionalLoginIds,omitempty"`
	SSOAppIDs          []string            `json:"ssoAppIDs,omitempty"`
	FamilyAssociations []*AssociatedFamily `json:"familyAssociations,omitempty"`
	Strict             bool                `json:"strict,omitempty"`
}

type PatchUserRequest struct {
	Name               *string              `json:"name,omitempty"`
	GivenName          *string              `json:"givenName,omitempty"`
	MiddleName         *string              `json:"middleName,omitempty"`
	FamilyName         *string              `json:"familyName,omitempty"`
	Phone              *string              `json:"phone,omitempty"`
	Email              *string              `json:"email,omitempty"`
	Roles              *[]string            `json:"roles,omitempty"`
	Tenants            *[]*AssociatedTenant `json:"tenants,omitempty"`
	CustomAttributes   map[string]any       `json:"customAttributes,omitempty"`
	Picture            *string              `json:"picture,omitempty"`
	VerifiedEmail      *bool                `json:"verifiedEmail,omitempty"`
	VerifiedPhone      *bool                `json:"verifiedPhone,omitempty"`
	SSOAppIDs          *[]string            `json:"ssoAppIds,omitempty"`
	SCIM               *bool                `json:"scim,omitempty"`
	Status             *UserStatus          `json:"status,omitempty"`
	AdditionalLoginIDs *[]string            `json:"additionalLoginIds,omitempty"`
	// FamilyAssociations replaces the user's full family membership when set (even to an empty
	// list). Leave nil to keep the user's families unchanged.
	FamilyAssociations *[]*AssociatedFamily `json:"familyAssociations,omitempty"`
	Strict             bool                 `json:"strict,omitempty"`
}

type PatchUserBatchRequest struct {
	LoginID           string `json:"loginId,omitempty"`
	*PatchUserRequest `json:",inline"`
}

type BatchUser struct {
	LoginID     string             `json:"loginId,omitempty"`
	Password    *BatchUserPassword `json:"password,omitempty"`
	Seed        *string            `json:"seed,omitempty"`
	Status      UserStatus         `json:"status,omitempty"`
	UserRequest `json:",inline"`
}

// Set a cleartext or prehashed password for a new user (only one should be set).
type BatchUserPassword struct {
	Cleartext string
	Hashed    *BatchUserPasswordHashed
}

// Set the kind of prehashed password for a user (only one should be set).
type BatchUserPasswordHashed struct {
	Bcrypt   *BatchUserPasswordBcrypt   `json:"bcrypt,omitempty"`
	Firebase *BatchUserPasswordFirebase `json:"firebase,omitempty"`
	Pbkdf2   *BatchUserPasswordPbkdf2   `json:"pbkdf2,omitempty"`
	Django   *BatchUserPasswordDjango   `json:"django,omitempty"`
	Phpass   *BatchUserPasswordPhpass   `json:"phpass,omitempty"`
	Md5      *BatchUserPasswordMd5      `json:"md5,omitempty"`
	Sha      *BatchUserPasswordSha      `json:"sha,omitempty"`
	Argon2   *BatchUserPasswordArgon2   `json:"argon2,omitempty"`
}

type BatchUserPasswordBcrypt struct {
	Hash string `json:"hash"` // the bcrypt hash in plaintext format, for example "$2a$..."
}

type BatchUserPasswordFirebase struct {
	Hash          []byte `json:"hash"`          // the hash in raw bytes (base64 strings should be decoded first)
	Salt          []byte `json:"salt"`          // the salt in raw bytes (base64 strings should be decoded first)
	SaltSeparator []byte `json:"saltSeparator"` // the salt separator (usually 1 byte long)
	SignerKey     []byte `json:"signerKey"`     // the signer key (base64 strings should be decoded first)
	Memory        int    `json:"memory"`        // the memory cost value (usually between 12 to 17)
	Rounds        int    `json:"rounds"`        // the rounds cost value (usually between 6 to 10)
}

type BatchUserPasswordPbkdf2 struct {
	Hash       []byte `json:"hash"`       // the hash in raw bytes (base64 strings should be decoded first)
	Salt       []byte `json:"salt"`       // the salt in raw bytes (base64 strings should be decoded first)
	Iterations int    `json:"iterations"` // the iterations cost value (usually in the thousands)
	Type       string `json:"type"`       // the hash name (sha1, sha256, sha512)
}

type BatchUserPasswordDjango struct {
	Hash string `json:"hash"` // the django hash in plaintext format, for example "pbkdf2_sha256$..."
}

type BatchUserPasswordPhpass struct {
	Hash       string `json:"hash"`       // the hash as base64 encoded string with . and / characters
	Salt       string `json:"salt"`       // the salt as base64 encoded string with . and / characters
	Iterations int    `json:"iterations"` // the iterations cost value (usually in the tens of thousands)
	Type       string `json:"type"`       // the hash name (md5, sha512)
}

type BatchUserPasswordMd5 struct {
	Hash string `json:"hash"` // the md5 hash in hex format, for example "68f724c9ad..."
}

type BatchUserPasswordSha struct {
	Hash string `json:"hash"` // the SHA hash in hex format, for example "68f724c9ad..."
	Type string `json:"type"` // the type of SHA hash (sha1, sha256, sha512)
	Salt string `json:"salt"` // the salt in hex format, for example "5d41402abc4b2a76b9719d911017c592"
}

type BatchUserPasswordArgon2 struct {
	Hash       []byte `json:"hash"`       // the hash in raw bytes (base64 strings should be decoded first)
	Salt       []byte `json:"salt"`       // the salt in raw bytes (base64 strings should be decoded first)
	Iterations int    `json:"iterations"` // the memory cost value (usually between 1 to 10)
	Memory     int    `json:"memory"`     // the memory cost value in kilobytes (usually between 1,000 to 1,000,000)
	Threads    int    `json:"threads"`    // the threads cost value (usually between 1 to 10)
}

type UserResponse struct {
	User             `json:",inline"`
	UserID           string                          `json:"userId,omitempty"`
	LoginIDs         []string                        `json:"loginIds,omitempty"`
	VerifiedEmail    bool                            `json:"verifiedEmail,omitempty"`
	VerifiedPhone    bool                            `json:"verifiedPhone,omitempty"`
	RoleNames        []string                        `json:"roleNames,omitempty"`
	RoleIDs          []string                        `json:"roleIds,omitempty"`
	UserTenants      []*UserResponseAssociatedTenant `json:"userTenants,omitempty"`
	Status           string                          `json:"status,omitempty"`
	Picture          string                          `json:"picture,omitempty"`
	Test             bool                            `json:"test,omitempty"`
	CustomAttributes map[string]any                  `json:"customAttributes,omitempty"`
	CreatedTime      int32                           `json:"createdTime,omitempty"`
	ModifiedTime     int32                           `json:"modifiedTime,omitempty"`
	TOTP             bool                            `json:"totp,omitempty"`
	WebAuthn         bool                            `json:"webauthn,omitempty"`
	Password         bool                            `json:"password,omitempty"`
	SAML             bool                            `json:"saml,omitempty"`
	OIDC             bool                            `json:"oidc,omitempty"`
	SCIM             bool                            `json:"scim,omitempty"`
	OAuth            map[string]bool                 `json:"oauth,omitempty"`
	SSOAppIDs        []string                        `json:"ssoAppIds,omitempty"`
	Dependent        bool                            `json:"dependent,omitempty"`
	UserFamilies     []*UserFamily                   `json:"userFamilies,omitempty"`
	// SCIMTenantID is the tenant whose SCIM connection provisioned the user, empty when none or ambiguous
	SCIMTenantID string `json:"scimTenantId,omitempty"`
	// SAMLTenantID is the tenant whose SAML SSO created the user or merged the user's login into it,
	// empty when none or ambiguous
	SAMLTenantID string `json:"samlTenantId,omitempty"`
	// OIDCTenantID is the tenant whose OIDC SSO created the user or merged the user's login into it,
	// empty when none or ambiguous
	OIDCTenantID string `json:"oidcTenantId,omitempty"`
	// LockReason is the auth method that triggered brute-force protection (password, totp,
	// recovery_codes, security_questions), empty when none
	LockReason string `json:"lockReason,omitempty"`
	// TempLockExpiration is when a temporary lock ends, in unix seconds (0 when none); the user is
	// temporarily locked while TempLockExpiration > now
	TempLockExpiration int64 `json:"tempLockExpiration,omitempty"`
}

type MeTenant struct {
	ID               string         `json:"id"`
	Name             string         `json:"name"`
	CustomAttributes map[string]any `json:"customAttributes,omitempty"`
}

type TenantsResponse struct {
	Tenants []MeTenant `json:"tenants,omitempty"`
}

type UserHistoryResponse struct {
	UserID         string `json:"userId,omitempty"`
	LoginTime      int32  `json:"loginTime,omitempty"`
	City           string `json:"city,omitempty"`
	Country        string `json:"country,omitempty"`
	IP             string `json:"ip,omitempty"`
	SelectedTenant string `json:"selectedTenant,omitempty"`
}

type UsersFailedResponse struct {
	Failure string        `json:"failure,omitempty"`
	User    *UserResponse `json:"user,omitempty"`
}

type UsersBatchResponse struct {
	CreatedUsers     []*UserResponse        `json:"createdUsers,omitempty"`
	PatchedUsers     []*UserResponse        `json:"patchedUsers,omitempty"`
	FailedUsers      []*UsersFailedResponse `json:"failedUsers,omitempty"`
	AdditionalErrors map[string]string      `json:"additionalErrors,omitempty"`
}

func (ur *UserResponse) GetCreatedTime() time.Time {
	return time.Unix(int64(ur.CreatedTime), 0)
}

type ProviderTokenOptions struct {
	WithRefreshToken bool `json:"withRefreshToken,omitempty"`
	ForceRefresh     bool `json:"forceRefresh,omitempty"`
}

type ProviderTokenResponse struct {
	Provider       string   `json:"provider,omitempty"`
	ProviderUserID string   `json:"providerUserID,omitempty"`
	AccessToken    string   `json:"accessToken,omitempty"`
	Expiration     uint32   `json:"expiration,omitempty"`
	Scopes         []string `json:"scopes,omitempty"`
	RefreshToken   string   `json:"refreshToken,omitempty"`
}

type UpdateOptions struct {
	AddToLoginIDs      bool              `json:"addToLoginIDs,omitempty"`
	OnMergeUseExisting bool              `json:"onMergeUseExisting,omitempty"`
	TemplateOptions    map[string]string `json:"templateOptions,omitempty"` // for providing messaging template options (templates that are being sent via email / text message)
	TemplateID         string            `json:"templateId,omitempty"`
	ProviderID         string            `json:"providerId,omitempty"`
	// MFA, when true, preserves the auth methods already on the refresh token and adds the
	// updated factor to them (so the resulting amr keeps the previously-passed factors)
	// instead of replacing it with a single factor. Requires a valid refresh token on the
	// request. Currently applies to the OTP update phone / email flows.
	MFA bool `json:"mfa,omitempty"`
}

type NOTPTemplates struct {
	VerifyTemplateID  string `json:"verifyTemplateId,omitempty"`
	SuccessTemplateID string `json:"successTemplateId,omitempty"`
	ErrorTemplateID   string `json:"errorTemplateId,omitempty"`
}

type NOTPUpdateOptions struct {
	AddToLoginIDs      bool              `json:"addToLoginIDs,omitempty"`
	OnMergeUseExisting bool              `json:"onMergeUseExisting,omitempty"`
	TemplateOptions    map[string]string `json:"templateOptions,omitempty"` // for providing messaging template options (templates that are being sent via email / text message)
	ProviderID         string            `json:"providerId,omitempty"`
	Templates          *NOTPTemplates    `json:"templates,omitempty"`
	Locale             string            `json:"locale,omitempty"` // locale for the message
}

type AccessKeyResponse struct {
	ID               string              `json:"id,omitempty"`
	Name             string              `json:"name,omitempty"`
	RoleNames        []string            `json:"roleNames,omitempty"`
	KeyTenants       []*AssociatedTenant `json:"keyTenants,omitempty"`
	Status           string              `json:"status,omitempty"`
	CreatedTime      int32               `json:"createdTime,omitempty"`
	ExpireTime       int32               `json:"expireTime,omitempty"`
	CreatedBy        string              `json:"createdBy,omitempty"`
	ClientID         string              `json:"clientId,omitempty"`
	UserID           string              `json:"boundUserId,omitempty"`
	CustomClaims     map[string]any      `json:"customClaims,omitempty"`
	Description      string              `json:"description,omitempty"`
	PermittedIPs     []string            `json:"permittedIps,omitempty"`
	CustomAttributes map[string]any      `json:"customAttributes,omitempty"`
	// Resource is set when the access key is bound to a resource
	Resource *AccessKeyResource `json:"resource,omitempty"`
	// LastUsedTime is when the access key was last used, in epoch seconds. It can be behind by about 15 minutes.
	// 0 means that no use was recorded.
	LastUsedTime int32 `json:"lastUsedTime,omitempty"`
}

// AccessKeyResource binds an access key to one resource and a selection of the resource's permission scopes.
// Exchanging such a key returns a token whose audience is the resource's URIs, and whose permissions are only
// those granted by the selected scopes (capped by the bound user's current permissions for a key with a user).
type AccessKeyResource struct {
	// ID of the resource. On update, a new ID moves the key to that resource, and an empty ID keeps the current one.
	ID string `json:"id,omitempty"`
	// Names of the resource's permission scopes the key may use.
	Scopes []string `json:"scopes,omitempty"`
	// Remove is only used on update: when true, the key's resource is removed, turning it back into a regular
	// key that can have roles. It cannot be combined with ID or Scopes, and is never sent or returned as JSON.
	Remove bool `json:"-"`
}

// SCIMKeyRevokeMode is how SCIM keys are taken out of service when they are revoked or rotated.
type SCIMKeyRevokeMode int

const (
	// SCIMKeyRevokeModeDelete deletes the keys permanently.
	SCIMKeyRevokeModeDelete SCIMKeyRevokeMode = 0
	// SCIMKeyRevokeModeDeactivate disables the keys reversibly, so they can be restored with SCIMKey().Activate.
	SCIMKeyRevokeModeDeactivate SCIMKeyRevokeMode = 1
)

// SCIMKeyCreateResponse is returned when a SCIM access key is created or rotated.
type SCIMKeyCreateResponse struct {
	// The bearer token to configure in the identity provider. It is returned only once.
	Cleartext string             `json:"cleartext,omitempty"`
	Key       *AccessKeyResponse `json:"key,omitempty"`
	// The SCIM base URL to configure in the identity provider alongside the bearer token.
	SCIMURL       string   `json:"scimUrl,omitempty"`
	RevokedKeyIDs []string `json:"revokedKeyIds,omitempty"`
}

type SCIMKeyResponse struct {
	Key *AccessKeyResponse `json:"key,omitempty"`
	// The SSO configuration the key provisions into.
	SSOID string `json:"ssoId,omitempty"`
}

// Represents a tenant association for a User or an Access Key. The tenant ID is required
// to denote which tenant the user / access key belongs to. Roles is an optional list of
// roles for the user / access key in this specific tenant.
type AssociatedTenant struct {
	TenantID   string   `json:"tenantId"`
	TenantName string   `json:"tenantName"`
	Roles      []string `json:"roleNames,omitempty"`
}

type UserResponseAssociatedTenant struct {
	AssociatedTenant `json:",inline"`
	Permissions      []string `json:"permissions,omitempty"`
	RoleIDs          []string `json:"roleIds,omitempty"`
	// The user's status in this tenant: "disabled" when the user is disabled in it, empty otherwise
	Status string `json:"status,omitempty"`
}

// Represents a family association for a user. The family ID is required to denote which family
// the user belongs to. Roles is an optional list of the user's roles in this specific family, and
// FamilyScopedAttributes is an optional map of the user's family-scoped custom attribute values
// for this family (attribute name -> value).
type AssociatedFamily struct {
	FamilyID               string         `json:"familyId"`
	Roles                  []string       `json:"roleNames,omitempty"`
	FamilyScopedAttributes map[string]any `json:"familyScopedAttributes,omitempty"`
}

// UserFamily is a family the user belongs to, as returned on a UserResponse, including the
// user's roles, effective permissions and family-scoped custom attribute values in that family.
type UserFamily struct {
	FamilyID               string         `json:"familyId"`
	Roles                  []string       `json:"roleNames,omitempty"`
	Permissions            []string       `json:"permissions,omitempty"`
	FamilyScopedAttributes map[string]any `json:"familyScopedAttributes,omitempty"`
}

// Family groups a set of users (e.g. a guardian and their dependents) that can share access
// and family-scoped custom attributes.
type Family struct {
	ID               string         `json:"id"`
	Name             string         `json:"name"`
	CustomAttributes map[string]any `json:"customAttributes,omitempty"`
	Disabled         bool           `json:"disabled,omitempty"`
	Photo            string         `json:"photo,omitempty"`
	CreatedTime      int32          `json:"createdTime,omitempty"`
}

// FamilyRequest is used to create a new family. Name is required.
type FamilyRequest struct {
	Name             string         `json:"name"`
	CustomAttributes map[string]any `json:"customAttributes,omitempty"`
	Photo            string         `json:"photo,omitempty"`
	Disabled         bool           `json:"disabled,omitempty"`
}

// UpdateFamilyRequest is used to partially update an existing family. Every field is optional
// and only sent (and applied) when non-nil, so unset fields leave the family's current values
// untouched. CustomAttributes replaces all of the family's custom attributes, it is not merged.
type UpdateFamilyRequest struct {
	Name             *string        `json:"name,omitempty"`
	CustomAttributes map[string]any `json:"customAttributes,omitempty"`
	Photo            *string        `json:"photo,omitempty"`
	Disabled         *bool          `json:"disabled,omitempty"`
}

// Options for searching families. Leaving all options empty returns all families.
//
// Page - allows to paginate over the results. Pages start at 0 and must be non-negative.
// Size - limits the number of returned families (up to 1000). Leave at 0 to return the default amount.
type FamilySearchOptions struct {
	IDs              []string
	Names            []string
	Text             string
	CustomAttributes map[string]any
	Page             int32
	Size             int32
}

// FamilyDependentRequest is used to create a dependent (shadow profile) user in a family,
// i.e. a user with no login credentials of their own.
//
// When LoginID is empty it is derived from the name. The email and phone are never used as the
// login ID since a dependent may share them with their guardian.
//
// FamilyScopedAttributes is an optional map of the dependent's family-scoped custom attribute
// values in this family (attribute name -> value).
type FamilyDependentRequest struct {
	User                   `json:",inline"`
	LoginID                string         `json:"loginId,omitempty"`
	Picture                string         `json:"picture,omitempty"`
	CustomAttributes       map[string]any `json:"customAttributes,omitempty"`
	FamilyScopedAttributes map[string]any `json:"familyScopedAttributes,omitempty"`
}

// FamilySettings are the project's family account settings.
type FamilySettings struct {
	Enabled                    bool  `json:"enabled"`
	MaxFamilyMembers           int32 `json:"maxFamilyMembers"`
	AllowMultipleFamiliesUsers bool  `json:"allowMultipleFamiliesUsers"`
}

// FamilySettingsRequest is used to partially update the project's family account settings.
// Only the fields that are set (non-nil) are updated. MaxFamilyMembers must be at least 1.
type FamilySettingsRequest struct {
	Enabled                    *bool  `json:"enabled,omitempty"`
	MaxFamilyMembers           *int32 `json:"maxFamilyMembers,omitempty"`
	AllowMultipleFamiliesUsers *bool  `json:"allowMultipleFamiliesUsers,omitempty"`
}

// Represents a mapping between a set of groups of users and a role that will be assigned to them.
type RoleMapping struct {
	Groups []string
	Role   string
}

// Represents a SAML mapping between Descope and IDP user attributes
type AttributeMapping struct {
	Name             string            `json:"name,omitempty"`
	GivenName        string            `json:"givenName,omitempty"`
	MiddleName       string            `json:"middleName,omitempty"`
	FamilyName       string            `json:"familyName,omitempty"`
	Picture          string            `json:"picture,omitempty"`
	Email            string            `json:"email,omitempty"`
	PhoneNumber      string            `json:"phoneNumber,omitempty"`
	Group            string            `json:"group,omitempty"`
	CustomAttributes map[string]string `json:"customAttributes,omitempty"`
}

type RoleInheritance string

const RoleInheritanceDefault RoleInheritance = ""
const RoleInheritanceNone RoleInheritance = "none"
const RoleInheritanceUserOnly RoleInheritance = "userOnly"

// SSOAuthType is the authentication type of an SSO configuration. None means the configuration is
// disabled: it keeps its stored settings, mappings and domains, and serves no logins until it is
// set back to Saml or Oidc.
type SSOAuthType string

const SSOAuthTypeNone SSOAuthType = "none"
const SSOAuthTypeSaml SSOAuthType = "saml"
const SSOAuthTypeOidc SSOAuthType = "oidc"

type Tenant struct {
	ID                      string          `json:"id"`
	Name                    string          `json:"name"`
	SelfProvisioningDomains []string        `json:"selfProvisioningDomains"`
	CustomAttributes        map[string]any  `json:"customAttributes,omitempty"`
	AuthType                string          `json:"authType,omitempty"`
	Domains                 []string        `json:"domains,omitempty"`
	CreatedTime             int32           `json:"createdTime,omitempty"`
	EnforceSSO              bool            `json:"enforceSSO,omitempty"`
	Disabled                bool            `json:"disabled,omitempty"`
	EnforceSSOExclusions    []string        `json:"enforceSSOExclusions,omitempty"`
	RoleInheritance         RoleInheritance `json:"roleInheritance,omitempty"`
	FederatedAppIDs         []string        `json:"federatedAppIds,omitempty"`
}

type TenantRequest struct {
	Name                    string          `json:"name"`
	SelfProvisioningDomains []string        `json:"selfProvisioningDomains"`
	CustomAttributes        map[string]any  `json:"customAttributes,omitempty"`
	EnforceSSO              bool            `json:"enforceSSO,omitempty"`
	Disabled                bool            `json:"disabled,omitempty"`
	ParentTenantID          string          `json:"parentId,omitempty"` // applicable only for creation request
	EnforceSSOExclusions    []string        `json:"enforceSSOExclusions,omitempty"`
	RoleInheritance         RoleInheritance `json:"roleInheritance,omitempty"`
	FederatedAppIDs         []string        `json:"federatedAppIds,omitempty"`
	Strict                  bool            `json:"strict,omitempty"`
}

// PatchTenantRequest is used to partially update an existing tenant. ID is
// required; every other field is optional and only sent (and applied) when
// non-nil, so unset fields leave the tenant's current values untouched.
type PatchTenantRequest struct {
	ID                      string           `json:"id"`
	Name                    *string          `json:"name,omitempty"`
	SelfProvisioningDomains *[]string        `json:"selfProvisioningDomains,omitempty"`
	CustomAttributes        map[string]any   `json:"customAttributes,omitempty"`
	AuthType                *string          `json:"authType,omitempty"` // Deprecated: kept for backward compatibility
	Disabled                *bool            `json:"disabled,omitempty"`
	EnforceSSO              *bool            `json:"enforceSSO,omitempty"`
	EnforceSSOExclusions    *[]string        `json:"enforceSSOExclusions,omitempty"`
	FederatedAppIDs         *[]string        `json:"federatedAppIds,omitempty"`
	RoleInheritance         *RoleInheritance `json:"roleInheritance,omitempty"`
	Strict                  bool             `json:"strict,omitempty"`
}

type TenantSearchOptions struct {
	IDs                     []string
	Names                   []string
	SelfProvisioningDomains []string
	CustomAttributes        map[string]any
	AuthType                string
}

type TenantSettings struct {
	Domains                    []string `json:"domains,omitempty"`
	SelfProvisioningDomains    []string `json:"selfProvisioningDomains,omitempty"`
	AuthType                   string   `json:"authType,omitempty"`
	SessionSettingsEnabled     bool     `json:"sessionSettingsEnabled,omitempty"`
	RefreshTokenExpiration     int32    `json:"refreshTokenExpiration,omitempty"`
	RefreshTokenExpirationUnit string   `json:"refreshTokenExpirationUnit,omitempty"`
	SessionTokenExpiration     int32    `json:"sessionTokenExpiration,omitempty"`
	SessionTokenExpirationUnit string   `json:"sessionTokenExpirationUnit,omitempty"`
	StepupTokenExpiration      int32    `json:"stepupTokenExpiration,omitempty"`
	StepupTokenExpirationUnit  string   `json:"stepupTokenExpirationUnit,omitempty"`
	EnableInactivity           bool     `json:"enableInactivity,omitempty"`
	InactivityTime             int32    `json:"inactivityTime,omitempty"`
	InactivityTimeUnit         string   `json:"inactivityTimeUnit,omitempty"`
	JITDisabled                bool     `json:"JITDisabled,omitempty"`
	// Tenant level SSO Setup Suite settings, inherited by every SSO configuration link of the tenant.
	// Left untouched by ConfigureSettings when nil
	SSOSetupSuiteSettings *SSOSetupSuiteSettings `json:"ssoSetupSuiteSettings,omitempty"`
	// IgnoreDomainVerification skips the DNS TXT record check for the domains this request adds, even
	// when the project requires verified SSO domains. It is sent only when true and is not part of the
	// stored settings.
	IgnoreDomainVerification bool `json:"-"`
}

type SSOSetupSuiteSettings struct {
	Enabled bool   `json:"enabled,omitempty"`
	StyleID string `json:"styleId,omitempty"`
	// Features hidden from the SSO Setup Suite. Left untouched by ConfigureSettings when nil
	DisabledFeatures *SSOSetupSuiteDisabledFeatures `json:"disabledFeatures,omitempty"`
}

type SSOSetupSuiteDisabledFeatures struct {
	SAML         bool `json:"saml,omitempty"`
	OIDC         bool `json:"oidc,omitempty"`
	SCIM         bool `json:"scim,omitempty"`
	SSODomains   bool `json:"ssoDomains,omitempty"`
	GroupMapping bool `json:"groupMapping,omitempty"`
	RoleMapping  bool `json:"roleMapping,omitempty"`
	FGAMapping   bool `json:"fgaMapping,omitempty"`
	SSO          bool `json:"sso,omitempty"`
	Audit        bool `json:"audit,omitempty"`
}

type SAMLIDPAttributeMappingInfo struct {
	Name  string `json:"name"`
	Type  string `json:"type"`
	Value string `json:"value"`
}

type SAMLIDPRoleGroupMappingInfo struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

type SAMLIDPGroupsMappingInfo struct {
	Name       string                        `json:"name"`
	Type       string                        `json:"type"`
	FilterType string                        `json:"filterType"`
	Value      string                        `json:"value"`
	Roles      []SAMLIDPRoleGroupMappingInfo `json:"roles"`
}

type SSOApplicationSAMLSettings struct {
	LoginPageURL        string                        `json:"loginPageUrl"`
	IdpCert             string                        `json:"idpCert"`
	UseMetadataInfo     bool                          `json:"useMetadataInfo"`
	MetadataURL         string                        `json:"metadataUrl"`
	EntityID            string                        `json:"entityId"`
	AcsURL              string                        `json:"acsUrl"`
	Certificate         string                        `json:"certificate"`
	AttributeMapping    []SAMLIDPAttributeMappingInfo `json:"attributeMapping"`
	GroupsMapping       []SAMLIDPGroupsMappingInfo    `json:"groupsMapping"`
	IdpMetadataURL      string                        `json:"idpMetadataUrl"`
	IdpEntityID         string                        `json:"idpEntityId"`
	IdpSSOURL           string                        `json:"idpSsoUrl"`
	AcsAllowedCallbacks []string                      `json:"acsAllowedCallbacks"`
	DefaultRelayState   string                        `json:"defaultRelayState"`
	IdpInitiatedURL     string                        `json:"idpInitiatedUrl"`
	SubjectNameIDType   string                        `json:"subjectNameIdType"`
	SubjectNameIDFormat string                        `json:"subjectNameIdFormat"`
	ForceAuthentication bool                          `json:"forceAuthentication"`
	IdpLogoutURL        string                        `json:"idpLogoutUrl"`
	LogoutRedirectURL   string                        `json:"logoutRedirectUrl"`
	// The signature algorithm used to sign SAML responses. Only applies to IdP-initiated flows —
	// SP-initiated flows use the algorithm from the SP's SAML request. Use "sha256" for SHA-256;
	// leave empty for the default (SHA-1).
	DefaultSignatureAlgorithm string `json:"defaultSignatureAlgorithm"`
	// SAML Single Logout (SLO) settings, see SAMLApplicationRequest
	SingleLogoutEnabled     bool   `json:"singleLogoutEnabled"`
	SPSingleLogoutURL       string `json:"spSingleLogoutUrl"`
	SPSingleLogoutBinding   string `json:"spSingleLogoutBinding"`
	SingleLogoutPropagation string `json:"singleLogoutPropagation"`
	SingleLogoutScope       string `json:"singleLogoutScope"`
	// NotifyOnForceLogout is whether a force logout of the user notifies this application, see
	// SAMLApplicationRequest
	NotifyOnForceLogout bool `json:"notifyOnForceLogout"`
}

type SSOApplicationOIDCSettings struct {
	LoginPageURL         string             `json:"loginPageUrl"`
	Issuer               string             `json:"issuer"`
	DiscoveryURL         string             `json:"discoveryUrl"`
	ForceAuthentication  bool               `json:"forceAuthentication"`
	JWTBearerSettings    *JWTBearerSettings `json:"jwtBearerSettings,omitempty"`
	BackChannelLogoutURL string             `json:"backChannelLogoutUrl,omitempty"`
	// Dedicated client credentials and per-app policy. ClientID is computed (populated on load).
	// The client secret is obtained via GetApplicationSecret / RotateApplicationSecret, not this struct.
	// Empty values preserve legacy access-key behavior.
	ClientID                  string   `json:"clientId,omitempty"`
	ClientType                string   `json:"clientType,omitempty"` // "", "confidential", or "public"
	ApprovedRedirectURLs      []string `json:"approvedRedirectUrls,omitempty"`
	AuthorizationCodeDisabled bool     `json:"authorizationCodeDisabled,omitempty"`
	ClientCredentialsDisabled bool     `json:"clientCredentialsDisabled,omitempty"`
	RefreshTokenDisabled      bool     `json:"refreshTokenDisabled,omitempty"`
	JWTBearerDisabled         bool     `json:"jwtBearerDisabled,omitempty"`
	DeviceCodeDisabled        bool     `json:"deviceCodeDisabled,omitempty"`
	// ForcePkce requires PKCE on the authorization-code flow in addition to client authentication.
	ForcePkce bool `json:"forcePkce,omitempty"`
	// DefaultAudience controls the default aud of issued tokens for modern apps (non-empty ClientType):
	// "projectId", "clientId", or "" (both). Legacy apps always use the project ID; empty preserves it.
	DefaultAudience string `json:"defaultAudience,omitempty"`
	// LogoutPropagation is how far a logout at the application's end-session endpoint reaches: "none"
	// (the default, empty) only ends the user's sessions, "allApps" also logs the user out of their other
	// applications.
	LogoutPropagation string `json:"logoutPropagation,omitempty"`
	// NotifyOnForceLogout is whether a force logout of the user (the Console's, or the management API's
	// logout of all of a user's devices) notifies this application: with a BackChannelLogoutURL, it is
	// sent a logout token. Off by default.
	NotifyOnForceLogout bool `json:"notifyOnForceLogout,omitempty"`
}

type SSOApplication struct {
	ID            string                       `json:"id"`
	Name          string                       `json:"name"`
	Description   string                       `json:"description"`
	Enabled       bool                         `json:"enabled"`
	Logo          string                       `json:"logo"`
	AppType       string                       `json:"appType"`
	SAMLSettings  *SSOApplicationSAMLSettings  `json:"samlSettings"`
	OIDCSettings  *SSOApplicationOIDCSettings  `json:"oidcSettings"`
	WSFedSettings *SSOApplicationWSFedSettings `json:"wsFedSettings"`
	// CustomAttributes holds this app's per-app custom attribute values, keyed by attribute name.
	CustomAttributes map[string]any `json:"customAttributes,omitempty"`
}

// SSOApplicationCustomAttribute defines a project-wide SSO (federated) application custom attribute
// schema. The available types match the other entity custom attributes: 1=text, 2=number, 3=boolean,
// 4=singleSelect, 5=multiSelect, 6=date, 7=monthDay.
type SSOApplicationCustomAttribute struct {
	Name            string                                 `json:"name"`
	Type            int32                                  `json:"type"`
	DisplayName     string                                 `json:"displayName,omitempty"`
	Options         []*SSOApplicationCustomAttributeOption `json:"options,omitempty"`
	DefaultValue    any                                    `json:"defaultValue,omitempty"`
	EditPermissions []string                               `json:"editPermissions,omitempty"`
	ViewPermissions []string                               `json:"viewPermissions,omitempty"`
}

type SSOApplicationCustomAttributeOption struct {
	Label string `json:"label,omitempty"`
	Value string `json:"value,omitempty"`
}

// ClientSecretMeta describes a single client secret of an SSO or third party (inbound)
// application, without the secret value itself. Name is a human-readable UI label used to
// identify the secret; the actual authentication credential is the cleartext returned only
// when the secret is added or revealed. Status is one of "active", "disabled" or "expired".
// ExpireTime and CreatedTime are epoch seconds; an ExpireTime of 0 means the secret never expires.
type ClientSecretMeta struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Status      string `json:"status"`
	ExpireTime  int32  `json:"expireTime"`
	CreatedTime int32  `json:"createdTime"`
}

type OIDCApplicationRequest struct {
	ID                   string             `json:"id"`
	Name                 string             `json:"name"`
	Description          string             `json:"description"`
	Enabled              bool               `json:"enabled"`
	Logo                 string             `json:"logo"`
	LoginPageURL         string             `json:"loginPageUrl"`
	ForceAuthentication  bool               `json:"forceAuthentication"`
	JWTBearerSettings    *JWTBearerSettings `json:"jwtBearerSettings,omitempty"`
	BackChannelLogoutURL string             `json:"backChannelLogoutUrl,omitempty"`
	// Dedicated client credentials and per-app policy (all optional; empty preserves legacy behavior).
	// ClientID / ClientSecret let you import an existing OIDC client on create only (immutable
	// afterward): ClientID must be unique within the project; when empty the client_id is computed and
	// the client_secret is generated server-side (fetch/rotate it via the application secret methods).
	ClientID                  string   `json:"clientId,omitempty"`
	ClientSecret              string   `json:"clientSecret,omitempty"`
	ClientType                string   `json:"clientType,omitempty"` // "confidential" or "public"; if empty on create, the account's default applies (the created app's ClientType shows which)
	ApprovedRedirectURLs      []string `json:"approvedRedirectUrls,omitempty"`
	AuthorizationCodeDisabled bool     `json:"authorizationCodeDisabled,omitempty"`
	ClientCredentialsDisabled bool     `json:"clientCredentialsDisabled,omitempty"`
	RefreshTokenDisabled      bool     `json:"refreshTokenDisabled,omitempty"`
	JWTBearerDisabled         bool     `json:"jwtBearerDisabled,omitempty"`
	DeviceCodeDisabled        bool     `json:"deviceCodeDisabled,omitempty"`
	// ForcePkce requires PKCE on the authorization-code flow in addition to client authentication.
	ForcePkce bool `json:"forcePkce,omitempty"`
	// DefaultAudience controls the default aud of issued tokens for modern apps (non-empty ClientType):
	// "projectId", "clientId", or "" (both). Legacy apps always use the project ID; empty preserves it.
	DefaultAudience string `json:"defaultAudience,omitempty"`
	// LogoutPropagation is how far a logout at the application's end-session endpoint reaches: "none"
	// (the default, empty) only ends the user's sessions, "allApps" also logs the user out of their other
	// applications. It's always sent, so an update without it sets it back to "none".
	LogoutPropagation string `json:"logoutPropagation"`
	// NotifyOnForceLogout is whether a force logout of the user (the Console's, or the management API's
	// logout of all of a user's devices) notifies this application: with a BackChannelLogoutURL, it is
	// sent a logout token. Off by default, and always sent, so an update without it turns it off.
	NotifyOnForceLogout bool `json:"notifyOnForceLogout"`
	// CustomAttributes holds this app's per-app custom attribute values, keyed by attribute name.
	CustomAttributes map[string]any `json:"customAttributes,omitempty"`
}

type SAMLApplicationRequest struct {
	ID                  string                        `json:"id"`
	Name                string                        `json:"name"`
	Description         string                        `json:"description"`
	Enabled             bool                          `json:"enabled"`
	Logo                string                        `json:"logo"`
	LoginPageURL        string                        `json:"loginPageUrl"`
	UseMetadataInfo     bool                          `json:"useMetadataInfo"`
	MetadataURL         string                        `json:"metadataUrl"`
	EntityID            string                        `json:"entityId"`
	AcsURL              string                        `json:"acsUrl"`
	Certificate         string                        `json:"certificate"`
	AttributeMapping    []SAMLIDPAttributeMappingInfo `json:"attributeMapping"`
	GroupsMapping       []SAMLIDPGroupsMappingInfo    `json:"groupsMapping"`
	AcsAllowedCallbacks []string                      `json:"acsAllowedCallbacks"`
	DefaultRelayState   string                        `json:"defaultRelayState"`
	SubjectNameIDType   string                        `json:"subjectNameIdType"`
	SubjectNameIDFormat string                        `json:"subjectNameIdFormat"`
	ForceAuthentication bool                          `json:"forceAuthentication"`
	LogoutRedirectURL   string                        `json:"logoutRedirectUrl"`
	// The signature algorithm used to sign SAML responses. Only applies to IdP-initiated flows —
	// SP-initiated flows use the algorithm from the SP's SAML request. Use "sha256" for SHA-256;
	// leave empty for the default (SHA-1).
	DefaultSignatureAlgorithm string `json:"defaultSignatureAlgorithm"`
	// CustomAttributes holds this app's per-app custom attribute values, keyed by attribute name.
	CustomAttributes map[string]any `json:"customAttributes,omitempty"`

	// SAML Single Logout (SLO).
	//
	// SingleLogoutEnabled turns SLO on. The service provider can then log the user out with a signed
	// LogoutRequest, and it is sent a LogoutRequest, naming the user by the application's NameID, when a
	// logout reaches the user's applications (the user's own logout of all devices, a force logout when
	// the application's NotifyOnForceLogout is on, or another application's logout that propagates). That
	// includes every SLO application the user can sign in to, not only ones the user used. A logout without
	// a browser (the user's own logout of all devices, a force logout) reaches only applications with the
	// "soap" binding. Off by default, and always sent: update replaces the whole application, so an update
	// without it turns single logout off.
	SingleLogoutEnabled bool `json:"singleLogoutEnabled"`
	// SPSingleLogoutURL is the service provider's SingleLogoutService URL. Required when SLO is on and the
	// application is not configured by metadata URL; empty takes it from the service provider's metadata.
	SPSingleLogoutURL string `json:"spSingleLogoutUrl"`
	// SPSingleLogoutBinding is the binding of SPSingleLogoutURL: "redirect", "post" or "soap" (server to
	// server, requires an https URL). Empty is the default: with an SP Single Logout URL, HTTP-Redirect;
	// without one, from the service provider's metadata (SOAP when it offers an https SOAP endpoint, else
	// HTTP-Redirect, else HTTP-POST). Without a URL, an explicit binding takes the metadata endpoint with
	// that binding.
	SPSingleLogoutBinding string `json:"spSingleLogoutBinding"`
	// SingleLogoutPropagation is what a logout started by the service provider reaches: "none" (the
	// default) none of the user's other applications, "allApps" also logs the user out of their other
	// applications (OIDC applications only when every session of the user ended).
	SingleLogoutPropagation string `json:"singleLogoutPropagation"`
	// SingleLogoutScope is which sessions a logout started by the service provider ends: "session" (the
	// default) the sessions the LogoutRequest's SessionIndex values name, "allSessions" every session of the
	// user. With "session", a LogoutRequest with no SessionIndex, or with one Descope didn't issue, ends the
	// browser's Descope session when the browser has one for the user, else every session of the user its
	// NameID names, and one with several SessionIndex values that aren't all Descope's ends every session of
	// the user. A visit to the logout URL without a LogoutRequest always ends every session of the user.
	SingleLogoutScope string `json:"singleLogoutScope"`
	// NotifyOnForceLogout is whether a force logout of the user (the Console's, or the management API's
	// logout of all of a user's devices) notifies this application: with SLO over the "soap" binding, it
	// is sent a LogoutRequest. Off by default, and always sent, so an update without it turns it off.
	NotifyOnForceLogout bool `json:"notifyOnForceLogout"`
}

type WSFedApplicationRequest struct {
	ID                    string                        `json:"id"`
	Name                  string                        `json:"name"`
	Description           string                        `json:"description"`
	Enabled               bool                          `json:"enabled"`
	Logo                  string                        `json:"logo"`
	LoginPageURL          string                        `json:"loginPageUrl"`
	Realm                 string                        `json:"realm"`
	ReplyURL              string                        `json:"replyUrl"`
	ReplyAllowedCallbacks []string                      `json:"replyAllowedCallbacks"`
	AttributeMapping      []SAMLIDPAttributeMappingInfo `json:"attributeMapping"`
	GroupsMapping         []SAMLIDPGroupsMappingInfo    `json:"groupsMapping"`
	ForceAuthentication   bool                          `json:"forceAuthentication"`
	LogoutRedirectURL     string                        `json:"logoutRedirectUrl"`
	ErrorRedirectURL      string                        `json:"errorRedirectUrl"`
	// CustomAttributes holds this app's per-app custom attribute values, keyed by attribute name.
	CustomAttributes map[string]any `json:"customAttributes,omitempty"`
}

type SSOApplicationWSFedSettings struct {
	LoginPageURL          string                        `json:"loginPageUrl"`
	Realm                 string                        `json:"realm"`
	ReplyURL              string                        `json:"replyUrl"`
	ReplyAllowedCallbacks []string                      `json:"replyAllowedCallbacks"`
	AttributeMapping      []SAMLIDPAttributeMappingInfo `json:"attributeMapping"`
	GroupsMapping         []SAMLIDPGroupsMappingInfo    `json:"groupsMapping"`
	ForceAuthentication   bool                          `json:"forceAuthentication"`
	LogoutRedirectURL     string                        `json:"logoutRedirectUrl"`
	ErrorRedirectURL      string                        `json:"errorRedirectUrl"`
	IdpInitiatedURL       string                        `json:"idpInitiatedUrl"`
	IdpMetadataURL        string                        `json:"idpMetadataUrl"`
	IdpEntityID           string                        `json:"idpEntityId"`
	IdpSSOURL             string                        `json:"idpSsoUrl"`
	IdpCert               string                        `json:"idpCert"`
}

type SSOApplicationSearchOptions struct {
	IDs     []string
	Names   []string
	AppType string
}

type Permission struct {
	ID          string `json:"id,omitempty"`
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
}

// PermissionUpdateRequest is a single item in a batch permission update.
// Either Name or ID must be provided to identify the permission to update.
type PermissionUpdateRequest struct {
	Name        string `json:"name,omitempty"`
	ID          string `json:"id,omitempty"`
	NewName     string `json:"newName"`
	Description string `json:"description,omitempty"`
}

type Role struct {
	ID              string   `json:"id,omitempty"`
	Name            string   `json:"name"`
	Description     string   `json:"description,omitempty"`
	PermissionNames []string `json:"permissionNames,omitempty"`
	CreatedTime     int32    `json:"createdTime,omitempty"`
	TenantID        string   `json:"tenantId,omitempty"`
	Default         bool     `json:"default,omitempty"`
	Private         bool     `json:"private,omitempty"`
}

// RoleUpdateRequest is a single item in a batch role update.
// Either Name or ID must be provided to identify the role to update.
type RoleUpdateRequest struct {
	Name            string   `json:"name,omitempty"`
	ID              string   `json:"id,omitempty"`
	NewName         string   `json:"newName"`
	Description     string   `json:"description,omitempty"`
	PermissionNames []string `json:"permissionNames,omitempty"`
	TenantID        string   `json:"tenantId,omitempty"`
	Default         bool     `json:"default,omitempty"`
	Private         bool     `json:"private,omitempty"`
}

func (r *Role) GetCreatedTime() time.Time {
	return time.Unix(int64(r.CreatedTime), 0)
}

// ScopeClaimMappingEntry binds a single OIDC scope to the JWT claims it produces.
// Each claim value may be a static string or a {{...}} template resolved at
// token-generation time. Description is a free-form, human-readable note shown in
// the console and is never used at token-generation time.
type ScopeClaimMappingEntry struct {
	Scope       string            `json:"scope,omitempty"`
	Claims      map[string]string `json:"claims,omitempty"`
	Description string            `json:"description,omitempty"`
}

type RoleSearchOptions struct {
	TenantIDs           []string `json:"tenantIds,omitempty"`
	RoleNames           []string `json:"roleNames,omitempty"`
	RoleNameLike        string   `json:"roleNameLike,omitempty"`
	PermissionNames     []string `json:"permissionNames,omitempty"`
	RoleIDs             []string `json:"roleIds,omitempty"`
	IncludeProjectRoles *bool    `json:"includeProjectRoles,omitempty"`
}

// CustomAttribute is a project-level custom attribute definition for users.
type CustomAttribute struct {
	Name            string                   `json:"name,omitempty"`
	Type            int32                    `json:"type,omitempty"`
	Options         []*CustomAttributeOption `json:"options,omitempty"`
	DisplayName     string                   `json:"displayName,omitempty"`
	DefaultValue    any                      `json:"defaultValue,omitempty"`
	ViewPermissions []string                 `json:"viewPermissions,omitempty"`
	EditPermissions []string                 `json:"editPermissions,omitempty"`
}

// CustomAttributeOption is a selectable value for a custom attribute of a select type.
type CustomAttributeOption struct {
	Value string `json:"value,omitempty"`
	Label string `json:"label,omitempty"`
}

// Options for searching and filtering users
//
// Limit - limits the number of returned users. Leave at 0 to return the default amount.
// Page - allows to paginate over the results. Pages start at 0 and must non-negative.
// Sort - allows to sort by fields.
// Text - allows free text search among all user's attributes.
// TenantIDs - filter by tenant IDs.
// Roles - filter by role names.
// CustomAttributes map is an optional filter for custom attributes:
// where the keys are the attribute names and the values are either a value we are searching for or list of these values in a slice.
// We currently support string, int and bool values
type UserSearchOptions struct {
	Page              int32
	Limit             int32
	Sort              []UserSearchSort
	Text              string
	Emails            []string
	Phones            []string
	Statuses          []UserStatus
	Roles             []string
	TenantIDs         []string
	SSOAppIDs         []string
	CustomAttributes  map[string]any
	WithTestUsers     bool
	TestUsersOnly     bool
	LoginIDs          []string
	UserIDs           []string
	FromCreatedTime   int64
	ToCreatedTime     int64
	FromModifiedTime  int64
	ToModifiedTime    int64
	TenantRoleIDs     map[string]*RoleList
	TenantRoleNames   map[string]*RoleList
	IncludeSubTenants bool
	FamilyIDs         []string // only return users that are members of at least one of these families
	Dependent         *bool    // when set, filter by whether the user is a family dependent
	// LockReasons returns users disabled by brute-force protection with one of these lock reasons:
	// password, totp, recovery_codes, security_questions
	LockReasons []string
	// TempLockReasons returns users currently temporarily locked (tempLockExpiration > now) with one of
	// these lock reasons: password, recovery_codes, security_questions (TOTP has no temporary lock)
	TempLockReasons []string
	// StatusTenantID makes Statuses, and sorting by status, use each user's status in this tenant instead of
	// the project status. It does not filter by tenant: also set TenantIDs to return only the tenant's users.
	StatusTenantID string
}

type UserSearchSort struct {
	Field string `json:"field"`
	Desc  bool   `json:"desc"`
}

type RoleList struct {
	Values []string `json:"values,omitempty"`
	And    bool     `json:"and,omitempty"`
}

type UserStatus string

const (
	UserStatusEnabled  UserStatus = "enabled"
	UserStatusDisabled UserStatus = "disabled"
	UserStatusInvited  UserStatus = "invited"
	UserStatusExpired  UserStatus = "expired"
)

type UserImportResponse struct {
	Users    []*UserResponse      `json:"users,omitempty"`
	Failures []*UserImportFailure `json:"failures,omitempty"`
}

type UserImportFailure struct {
	User   string `json:"user"`
	Reason string `json:"reason"`
}

type GroupMember struct {
	LoginID string `json:"loginID,omitempty"`
	UserID  string `json:"userId,omitempty"`
	Display string `json:"display,omitempty"`
}

type Group struct {
	ID      string        `json:"id"`
	Display string        `json:"display,omitempty"`
	Members []GroupMember `json:"members,omitempty"`
	// Source is the origin of the group: "scim" or "jit" (SSO SAML/OIDC assertion groups).
	Source string `json:"source,omitempty"`
	// SSOID is the SSO configuration the group came from (the ssoId bound to the SCIM token that
	// created it, or the SSO configuration used at the JIT login that persisted it). Groups from
	// the tenant's default SSO configuration report the reserved id "default_ssoid".
	SSOID string `json:"ssoId,omitempty"`
}

type FlowList struct {
	Flows []*FlowListEnty `json:"flows"`
}

type FlowListEnty struct {
	FlowID      string `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
	Disabled    bool   `json:"disabled,omitempty"`
}

type AuditRecord struct {
	ProjectID     string    `json:"projectId,omitempty"`
	UserID        string    `json:"userId,omitempty"`
	Action        string    `json:"action,omitempty"`
	Type          string    `json:"type,omitempty"`
	ActorID       string    `json:"actorId,omitempty"`
	Occurred      time.Time `json:"occurred,omitempty"`
	Device        string    `json:"device,omitempty"`
	Method        string    `json:"method,omitempty"`
	Geo           string    `json:"geo,omitempty"`
	RemoteAddress string    `json:"remoteAddress,omitempty"`
	LoginIDs      []string  `json:"loginIds,omitempty"`
	Tenants       []string
	Data          map[string]any `json:"data,omitempty"`
}

// AuditSearchOptions to filter which audits we should retrieve.
// All parameters are optional.
// `From` is currently limited to 30 days
type AuditSearchOptions struct {
	UserIDs         []string  `json:"userIds,omitempty"`         // List of user IDs to filter by
	Actions         []string  `json:"actions,omitempty"`         // List of actions to filter by
	ExcludedActions []string  `json:"excludedActions,omitempty"` // List of actions to exclude
	From            time.Time `json:"from,omitempty"`            // Retrieve records newer than given time. Limited to no older than 30 days.
	To              time.Time `json:"to,omitempty"`              // Retrieve records older than given time.
	Devices         []string  `json:"devices,omitempty"`         // List of devices to filter by. Current devices supported are "Bot"/"Mobile"/"Desktop"/"Tablet"/"Unknown"
	Methods         []string  `json:"methods,omitempty"`         // List of methods to filter by. Current auth methods are "otp"/"totp"/"magiclink"/"oauth"/"saml"/"password"
	Geos            []string  `json:"geos,omitempty"`            // List of geos to filter by. Geo is currently country code like "US", "IL", etc.
	RemoteAddresses []string  `json:"remoteAddresses,omitempty"` // List of remote addresses to filter by
	LoginIDs        []string  `json:"loginIds,omitempty"`        // List of login IDs to filter by
	Tenants         []string  `json:"tenants,omitempty"`         // List of tenants to filter by
	NoTenants       bool      `json:"noTenants"`                 // Should audits without any tenants always be included
	Text            string    `json:"text,omitempty"`            // Free text search across all fields
	Limit           int32     `json:"limit,omitempty"`           // Number of results to include per retrieved page. Current default, and max value, is 1000
	Page            int32     `json:"page,omitempty"`            // Page number of results to retrieve, zero-based. Default is 0.
}

type AuditCreateOptions struct {
	UserID   string         `json:"userId,omitempty"`
	Action   string         `json:"action,omitempty"`
	Type     string         `json:"type,omitempty"` // info/warn/error
	ActorID  string         `json:"actorId,omitempty"`
	Data     map[string]any `json:"data,omitempty"`
	TenantID string         `json:"tenantId,omitempty"`
}

type AnalyticRecord struct {
	ProjectID string    `json:"projectId,omitempty"`
	Action    string    `json:"action,omitempty"`
	Created   time.Time `json:"created,omitempty"`
	Device    string    `json:"device,omitempty"`
	Method    string    `json:"method,omitempty"`
	Geo       string    `json:"geo,omitempty"`
	Tenant    string    `json:"tenant,omitempty"`
	Referrer  string    `json:"referrer,omitempty"`
	Cnt       int       `json:"cnt,omitempty"`
}

// AnalyticsSearchOptions to filter which analytics we should retrieve.
// All parameters are optional.
// `From` is currently limited up to 12 months
type AnalyticsSearchOptions struct {
	Actions         []string  `json:"actions,omitempty"`         // List of actions to filter by
	ExcludedActions []string  `json:"excludedActions,omitempty"` // List of actions to exclude
	From            time.Time `json:"from,omitempty"`            // Retrieve analytics newer than given time. Limited to no older than 12 months.
	To              time.Time `json:"to,omitempty"`              // Retrieve records older than given time.
	Devices         []string  `json:"devices,omitempty"`         // List of devices to filter by. Current devices supported are "Bot"/"Mobile"/"Desktop"/"Tablet"/"Unknown"
	Methods         []string  `json:"methods,omitempty"`         // List of methods to filter by. Current auth methods are "otp"/"totp"/"magiclink"/"oauth"/"saml"/"password"
	Geos            []string  `json:"geos,omitempty"`            // List of geos to filter by. Geo is currently country code like "US", "IL", etc.
	Tenants         []string  `json:"tenants,omitempty"`         // List of tenants to filter by
	GroupByAction   bool      `json:"groupByAction"`             // Should we group summarized results by action
	GroupByDevice   bool      `json:"groupByDevice"`             // Should we group summarized results by device
	GroupByMethod   bool      `json:"groupByMethod"`             // Should we group summarized results by method
	GroupByGeo      bool      `json:"groupByGeo"`                // Should we group summarized results by geo
	GroupByTenant   bool      `json:"groupByTenant"`             // Should we group summarized results by tenant
	GroupByReferrer bool      `json:"groupByReferrer"`           // Should we group summarized results by referrer
	GroupByCreated  string    `json:"groupByCreated,omitempty"`  // How should we group the dates. Possible values are "h" for hour, "d" for day, "w" for week, "m" for month and "q" for quarter
}

type AuditWebhook struct {
	Name           string                       `json:"name,omitempty"`
	Description    string                       `json:"description,omitempty"`
	URL            string                       `json:"url,omitempty"`
	Authentication *ConnectorHTTPAuthentication `json:"authentication,omitempty"`
	HmacSecret     string                       `json:"hmacSecret,omitempty"`
	Headers        map[string]string            `json:"headers,omitempty"`
	Insecure       bool                         `json:"insecure,omitempty"`
	Filters        []*AuditFilters              `json:"filters,omitempty"`
}

type ConnectorHTTPAuthentication struct {
	BearerToken string                             `json:"bearerToken,omitempty"`
	Basic       *ConnectorHTTPBasicAuthentication  `json:"basic,omitempty"`
	APIKey      *ConnectorHTTPAPIKeyAuthentication `json:"apiKey,omitempty"`
}

type ConnectorHTTPBasicAuthentication struct {
	Username string `json:"username,omitempty"`
	Password string `json:"password,omitempty"`
}

type ConnectorHTTPAPIKeyAuthentication struct {
	Key   string `json:"key,omitempty"`
	Token string `json:"token,omitempty"`
}

type FilterType string

const FilterTypeAll FilterType = "all"
const FilterTypeActions FilterType = "actions"
const FilterTypeTenants FilterType = "tenants"

type Operator string

const OperatorIncludes Operator = "includes"
const OperatorExcludes Operator = "excludes"

type AuditFilters struct {
	FilterType FilterType `json:"filterType,omitempty"`
	Operator   Operator   `json:"operator,omitempty"`
	Values     []string   `json:"values,omitempty"`
}

// SnapshotExclude represents a resource type that can be excluded from snapshot import.
type SnapshotExclude string

const (
	// SnapshotExcludeLists excludes lists from the snapshot import.
	SnapshotExcludeLists SnapshotExclude = "lists"
)

type ExportSnapshotRequest struct {
	// An optional string to set the output format (leave empty for default)
	Format string `json:"format"`
}

type ExportSnapshotResponse struct {
	// All project settings and configurations represented as JSON files
	Files map[string]any `json:"files"`
}

type ImportSnapshotRequest struct {
	// All project settings and configurations represented as JSON files
	Files map[string]any `json:"files"`
	// An optional map of project entities and their secrets that will be
	// injected into the snapshot before import (see below)
	InputSecrets *SnapshotSecrets `json:"inputSecrets,omitempty"`
	// An optional list of resource types to exclude from the import
	Excludes []SnapshotExclude `json:"excludes,omitempty"`
}

type ImportSnapshotAsyncResponse struct {
	ImportID string `json:"importId"`
}

type ImportSnapshotStatus string

const (
	ImportSnapshotStatusRunning   ImportSnapshotStatus = "running"
	ImportSnapshotStatusCompleted ImportSnapshotStatus = "completed"
	ImportSnapshotStatusFailed    ImportSnapshotStatus = "failed"
)

type ImportSnapshotProcess struct {
	Status ImportSnapshotStatus  `json:"status"`
	Error  string                `json:"error,omitempty"`
	Steps  []*ImportSnapshotStep `json:"steps,omitempty"`
}

type ImportSnapshotStep struct {
	Name     string                       `json:"name"`
	Status   ImportSnapshotStatus         `json:"status"`
	Failures []*ImportSnapshotStepFailure `json:"failures,omitempty"`
}

type ImportSnapshotStepFailure struct {
	Item  string `json:"item,omitempty"`
	Error string `json:"error"`
}

type ValidateSnapshotRequest struct {
	// All project settings and configurations represented as JSON files
	Files map[string]any `json:"files"`
	// An optional map of project entities and their secrets that will be
	// injected into the snapshot before validation (see below)
	InputSecrets *SnapshotSecrets `json:"inputSecrets,omitempty"`
}

type ValidateSnapshotResponse struct {
	// Whether the validation passed or not (true if and only if Failures is empty)
	Ok bool `json:"ok"`
	// A string representation of any validation failures that were found
	Failures []string `json:"failures,omitempty"`
	// An optional object that lists which if any secret values need to be provided in
	// the request for an ImportSnapshot call so it doesn't fail (see below)
	MissingSecrets *SnapshotSecrets `json:"missingSecrets,omitempty"`
}

type SnapshotSecrets struct {
	// Any missing or input secrets for connectors in a snapshot
	Connectors []*SnapshotSecret `json:"connectors,omitempty"`
	// Any missing or input secrets for OAuth providers in a snapshot
	OAuthProviders []*SnapshotSecret `json:"oauthProviders,omitempty"`
	// Any missing or input secrets for outbound applications in a snapshot
	OutboundApps []*SnapshotSecret `json:"outboundApps,omitempty"`
}

type SnapshotSecret struct {
	// The id of the project entity that requires this secret
	ID string `json:"id"`
	// The name of the project entity that requires this secret
	Name string `json:"name"`
	// The type of secret, e.g., "bearertoken", "password"
	Type string `json:"type"`
	// The cleartext value of the secret. This value must not be empty when used in
	// request objects when calling ValidateSnapshot and ImportSnapshot. Conversely,
	// this value is an empty string when returned in ValidateSnapshotResponse to
	// signify that this is a missing secret.
	Value string `json:"value,omitempty"`
}

type Project struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Environment string   `json:"environment"`
	Tags        []string `json:"tags"`
}

type CloneProjectResponse struct {
	ProjectID   string   `json:"projectId"`
	ProjectName string   `json:"projectName"`
	Environment string   `json:"environment"`
	Tags        []string `json:"tags"`
}

type SignKey struct {
	KeyID       string `json:"keyId"`
	Algorithm   string `json:"algorithm"`
	CreatedTime int32  `json:"createdTime"`
	Signing     bool   `json:"signing,omitempty"`
	PQSigning   bool   `json:"pqSigning,omitempty"`
	Purpose     bool   `json:"purpose,omitempty"`
	Revocable   bool   `json:"revocable,omitempty"`
}

type RotateSignKeyRequest struct {
	Algorithm      string `json:"algorithm,omitempty"`
	RevokeExisting bool   `json:"revokeExisting,omitempty"`
}

type DeliveryMethod string

type OAuthProvider string

type ContextKey string

type ProjectEnvironment string

const (
	MethodWhatsApp DeliveryMethod = "whatsapp"
	MethodSMS      DeliveryMethod = "sms"
	MethodVoice    DeliveryMethod = "voice"
	MethodEmail    DeliveryMethod = "email"
	MethodEmbedded DeliveryMethod = "Embedded"

	OAuthFacebook  OAuthProvider = "facebook"
	OAuthGithub    OAuthProvider = "github"
	OAuthGoogle    OAuthProvider = "google"
	OAuthMicrosoft OAuthProvider = "microsoft"
	OAuthGitlab    OAuthProvider = "gitlab"
	OAuthApple     OAuthProvider = "apple"
	OAuthSlack     OAuthProvider = "slack"
	OAuthDiscord   OAuthProvider = "discord"
	OAuthLinkedIn  OAuthProvider = "linkedin"

	ProjectEnvironmentNone       ProjectEnvironment = ""
	ProjectEnvironmentProduction ProjectEnvironment = "production"

	SessionCookieName = "DS"
	RefreshCookieName = "DSR"

	RedirectLocationCookieName = "Location"

	ContextUserIDProperty                       = "DESCOPE_USER_ID"
	ContextUserIDPropertyKey         ContextKey = ContextUserIDProperty
	ClaimAuthorizedTenants                      = "tenants"
	ClaimAuthorizedGlobalPermissions            = "permissions"
	ClaimDescopeCurrentTenant                   = "dct"

	EnvironmentVariableProjectID         = "DESCOPE_PROJECT_ID"
	EnvironmentVariablePublicKey         = "DESCOPE_PUBLIC_KEY"
	EnvironmentVariableManagementKey     = "DESCOPE_MANAGEMENT_KEY"
	EnvironmentVariableAuthManagementKey = "DESCOPE_AUTH_MANAGEMENT_KEY" // gitleaks:allow
	EnvironmentVariableBaseURL           = "DESCOPE_BASE_URL"
	EnvironmentVariableJWTEncryptionKeys = "DESCOPE_JWT_ENCRYPTION_KEYS" // gitleaks:allow
)

type AccessType string

const AccessTypeOffline AccessType = "offline"
const AccessTypeOnline AccessType = "online"

type PromptType string

const PromptTypeNone PromptType = "none"
const PromptTypeLogin PromptType = "login"
const PromptTypeConsent PromptType = "consent"
const PromptTypeSelectAccount PromptType = "select_account"

type URLParam struct {
	Key   string `json:"key,omitempty"`
	Value string `json:"value,omitempty"`
}

type OutboundApp struct {
	ID                     string       `json:"id,omitempty"`
	Name                   string       `json:"name,omitempty"`
	Description            string       `json:"description,omitempty"`
	TemplateID             string       `json:"templateId,omitempty"`
	ClientID               string       `json:"clientId,omitempty"`
	Logo                   string       `json:"logo,omitempty"`
	DiscoveryURL           string       `json:"discoveryUrl,omitempty"`
	AuthorizationURL       string       `json:"authorizationUrl,omitempty"`
	AuthorizationURLParams []URLParam   `json:"authorizationUrlParams,omitempty"`
	TokenURL               string       `json:"tokenUrl,omitempty"`
	TokenURLParams         []URLParam   `json:"tokenUrlParams,omitempty"`
	RevocationURL          string       `json:"revocationUrl,omitempty"`
	DefaultScopes          []string     `json:"defaultScopes,omitempty"`
	DefaultRedirectURL     string       `json:"defaultRedirectUrl,omitempty"`
	CallbackDomain         string       `json:"callbackDomain,omitempty"`
	Pkce                   bool         `json:"pkce,omitempty"`
	AccessType             AccessType   `json:"accessType,omitempty"`
	Prompt                 []PromptType `json:"prompt,omitempty"`
	UseDcr                 bool         `json:"useDcr,omitempty"`
	DcrURL                 string       `json:"dcrUrl,omitempty"`
}

type CreateOutboundAppRequest struct {
	OutboundApp
	ClientSecret string `json:"clientSecret,omitempty"`
}

// Engine represents an engine resource. Secret is only populated on Create and RotateSecret;
// it is always empty on Load/LoadAll.
type Engine struct {
	ID          string `json:"id,omitempty"`
	Name        string `json:"name,omitempty"`
	Secret      string `json:"secret,omitempty"`
	CreatedTime int32  `json:"createdTime,omitempty"` // epoch seconds
}

// FetchOutboundAppUserTokenRequest represents a request to fetch an outbound app user token
type FetchOutboundAppUserTokenRequest struct {
	AppID    string                       `json:"appId"`
	UserID   string                       `json:"userId"`
	Scopes   []string                     `json:"scopes"`
	Options  *OutboundAppUserTokenOptions `json:"options,omitempty"`
	TenantID string                       `json:"tenantId,omitempty"`
}

// OutboundAppUserTokenOptions represents options for fetching a user token
type OutboundAppUserTokenOptions struct {
	WithRefreshToken bool `json:"withRefreshToken,omitempty"`
	ForceRefresh     bool `json:"forceRefresh,omitempty"`
}

// OutboundAppUserToken represents an outbound app user token
type OutboundAppUserToken struct {
	ID                string   `json:"id"`
	AppID             string   `json:"appId"`
	UserID            string   `json:"userId"`
	TokenSub          string   `json:"tokenSub"`
	AccessToken       string   `json:"accessToken"`
	AccessTokenType   string   `json:"accessTokenType"`
	AccessTokenExpiry string   `json:"accessTokenExpiry"`
	HasRefreshToken   bool     `json:"hasRefreshToken"`
	RefreshToken      string   `json:"refreshToken,omitempty"`
	LastRefreshTime   string   `json:"lastRefreshTime,omitempty"`
	LastRefreshError  string   `json:"lastRefreshError,omitempty"`
	Scopes            []string `json:"scopes"`
	TenantID          string   `json:"tenantId,omitempty"`
	GrantedBy         string   `json:"grantedBy,omitempty"`
}

// FetchOutboundAppUserTokenResponse represents the response from fetching a user token
type FetchOutboundAppUserTokenResponse struct {
	Token *OutboundAppUserToken `json:"token"`
}

// FetchOutboundAppTenantTokenRequest represents a request to fetch an outbound app tenant token
type FetchOutboundAppTenantTokenRequest struct {
	AppID    string                       `json:"appId"`
	TenantID string                       `json:"tenantId"`
	Scopes   []string                     `json:"scopes,omitempty"`
	Options  *OutboundAppUserTokenOptions `json:"options,omitempty"`
}

// UploadOutboundAppUserAPIKeyRequest represents a request to upload/set a static API key for a user
// on an apikey-type outbound application.
type UploadOutboundAppUserAPIKeyRequest struct {
	AppID    string `json:"appId"`
	UserID   string `json:"userId"`
	APIKey   string `json:"apiKey"`
	TenantID string `json:"tenantId,omitempty"`
}

// UploadOutboundAppTenantAPIKeyRequest represents a request to upload/set a static API key for a tenant
// on an apikey-type outbound application.
type UploadOutboundAppTenantAPIKeyRequest struct {
	AppID    string `json:"appId"`
	TenantID string `json:"tenantId"`
	APIKey   string `json:"apiKey"`
}

// OutboundAppUserTokenToUpload is a single OAuth token to migrate for a user. At least one of
// RefreshToken or AccessToken must be set. AccessTokenExpiry is in epoch seconds (0 means unknown).
// Used as a batch item and embedded into UploadOutboundAppUserTokenRequest.
type OutboundAppUserTokenToUpload struct {
	AppID              string   `json:"appId"`
	UserID             string   `json:"userId"`
	TenantID           string   `json:"tenantId,omitempty"`
	RefreshToken       string   `json:"refreshToken,omitempty"`
	AccessToken        string   `json:"accessToken,omitempty"`
	AccessTokenExpiry  int32    `json:"accessTokenExpiry,omitempty"`
	AccessTokenType    string   `json:"accessTokenType,omitempty"`
	Scopes             []string `json:"scopes,omitempty"`
	ExternalIdentifier string   `json:"externalIdentifier,omitempty"`
	IDToken            string   `json:"idToken,omitempty"`
	GrantedBy          string   `json:"grantedBy,omitempty"`
}

// OutboundAppTenantTokenToUpload is a single OAuth token to migrate for a tenant. At least one of
// RefreshToken or AccessToken must be set. AccessTokenExpiry is in epoch seconds (0 means unknown).
// Used as a batch item and embedded into UploadOutboundAppTenantTokenRequest.
type OutboundAppTenantTokenToUpload struct {
	AppID              string   `json:"appId"`
	TenantID           string   `json:"tenantId"`
	RefreshToken       string   `json:"refreshToken,omitempty"`
	AccessToken        string   `json:"accessToken,omitempty"`
	AccessTokenExpiry  int32    `json:"accessTokenExpiry,omitempty"`
	AccessTokenType    string   `json:"accessTokenType,omitempty"`
	Scopes             []string `json:"scopes,omitempty"`
	ExternalIdentifier string   `json:"externalIdentifier,omitempty"`
	IDToken            string   `json:"idToken,omitempty"`
	GrantedBy          string   `json:"grantedBy,omitempty"`
}

// UploadOutboundAppUserTokenRequest uploads a single OAuth token for a user. When VerifyRefresh is
// true, the refresh token is verified against the provider before persisting; nothing is written if
// the verification fails.
type UploadOutboundAppUserTokenRequest struct {
	OutboundAppUserTokenToUpload
	VerifyRefresh bool `json:"verifyRefresh,omitempty"`
}

// UploadOutboundAppTenantTokenRequest uploads a single OAuth token for a tenant. When VerifyRefresh is
// true, the refresh token is verified against the provider before persisting; nothing is written if
// the verification fails.
type UploadOutboundAppTenantTokenRequest struct {
	OutboundAppTenantTokenToUpload
	VerifyRefresh bool `json:"verifyRefresh,omitempty"`
}

// OutboundAppTokenUploadFailure describes a single per-item failure from a batch upload. Only the
// identifier relevant to the variant is populated (UserID for the user batch, TenantID for the tenant batch).
type OutboundAppTokenUploadFailure struct {
	AppID     string `json:"appId"`
	UserID    string `json:"userId,omitempty"`
	TenantID  string `json:"tenantId,omitempty"`
	ErrorCode string `json:"errorCode"`
	Reason    string `json:"reason"`
}

// BatchUploadOutboundAppTokensResponse is returned by the batch upload endpoints. Batch upload is
// all-or-nothing: a non-empty Failures slice means no tokens were committed.
type BatchUploadOutboundAppTokensResponse struct {
	Failures []*OutboundAppTokenUploadFailure `json:"failures"`
}

// OutboundSCIMConfiguration represents an outbound SCIM configuration attached to a federated
// SSO application. The configuration is identified end-to-end by AppID; there is no separate
// id/name because both are derived from the SSO app.
// LastExportTime and LastProcessingTime are epoch seconds. Version is optimistic-concurrency
// versioning maintained by the backend — pass it back unchanged on update to detect conflicting
// concurrent writes. Version serializes as a JSON string in proto3, so the ",string" tag is required.
type OutboundSCIMConfiguration struct {
	AppID              string                         `json:"appId,omitempty"`
	Configuration      *OutboundSCIMConfigurationData `json:"configuration,omitempty"`
	Enabled            bool                           `json:"enabled,omitempty"`
	LastExportTime     int32                          `json:"lastExportTime,omitempty"`
	LastProcessingTime int32                          `json:"lastProcessingTime,omitempty"`
	Failures           int32                          `json:"failures,omitempty"`
	Version            int64                          `json:"version,string,omitempty"`
}

// OutboundSCIMConfigurationData is the provider-specific configuration blob for an
// outbound SCIM connector. Field names mirror the SCIM connector template
// (content/connectors/templates/scim/metadata.json). Secret-typed fields
// (hmacSecret, awsAccessKeyId, awsSecretAccessKey, rfc9421PrivateKey) are stored
// encrypted server-side; the backend returns them masked on Load — never plaintext.
type OutboundSCIMConfigurationData struct {
	// BaseURL is the SCIM SP root, e.g. "https://scim.example.com". Required.
	BaseURL string `json:"baseUrl"`
	// IgnoreUnverifiedPhones drops phone numbers that aren't verified from outgoing SCIM payloads.
	IgnoreUnverifiedPhones bool `json:"ignoreUnverifiedPhones,omitempty"`
	// IgnoreUnverifiedEmails drops emails that aren't verified from outgoing SCIM payloads.
	IgnoreUnverifiedEmails bool `json:"ignoreUnverifiedEmails,omitempty"`
	// UserMapping maps Descope user attributes to SCIM attributes.
	UserMapping []OutboundSCIMUserMapping `json:"userMapping,omitempty"`
	// Authentication carries HTTP auth used for every SCIM request.
	Authentication *OutboundSCIMHTTPAuth `json:"authentication,omitempty"`
	// Headers are extra HTTP headers sent with every SCIM request. Values may be secret-typed.
	Headers []OutboundSCIMHeader `json:"headers,omitempty"`
	// HMACSecret signs the base64-encoded payload; the signature is delivered in
	// the "x-descope-webhook-s256" header. Secret-typed — returned masked on Load.
	HMACSecret string `json:"hmacSecret,omitempty"`
	// AWSAuthType enables AWS Signature V4 signing. One of "none" (default) | "credentials".
	AWSAuthType string `json:"awsAuthType,omitempty"`
	// AWSAccessKeyID is required when AWSAuthType == "credentials". Secret-typed.
	AWSAccessKeyID string `json:"awsAccessKeyId,omitempty"`
	// AWSSecretAccessKey is required when AWSAuthType == "credentials". Secret-typed.
	AWSSecretAccessKey string `json:"awsSecretAccessKey,omitempty"`
	// AWSService is the AWS service to target (e.g. "lambda", "execute-api"). Required when AWSAuthType == "credentials".
	AWSService string `json:"awsService,omitempty"`
	// RFC9421SigningEnabled turns on RFC 9421 HTTP Message Signatures.
	RFC9421SigningEnabled bool `json:"rfc9421SigningEnabled,omitempty"`
	// RFC9421PrivateKey is a PEM private key (ECDSA/Ed25519/RSA) or HMAC secret. Secret-typed.
	RFC9421PrivateKey string `json:"rfc9421PrivateKey,omitempty"`
	// RFC9421KeyID is the key id included in the signature metadata.
	RFC9421KeyID string `json:"rfc9421KeyId,omitempty"`
	// RFC9421Components lists HTTP message components covered by the signature
	// (comma-separated, e.g. "@method,@target-uri,@authority"). Empty means defaults.
	RFC9421Components string `json:"rfc9421Components,omitempty"`
	// RFC9421SignatureTTL is how long the signature is valid, in seconds. Default 300.
	RFC9421SignatureTTL int32 `json:"rfc9421SignatureTTL,omitempty"`
	// Insecure disables TLS certificate verification. Do not use in production.
	Insecure bool `json:"insecure,omitempty"`
}

// OutboundSCIMUserMapping maps one Descope user attribute to a SCIM SP attribute.
// SrcKey is the Descope side (dot-path allowed, e.g. "customAttributes.foo").
type OutboundSCIMUserMapping struct {
	SrcKey    string `json:"srcKey"`
	Namespace string `json:"namespace"`
	DestKey   string `json:"destKey"`
}

// OutboundSCIMHeader is a single HTTP header sent with every SCIM request. Secret
// headers are stored encrypted server-side and returned masked on Load.
type OutboundSCIMHeader struct {
	Key    string `json:"key"`
	Value  string `json:"value"`
	Secret bool   `json:"secret,omitempty"`
}

// OutboundSCIMHTTPAuthMethod enumerates supported HTTP auth methods.
type OutboundSCIMHTTPAuthMethod string

const (
	OutboundSCIMAuthMethodNone                    OutboundSCIMHTTPAuthMethod = "none"
	OutboundSCIMAuthMethodBearerToken             OutboundSCIMHTTPAuthMethod = "bearerToken"
	OutboundSCIMAuthMethodAPIKey                  OutboundSCIMHTTPAuthMethod = "apiKey"
	OutboundSCIMAuthMethodBasic                   OutboundSCIMHTTPAuthMethod = "basicAuth"
	OutboundSCIMAuthMethodOAuth2ClientCredentials OutboundSCIMHTTPAuthMethod = "oauth2ClientCredentials" //nolint:gosec // enum discriminator value, not a credential
)

// OutboundSCIMHTTPAuth is a flat auth-config with a Method discriminator and the
// method-specific credentials under the matching sub-field. Only the field
// matching Method is used at request time; others are ignored server-side.
type OutboundSCIMHTTPAuth struct {
	Method                  OutboundSCIMHTTPAuthMethod           `json:"method"`
	BearerToken             string                               `json:"bearerToken,omitempty"`
	APIKey                  *OutboundSCIMAPIKeyAuth              `json:"apiKey,omitempty"`
	BasicAuth               *OutboundSCIMBasicAuth               `json:"basicAuth,omitempty"`
	OAuth2ClientCredentials *OutboundSCIMOAuth2ClientCredentials `json:"oauth2ClientCredentials,omitempty"`
}

// OutboundSCIMAPIKeyAuth carries an API key credential. Key is the header name, Token is the value.
type OutboundSCIMAPIKeyAuth struct {
	Key   string `json:"key"`
	Token string `json:"token"`
}

// OutboundSCIMBasicAuth carries HTTP basic-auth credentials.
type OutboundSCIMBasicAuth struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

// OutboundSCIMOAuth2ClientCredentials carries an OAuth2 client-credentials grant configuration.
// Scopes is space-separated. AuthStyle is one of "header" (default) or "body".
type OutboundSCIMOAuth2ClientCredentials struct {
	ClientID            string                            `json:"clientId"`
	ClientSecret        string                            `json:"clientSecret"`
	AuthURL             string                            `json:"authUrl"`
	Scopes              string                            `json:"scopes,omitempty"`
	AuthStyle           string                            `json:"authStyle,omitempty"`
	TokenRequestHeaders []OutboundSCIMOAuth2RequestHeader `json:"tokenRequestHeaders,omitempty"`
}

// OutboundSCIMOAuth2RequestHeader is one extra header sent to the OAuth2 token endpoint.
type OutboundSCIMOAuth2RequestHeader struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// CreateOutboundSCIMConfigurationRequest is the request body for creating an outbound SCIM
// configuration on the federated SSO app identified by AppID. The connector name is derived
// server-side from the app.
type CreateOutboundSCIMConfigurationRequest struct {
	AppID         string                         `json:"appId"`
	Configuration *OutboundSCIMConfigurationData `json:"configuration,omitempty"`
}

// UpdateOutboundSCIMConfigurationRequest is the request body for updating an outbound SCIM
// configuration. AppID identifies which app's SCIM configuration to update. Version must be
// the value returned by the last Load/Create/Update so the backend can reject stale writes.
type UpdateOutboundSCIMConfigurationRequest struct {
	AppID         string                         `json:"appId"`
	Configuration *OutboundSCIMConfigurationData `json:"configuration,omitempty"`
	Version       int64                          `json:"version,string,omitempty"`
}

type ThirdPartyApplicationScope struct {
	Name        string   `json:"name"`
	Description string   `json:"description"`
	Values      []string `json:"values"`
}

// ThirdPartyApplicationScopeClaimMapping maps a requested OAuth scope to the JWT claims it produces.
type ThirdPartyApplicationScopeClaimMapping struct {
	Scope string `json:"scope"`
	// Claims maps a claim name to a value template. Consulted only when UseProjectMapping is false.
	Claims map[string]string `json:"claims,omitempty"`
	// Description is shown on the consent screen for this scope.
	Description string `json:"description,omitempty"`
	// UseProjectMapping, when true, reuses the project-wide scope→claims mapping for this scope
	// (the Claims field is ignored).
	UseProjectMapping bool `json:"useProjectMapping,omitempty"`
	// Mandatory, when true, means the scope is always granted and cannot be deselected on consent.
	Mandatory bool `json:"mandatory,omitempty"`
}

type IssuerSettings struct {
	JWKsURI             string `json:"jwksUri,omitempty"`
	SignAlgorithm       string `json:"signAlgorithm,omitempty"`
	UserInfoURI         string `json:"userInfoUri,omitempty"`
	ExternalIDFieldName string `json:"externalIdFieldName,omitempty"`
}

type JWTBearerSettings struct {
	Issuers map[string]*IssuerSettings `json:"issuers,omitempty"`
}

// XAAIssuerSettings is a trusted issuer for Cross-App Access (XAA / ID-JAG), extending the base issuer
// config with per-issuer JIT provisioning (parity with the SSO login JIT).
type XAAIssuerSettings struct {
	JWKsURI             string `json:"jwksUri,omitempty"`
	SignAlgorithm       string `json:"signAlgorithm,omitempty"`
	UserInfoURI         string `json:"userInfoUri,omitempty"`
	ExternalIDFieldName string `json:"externalIdFieldName,omitempty"`
	// Cross-App Access JIT provisioning, per trusted issuer (parity with the SSO login JIT).
	// JITDisabled signs in only, without creating users. AttributeMapping maps assertion claims to user
	// fields. Group-to-role mapping reuses the tenant's shared SSO group mapping.
	JITDisabled      bool              `json:"jitDisabled,omitempty"`
	AttributeMapping *AttributeMapping `json:"attributeMapping,omitempty"`
}

// XAAJWTBearerSettings holds the trusted issuers and jwt-bearer grant configuration for a single SSO
// configuration's Cross-App Access (XAA / ID-JAG) trust settings.
type XAAJWTBearerSettings struct {
	Issuers map[string]*XAAIssuerSettings `json:"issuers,omitempty"`
	// JWTBearerGrantType* select which values are used when minting a jwt-bearer grant
	// (ID-JAG / Cross-App Access). Empty means the default is used.
	JWTBearerGrantTypeAudienceToUse     string `json:"jwtBearerGrantTypeAudienceToUse,omitempty"`
	JWTBearerGrantTypeScopeToUse        string `json:"jwtBearerGrantTypeScopeToUse,omitempty"`
	JWTBearerGrantTypeCustomClaimsToUse string `json:"jwtBearerGrantTypeCustomClaimsToUse,omitempty"`
}

// SSOXAASettings is the write payload for a single SSO configuration's Cross-App Access (XAA / ID-JAG)
// trust settings. Settings holds the trusted issuers (keyed by issuer URL) and jwt-bearer grant
// configuration; the remaining fields are the config-level shared group/role mapping, which is shared
// across SAML / OIDC / SCIM / XAA for the sso_id (NOT a per-issuer mapping). Role references are by name
// and resolved to role ids server-side.
type SSOXAASettings struct {
	// Enabled toggles Cross-App Access (ID-JAG) for this SSO configuration.
	Enabled bool `json:"enabled,omitempty"`
	// Settings holds the trusted issuers and jwt-bearer grant configuration.
	Settings *XAAJWTBearerSettings `json:"settings,omitempty"`
	// RoleMappings maps IdP groups to Descope roles by role name.
	RoleMappings         []*RoleMapping              `json:"roleMappings,omitempty"`
	DefaultSSORoles      []string                    `json:"defaultSSORoles,omitempty"`
	FgaMappings          map[string]*FGAGroupMapping `json:"fgaMappings,omitempty"`
	DefaultFgaRelations  []*FGAGroupMappingRelation  `json:"defaultFgaRelations,omitempty"` // granted on login when no FGA group mapping applies; on configure nil keeps the stored relations, an empty non-nil slice clears them
	GroupsPriority       []string                    `json:"groupsPriority,omitempty"`      // list of group names in priority order (first = highest priority)
	GroupPriorityEnabled bool                        `json:"groupPriorityEnabled,omitempty"`
	AllowOverrideRoles   bool                        `json:"allowOverrideRoles,omitempty"`
	ProviderID           string                      `json:"providerID,omitempty"` // selected IdP provider template id (display metadata; mirrors SSOSAMLSettings providerID)

	// AuthenticationOnly classifies the configuration as verifying identity only: a login through it
	// does not create, update or sign in a user, and returns the IdP response instead of a session.
	// Setting it through any one protocol classifies the whole configuration, so this field, the SAML
	// one and the OIDC one all reach the same place.
	//
	// It is a pointer because, unlike the rest of this object, the server treats it as optional rather
	// than as part of the full replacement: nil is not sent and leaves whatever is stored, so an
	// ordinary settings save cannot clear a classification by omission. False clears it.
	//
	// A Cross-App Access token exchange through a classified configuration is refused: its output is
	// an access token bound to a user, so there is no user-less form of it to fall back to.
	AuthenticationOnly *bool `json:"authenticationOnly,omitempty"`
}

// SSOXAASettingsResponse is the load-shape of a single SSO configuration's XAA (ID-JAG) settings.
// GroupsMapping returns role references by id and name (mirrors SSOSAMLSettingsResponse.GroupsMapping).
type SSOXAASettingsResponse struct {
	SSOID                string                      `json:"ssoId,omitempty"`
	Enabled              bool                        `json:"enabled,omitempty"`
	Settings             *XAAJWTBearerSettings       `json:"settings,omitempty"`
	GroupsMapping        []*GroupsMapping            `json:"groupsMapping,omitempty"`
	DefaultSSORoles      []string                    `json:"defaultSSORoles,omitempty"`
	FgaMappings          map[string]*FGAGroupMapping `json:"fgaMappings,omitempty"`
	DefaultFgaRelations  []*FGAGroupMappingRelation  `json:"defaultFgaRelations,omitempty"` // granted on login when no FGA group mapping applies
	GroupsPriority       []string                    `json:"groupsPriority,omitempty"`
	GroupPriorityEnabled bool                        `json:"groupPriorityEnabled,omitempty"`
	AllowOverrideRoles   bool                        `json:"allowOverrideRoles,omitempty"`
	ProviderID           string                      `json:"providerID,omitempty"` // selected IdP provider template id (display metadata; mirrors SSOSAMLSettings providerID)
	// Audience is read-only: the project-level audience a requesting application must present in its
	// ID-JAG token. It carries no tenant segment - it equals the issuer the project publishes - so the
	// identity provider must send the tenant id in the token's aud_tenant claim.
	Audience string `json:"audience,omitempty"`
}

type SSOXAAAllSettingsResponse struct {
	XAASettings []*SSOXAASettingsResponse `json:"XAASettings,omitempty"`
}

// ThirdPartyApplicationSessionSettings overrides the project's token lifetimes for a single third party application.
//
// Enabled - when false the project-level session settings apply and the other fields are ignored.
// Expiration units are one of: "seconds", "minutes", "hours", "days", "weeks".
// UserTemplateID / KeyTemplateID - JWT templates used for tokens issued to users / access keys through the application.
// EnableInactivity, InactivityTime and InactivityTimeUnit - reject a refresh after the client stays unused for this long.
// They apply only when Enabled is true; nil leaves them unset.
type ThirdPartyApplicationSessionSettings struct {
	Enabled                       bool    `json:"enabled,omitempty"`
	RefreshTokenExpiration        int32   `json:"refreshTokenExpiration,omitempty"`
	RefreshTokenExpirationUnit    string  `json:"refreshTokenExpirationUnit,omitempty"`
	SessionTokenExpiration        int32   `json:"sessionTokenExpiration,omitempty"`
	SessionTokenExpirationUnit    string  `json:"sessionTokenExpirationUnit,omitempty"`
	KeySessionTokenExpiration     int32   `json:"keySessionTokenExpiration,omitempty"`
	KeySessionTokenExpirationUnit string  `json:"keySessionTokenExpirationUnit,omitempty"`
	UserTemplateID                string  `json:"userTemplateId,omitempty"`
	KeyTemplateID                 string  `json:"keyTemplateId,omitempty"`
	EnableInactivity              *bool   `json:"enableInactivity,omitempty"`
	InactivityTime                *int32  `json:"inactivityTime,omitempty"`
	InactivityTimeUnit            *string `json:"inactivityTimeUnit,omitempty"`
}

// ThirdPartyApplicationTokenHookSettings runs a management flow before the token endpoint issues an access token for
// a third party application, to add or remove claims or reject the request. Available only when the inbound app
// token hook is enabled for the project.
//
// FlowID - the management flow to run. An empty FlowID removes the hook.
// Grants - the grants that run the hook: "client_credentials", "token_exchange", "jwt_bearer", "refresh_token".
// At least one is required when FlowID is set.
// TimeoutMs - how long the token request waits for the flow, in milliseconds. 0 uses the default (2000), max 5000.
// FailOpen - when true, a flow that fails or times out issues the token without the hook's changes. When false (the
// default) the token request fails.
type ThirdPartyApplicationTokenHookSettings struct {
	FlowID    string   `json:"flowId,omitempty"`
	Grants    []string `json:"grants,omitempty"`
	TimeoutMs int32    `json:"timeoutMs,omitempty"`
	FailOpen  bool     `json:"failOpen,omitempty"`
}

type ThirdPartyApplication struct {
	ID                   string                                    `json:"id"`
	Name                 string                                    `json:"name"`
	Description          string                                    `json:"description"`
	Logo                 string                                    `json:"logo"`
	LoginPageURL         string                                    `json:"loginPageUrl"`
	ClientID             string                                    `json:"clientId"`
	ApprovedCallbackUrls []string                                  `json:"approvedCallbackUrls"`
	PermissionsScopes    []*ThirdPartyApplicationScope             `json:"permissionsScopes"`
	ScopeClaimMapping    []*ThirdPartyApplicationScopeClaimMapping `json:"scopeClaimMapping,omitempty"`
	JWTBearerSettings    *JWTBearerSettings                        `json:"jwtBearerSettings,omitempty"`
	CustomAttributes     map[string]any                            `json:"customAttributes,omitempty"`
	// ForcePkce requires PKCE on the authorization-code flow in addition to client authentication.
	ForcePkce bool `json:"forcePkce,omitempty"`
	// DefaultAudience controls the default aud of issued tokens: "projectId", "clientId", or "" (both).
	DefaultAudience string `json:"defaultAudience,omitempty"`
	// ClientType is the client authentication model: "confidential", "public", or "" for a legacy app.
	ClientType string `json:"clientType,omitempty"`
	// ForceDpop reports whether a valid DPoP proof is required at the token endpoint.
	ForceDpop bool `json:"forceDpop,omitempty"`
	// Agentic reports whether the application is a client in the Agentic Identity Hub.
	Agentic bool `json:"agentic,omitempty"`
	// SessionSettings is the application's token lifetime override; nil or Enabled false means the project settings apply.
	SessionSettings *ThirdPartyApplicationSessionSettings `json:"sessionSettings,omitempty"`
	// TokenHookSettings is the management flow that runs before an access token is issued for the application; nil
	// means no hook.
	TokenHookSettings *ThirdPartyApplicationTokenHookSettings `json:"tokenHookSettings,omitempty"`
	// CreatedBy is the application's owner as the console shows it: the display name of the user who created it or
	// was later set as its owner (their name, or else their email, login ID or user ID).
	CreatedBy string `json:"createdBy,omitempty"`
}

type ThirdPartyApplicationRequest struct {
	ID                   string                                    `json:"id"`
	Name                 string                                    `json:"name"`
	Description          string                                    `json:"description"`
	Logo                 string                                    `json:"logo"`
	LoginPageURL         string                                    `json:"loginPageUrl"`
	ApprovedCallbackUrls []string                                  `json:"approvedCallbackUrls"`
	PermissionsScopes    []*ThirdPartyApplicationScope             `json:"permissionsScopes"`
	ScopeClaimMapping    []*ThirdPartyApplicationScopeClaimMapping `json:"scopeClaimMapping,omitempty"`
	JWTBearerSettings    *JWTBearerSettings                        `json:"jwtBearerSettings,omitempty"`
	CustomAttributes     map[string]any                            `json:"customAttributes,omitempty"`
	// ForcePkce requires PKCE on the authorization-code flow in addition to client authentication.
	ForcePkce bool `json:"forcePkce,omitempty"`
	// DefaultAudience controls the default aud of issued tokens: "projectId", "clientId", or "" (both).
	DefaultAudience string `json:"defaultAudience,omitempty"`
	// ClientType sets the client authentication model: "confidential" or "public". If empty on create, the
	// account's default applies (the created app's ClientType shows which). Update replaces the whole app, so
	// pass the current type on update.
	ClientType string `json:"clientType,omitempty"`
	// ForceDpop requires a valid DPoP proof at the token endpoint. Only a "confidential" or "public" ClientType may require it.
	ForceDpop bool `json:"forceDpop,omitempty"`
	// Agentic makes the application a client in the Agentic Identity Hub, the same as creating it there. On update,
	// false leaves the stored value; use PatchApplication to turn it off.
	Agentic bool `json:"agentic,omitempty"`
	// SessionSettings overrides the project's token lifetimes for this application. Update replaces the whole app,
	// so pass the current settings on update.
	SessionSettings *ThirdPartyApplicationSessionSettings `json:"sessionSettings,omitempty"`
	// TokenHookSettings runs a management flow before an access token is issued for the application. On update, nil
	// leaves the stored hook; send it with an empty FlowID to remove the hook.
	TokenHookSettings *ThirdPartyApplicationTokenHookSettings `json:"tokenHookSettings,omitempty"`
	// CreatedBy sets the project user who owns the application (the console's Owner), given as a user ID or a login
	// ID; the application stores that user's display name. Setting it needs a management key with the users read
	// role. On create it defaults to the caller. On update, empty leaves the stored value; use PatchApplication to
	// clear it.
	CreatedBy string `json:"createdBy,omitempty"`
}

type PatchThirdPartyApplicationRequest struct {
	// ID identifies the application to patch. Required.
	ID                   string                                     `json:"id"`
	Name                 *string                                    `json:"name,omitempty"`
	Description          *string                                    `json:"description,omitempty"`
	Logo                 *string                                    `json:"logo,omitempty"`
	LoginPageURL         *string                                    `json:"loginPageUrl,omitempty"`
	ApprovedCallbackUrls *[]string                                  `json:"approvedCallbackUrls,omitempty"`
	PermissionsScopes    *[]*ThirdPartyApplicationScope             `json:"permissionsScopes,omitempty"`
	ScopeClaimMapping    *[]*ThirdPartyApplicationScopeClaimMapping `json:"scopeClaimMapping,omitempty"`
	JWTBearerSettings    *JWTBearerSettings                         `json:"jwtBearerSettings,omitempty"`
	CustomAttributes     map[string]any                             `json:"customAttributes,omitempty"`
	// ForcePkce requires PKCE on the authorization-code flow in addition to client authentication.
	ForcePkce *bool `json:"forcePkce,omitempty"`
	// DefaultAudience controls the default aud of issued tokens: "projectId", "clientId", or "" (both).
	DefaultAudience *string `json:"defaultAudience,omitempty"`
	// ClientType sets the client authentication model: "confidential" or "public".
	ClientType *string `json:"clientType,omitempty"`
	// ForceDpop requires a valid DPoP proof at the token endpoint. Only a "confidential" or "public" ClientType may require it.
	ForceDpop *bool `json:"forceDpop,omitempty"`
	// Agentic makes the application a client in the Agentic Identity Hub (true) or removes it from there (false).
	Agentic *bool `json:"agentic,omitempty"`
	// SessionSettings, when set, replaces the application's session settings as a whole.
	SessionSettings *ThirdPartyApplicationSessionSettings `json:"sessionSettings,omitempty"`
	// TokenHookSettings, when set, replaces the application's token hook as a whole; an empty FlowID removes the
	// hook. nil leaves it untouched.
	TokenHookSettings *ThirdPartyApplicationTokenHookSettings `json:"tokenHookSettings,omitempty"`
	// CreatedBy sets the project user who owns the application (the console's Owner), given as a user ID or a login
	// ID; the application stores that user's display name. Setting it needs a management key with the users read
	// role. An empty string clears it.
	CreatedBy *string `json:"createdBy,omitempty"`
}

// Options for loading third party applications
//
// Page - allows to paginate over the results. Pages start at 0 and must be non-negative.
// Limit - limits the number of returned applications. Leave at 0 to return the default amount.
// CreatedBy - returns only the applications whose CreatedBy matches this display name, ignoring case. Leave empty
// for every owner.
// Agentic - when set, returns only Agentic Identity Hub clients (true) or only applications that are not (false).
type ThirdPartyApplicationSearchOptions struct {
	Page      int32  `json:"page"`
	Limit     int32  `json:"limit"`
	CreatedBy string `json:"createdBy,omitempty"`
	Agentic   *bool  `json:"agentic,omitempty"`
}

type ThirdPartyApplicationConsent struct {
	// Consent ID
	ID string `json:"id"`
	// Associated third party application ID
	AppID string `json:"appId"`
	// Associated user ID
	UserID string `json:"userId"`
	// Scopes granted by this user consent
	Scopes []string `json:"scopes"`
	// The user id the consent was granted by
	GrantedBy string `json:"grantedBy"`
	// The time the consent was granted in milliseconds since epoch
	CreatedTime int32 `json:"createdTime"`
	// The tenant id the consent was granted for
	TenantID string `json:"tenantId"`
	// The consent expiry time
	ExpireTime int32 `json:"expireTime,omitempty"`
	// The consent modified time in milliseconds since epoch
	ModifiedTime int32 `json:"modifiedTime,omitempty"`
}

// Options for creating a third party application consent on behalf of a user.
//
// AppID - the third party application id the consent is granted to (required).
// UserID - the id of the user who granted the consent (required).
// Scopes - the consented scopes. Each scope must be defined by the application, and the application's
// mandatory scopes must be included (all of its scopes when it does not allow partial scopes).
// TenantID - optional tenant id the consent is bound to. The user must be a member of this tenant.
// ExpireTime - optional consent expiration in seconds since epoch. Leave at 0 for a consent that never expires.
type ThirdPartyApplicationConsentCreateRequest struct {
	AppID      string   `json:"appId"`
	UserID     string   `json:"userId"`
	Scopes     []string `json:"scopes"`
	TenantID   string   `json:"tenantId"`
	ExpireTime int32    `json:"expireTime"`
}

// Options for deleting third party application consents. At least one of ConsentIDs, AppID or UserIDs must be provided.
//
// ConsentIDs - allows to delete any consents by their given id.
// AppID - allows to delete all consents by a given third party application id.
// UserID - allows to delete all consents of a given user by user id.
// TenantID - allows to delete all consents of a given tenant by tenant id.
type ThirdPartyApplicationConsentDeleteOptions struct {
	ConsentIDs []string `json:"consentIds"`
	AppID      string   `json:"appId"`
	UserIDs    []string `json:"userIds"`
	TenantID   string   `json:"tenantId"`
}

// Options for deleting third party application tenant level consents. At least one of ConsentIDs, AppID must be provided.
//
// ConsentIDs - allows to delete any consents by their given id.
// AppID - allows to delete all consents by a given third party application id.
// TenantID - allows to delete all consents of a given tenant by tenant id.
type ThirdPartyApplicationTenantConsentDeleteOptions struct {
	ConsentIDs []string `json:"consentIds"`
	AppID      string   `json:"appId"`
	TenantID   string   `json:"tenantId"`
}

// Options for searching and filtering third party application consents
//
// AppID - allows to filter consents by a given third party application id.
// UserID - allows to filter by a given user id.
// ConsentID - search a specific consent by id.
// Page - allows to paginate over the results. Pages start at 0 and must non-negative.
// TenantID - allows to filter by a given tenant id.
type ThirdPartyApplicationConsentSearchOptions struct {
	AppID     string `json:"appId"`
	UserID    string `json:"userId"`
	ConsentID string `json:"consentId"`
	Page      int32  `json:"page"`
	Limit     int32  `json:"limit"`
	TenantID  string `json:"tenantId"`
}

func (c *ThirdPartyApplicationConsent) GetCreatedTime() time.Time {
	return time.Unix(int64(c.CreatedTime), 0)
}

type MgmSignUpOptions struct {
	CustomClaims    map[string]any `json:"customClaims,omitempty"`
	RefreshDuration int32          `json:"refreshDuration,omitempty"`
}
type MgmLoginOptions struct {
	Stepup                   bool           `json:"stepup,omitempty"`
	MFA                      bool           `json:"mfa,omitempty"`
	RevokeOtherSessions      bool           `json:"revokeOtherSessions,omitempty"`
	RevokeOtherSessionsTypes []string       `json:"revokeOtherSessionsTypes,omitempty"`
	CustomClaims             map[string]any `json:"customClaims,omitempty"`
	JWT                      string         `json:"jwt,omitempty"`
	RefreshDuration          int32          `json:"refreshDuration,omitempty"`
}

func (mlo *MgmLoginOptions) IsJWTRequired() bool {
	return mlo != nil && (mlo.Stepup || mlo.MFA)
}

type MgmtUserRequest struct {
	User          `json:",inline"`
	EmailVerified bool   `json:"emailVerified"`
	PhoneVerified bool   `json:"phoneVerified"`
	SsoAppID      string `json:"ssoAppId"`
}

type MgmtFlowOptions struct {
	Input   map[string]any `json:"input,omitempty"`
	Preview bool           `json:"preview,omitempty"`
	Tenant  string         `json:"tenant,omitempty"`
}

type MgmtKeyStatus string

const (
	MgmtKeyActive   MgmtKeyStatus = "active"
	MgmtKeyInactive MgmtKeyStatus = "inactive"
)

type MgmtKey struct {
	ID           string        `json:"id,omitempty"`
	Name         string        `json:"name,omitempty"`
	Description  string        `json:"description,omitempty"`
	Status       MgmtKeyStatus `json:"status,omitempty"`
	CreatedTime  int64         `json:"createdTime,omitempty"`
	ExpireTime   int64         `json:"expireTime,omitempty"`
	PermittedIPs []string      `json:"permittedIps,omitempty"`
	ReBac        *MgmtKeyReBac `json:"reBac,omitempty"`
	Version      int64         `json:"version,omitempty"`
	AuthzVersion int64         `json:"authzVersion,omitempty"`
}

type MgmtKeyReBac struct {
	CompanyRoles []string              `json:"companyRoles,omitempty"`
	ProjectRoles []*MgmtKeyProjectRole `json:"projectRoles,omitempty"`
	TagRoles     []*MgmtKeyTagRole     `json:"tagRoles,omitempty"`
}

type MgmtKeyTagRole struct {
	Tags  []string `json:"tags,omitempty"`
	Roles []string `json:"roles,omitempty"`
}

type MgmtKeyProjectRole struct {
	ProjectIDs []string `json:"projectIds,omitempty"`
	Roles      []string `json:"roles,omitempty"`
}

type MgmtKeySearchOptions struct {
}

type DescoperRole string

const (
	DescoperRoleAdmin     DescoperRole = "admin"
	DescoperRoleDeveloper DescoperRole = "developer"
	DescoperRoleSupport   DescoperRole = "support"
	DescoperRoleAuditor   DescoperRole = "auditor"
)

type DescoperAttributes struct {
	DisplayName string `json:"displayName,omitempty"`
	Email       string `json:"email,omitempty"`
	Phone       string `json:"phone,omitempty"`
	// custom attributes are unsupported
}

type DescoperTagRole struct {
	Tags []string     `json:"tags,omitempty"`
	Role DescoperRole `json:"role,omitempty"`
}

type DescoperProjectRole struct {
	ProjectIDs []string     `json:"projectIds,omitempty"`
	Role       DescoperRole `json:"role,omitempty"`
}

type DescoperRBAC struct {
	IsCompanyAdmin bool                   `json:"isCompanyAdmin,omitempty"`
	Tags           []*DescoperTagRole     `json:"tags,omitempty"`
	Projects       []*DescoperProjectRole `json:"projects,omitempty"`
}

type Descoper struct {
	ID         string              `json:"id,omitempty"`
	LoginIDs   []string            `json:"loginIDs,omitempty"`
	Attributes *DescoperAttributes `json:"attributes,omitempty"`
	ReBac      *DescoperRBAC       `json:"rbac,omitempty"`
	Status     string              `json:"status,omitempty"`
}

type DescoperCreate struct {
	LoginID    string              `json:"loginId,omitempty"`
	Attributes *DescoperAttributes `json:"attributes,omitempty"`
	SendInvite bool                `json:"sendInvite,omitempty"`
	ReBac      *DescoperRBAC       `json:"rbac,omitempty"`
}

type DescoperLoadOptions struct {
}

type AccessKeysSearchOptions struct {
	Sort             []UserSearchSort `json:"sort,omitempty"`
	TenantIDs        []string         `json:"tenantIds,omitempty"`
	BoundUserID      *string          `json:"boundUserId,omitempty"`
	CreatingUser     *string          `json:"creatingUser,omitempty"`
	CustomAttributes map[string]any   `json:"customAttributes,omitempty"`
}

// List types

type ListType string

const (
	ListTypeTexts ListType = "texts"
	ListTypeIPs   ListType = "ips"
	ListTypeJSON  ListType = "json"
)

type List struct {
	ID          string   `json:"id,omitempty"`
	Name        string   `json:"name,omitempty"`
	Description string   `json:"description,omitempty"`
	Type        ListType `json:"type,omitempty"`
	Data        any      `json:"data,omitempty"`
}

type ListRequest struct {
	Name        string   `json:"name"`
	Description string   `json:"description,omitempty"`
	Type        ListType `json:"type"`
	Data        any      `json:"data,omitempty"`
}

type ListUpdateRequest struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Description string   `json:"description,omitempty"`
	Type        ListType `json:"type"`
	Data        any      `json:"data,omitempty"`
}

type ListIDRequest struct {
	ID string `json:"id"`
}

type ListImportRequest struct {
	Lists []*List `json:"lists"`
}

type ListIPsRequest struct {
	ID  string   `json:"id"`
	IPs []string `json:"ips"`
}

type ListCheckIPRequest struct {
	ID string `json:"id"`
	IP string `json:"ip"`
}

type ListTextsRequest struct {
	ID    string   `json:"id"`
	Texts []string `json:"texts"`
}

type ListCheckTextRequest struct {
	ID   string `json:"id"`
	Text string `json:"text"`
}

type ListCheckTextsRequest struct {
	ID       string   `json:"id"`
	Texts    []string `json:"texts"`
	MatchAll bool     `json:"matchAll"`
}

// JWTTemplate is a JWT template definition in a project.
type JWTTemplate struct {
	ID                      string         `json:"id,omitempty"`
	Name                    string         `json:"name,omitempty"`
	Description             string         `json:"description,omitempty"`
	Template                map[string]any `json:"template,omitempty"`
	Source                  string         `json:"source,omitempty"`
	Tags                    []string       `json:"tags,omitempty"`
	AuthSchema              string         `json:"authSchema,omitempty"`
	Type                    string         `json:"type,omitempty"`
	ConformanceIssuer       bool           `json:"conformanceIssuer,omitempty"`
	AutoDCT                 bool           `json:"autoDCT,omitempty"`
	EnforceIssuer           bool           `json:"enforceIssuer,omitempty"`
	EmptyClaimPolicy        string         `json:"emptyClaimPolicy,omitempty"`
	OverrideSubject         bool           `json:"overrideSubject,omitempty"`
	IssuerType              string         `json:"issuerType,omitempty"`
	OmitCustomClaimsFromDSR bool           `json:"omitCustomClaimsFromDSR,omitempty"`
	AddJti                  bool           `json:"addJti,omitempty"`
	ExcludePermissions      bool           `json:"excludePermissions,omitempty"`
}

// JWTTemplateLibraryEntry is a read-only starter JWT template shipped by Descope.
type JWTTemplateLibraryEntry struct {
	ID                      string         `json:"id,omitempty"`
	Name                    string         `json:"name,omitempty"`
	Description             string         `json:"description,omitempty"`
	Template                map[string]any `json:"template,omitempty"`
	Tags                    []string       `json:"tags,omitempty"`
	AuthSchema              string         `json:"authSchema,omitempty"`
	Type                    string         `json:"type,omitempty"`
	ConformanceIssuer       bool           `json:"conformanceIssuer,omitempty"`
	AutoDCT                 bool           `json:"autoDCT,omitempty"`
	EnforceIssuer           bool           `json:"enforceIssuer,omitempty"`
	EmptyClaimPolicy        string         `json:"emptyClaimPolicy,omitempty"`
	OverrideSubject         bool           `json:"overrideSubject,omitempty"`
	IssuerType              string         `json:"issuerType,omitempty"`
	OmitCustomClaimsFromDSR bool           `json:"omitCustomClaimsFromDSR,omitempty"`
	AddJti                  bool           `json:"addJti,omitempty"`
	ExcludePermissions      bool           `json:"excludePermissions,omitempty"`
	Experimental            bool           `json:"experimental,omitempty"`
	LogoLight               string         `json:"logoLight,omitempty"`
	LogoDark                string         `json:"logoDark,omitempty"`
}

// JWTTemplateValidationIssue is a single validation failure produced when validating a JWT template.
type JWTTemplateValidationIssue struct {
	Field   string `json:"field,omitempty"`
	Code    string `json:"code,omitempty"`
	Message string `json:"message,omitempty"`
	Hint    string `json:"hint,omitempty"`
}

// JWTTemplateValidationResult is the result of validating a JWT template.
type JWTTemplateValidationResult struct {
	Valid  bool                          `json:"valid"`
	Issues []*JWTTemplateValidationIssue `json:"issues,omitempty"`
}

// ApplyJWTTemplateFromLibraryRequest applies a library entry as a new template, with optional overrides.
type ApplyJWTTemplateFromLibraryRequest struct {
	LibraryEntryID      string         `json:"libraryEntryId,omitempty"`
	NameOverride        string         `json:"nameOverride,omitempty"`
	DescriptionOverride string         `json:"descriptionOverride,omitempty"`
	TagsOverride        []string       `json:"tagsOverride,omitempty"`
	TemplateOverride    map[string]any `json:"templateOverride,omitempty"`
}
