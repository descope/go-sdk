package client

import (
	"context"
	"net/http"
	"strings"
	"time"

	"github.com/descope/go-sdk/descope/api"
	"github.com/descope/go-sdk/descope/internal/utils"
	"github.com/descope/go-sdk/descope/logger"
	"github.com/descope/go-sdk/descope/sdk"
)

// Conf - Configuration struct describes the configurational data for the authentication methods.
type Config struct {
	// ProjectID (required, "") - used to validate and authenticate against Descope services.
	// Some management APIs can be called without a project ID, in which case this can be an empty string
	// and the AllowEmptyProjectID flag must be set.
	ProjectID string
	// ManagementKey (optional, "") - used to provide a management key that's required
	// for using any of the Management APIs. If empty, this value is retrieved
	// from the DESCOPE_MANAGEMENT_KEY environment variable instead. If neither
	// values are set then any Management API call with fail.
	ManagementKey string
	// AuthManagementKey (optional, "") - used to provide a management key to use
	// with Authentication APIs whose public access has been disabled.
	// If empty, this value is retrieved from the DESCOPE_AUTH_MANAGEMENT_KEY environment variable instead.
	// If neither values are set then any disabled authentication methods API calls will fail.
	AuthManagementKey string
	// PublicKey (optional, "") - used to override or implicitly use a dedicated public key in order to decrypt and validate the JWT tokens
	// during ValidateSessionRequest(). If empty, will attempt to fetch all public keys from the specified project id.
	PublicKey string
	// JWTEncryptionKeys (optional, nil) - the project's JWT encryption keys, used to decrypt encrypted (JWE) session and refresh
	// tokens before validating them. Each entry is a JWK (kty oct, 256 bits, with its kid) or a JWK Set of such keys. Keep previous
	// keys here after a rotation so the tokens they encrypted still validate. Tokens that are not encrypted are validated as before.
	// If empty, this value is retrieved from the DESCOPE_JWT_ENCRYPTION_KEYS environment variable instead.
	JWTEncryptionKeys []string
	// DescopeBaseURL (optional, "https://api.descope.com") - override the default base URL used to communicate with descope services.
	DescopeBaseURL string
	// FGACacheURL (optional, "") - pass FGA calls through a cache service, if set.
	FGACacheURL string
	// DefaultClient (optional, http.DefaultClient) - override the default client used to Do the actual http request.
	DefaultClient api.IHttpClient
	// CertificateVerifyMode (optional, CertificateVerifyAutomatic) - override the server certificate verification behavior when using the default client.
	CertificateVerify api.CertificateVerifyMode
	// RequestTimeout (optional, 60 seconds) - override the HTTP request timeout when using the default client.
	RequestTimeout time.Duration
	// MinTLSVersion (optional, tls.VersionTLS12) - minimum TLS version when using the default client.
	MinTLSVersion uint16
	// CustomDefaultHeaders (optional, nil) - add custom headers to all requests used to communicate with descope services.
	CustomDefaultHeaders map[string]string
	// ExternalRequestID (optional, nil) - External request ID, it will appear in audit logs, for tracking full path of a request.
	ExternalRequestID func(context.Context) string
	// LogLevel (optional, LogNone) - set a log level (Debug/Info/None) for the sdk to use when logging.
	// Note that this attribute will be used to init a global logger once, in a goroutine safe manner
	LogLevel logger.LogLevel
	// LoggerInterface (optional, log.Default()) - set the logger instance to use for logging with the sdk.
	// Note that this attribute will be used to init a global logger once, in a goroutine safe manner
	Logger logger.LoggerInterface
	// AllowEmptyProjectID (optional, false) - set to true to allow creating a client without a project ID.
	AllowEmptyProjectID bool
	// State whether session jwt should be sent to client in cookie or let the calling function handle the transfer of the jwt,
	// defaults to leaving it for calling function, use cookie if session jwt will stay small (less than 1k)
	// session cookie can grow bigger, in case of using authorization, or adding custom claims
	SessionJWTViaCookie bool
	// When using cookies, set the cookie domain here. Alternatively this can be done via the Descope console.
	SessionJWTCookieDomain string
	// When using cookies, set the cookie same site here. Default is SameSiteStrictMode, In production make sure to use SameSiteStrictMode, for security purposes.
	SessionJWTCookieSameSite http.SameSite
	// When using custom DSR cookie name, set the correct value here, to make the SDK fetch the correct cookie
	RefreshCookieName string
	// When using custom DS cookie name, set the correct value here, to make the SDK fetch the correct cookie
	SessionCookieName string
	// When using custom DSR cookie name, set the correct value here, to make the SDK fetch the correct cookie
	FallBackRefreshCookieNames []string
	// When using custom DS cookie name, set the correct value here, to make the SDK fetch the correct cookie
	FallBackSessionCookieNames []string
	// When using custom request tokens provider, set the correct value here, to make the SDK fetch the correct tokens
	RequestTokensProvider sdk.RequestTokensProvider
	// JWTLeeway (optional, 5 seconds) - used to set the acceptable time skew (leeway) for JWT validation.
	JWTLeeway time.Duration
	// Audience (optional, nil) - the audience values this application accepts. When set, the ValidateSession,
	// RefreshSession and ValidateAndRefreshSession functions (and the middlewares that use them) fail unless the aud
	// claim of the session token holds at least one of these values. Use descope.WithAudience to set it for a single call.
	// Leave it nil for no check: an empty list and empty values are not allowed.
	Audience []string
}

func (c *Config) setProjectID() string {
	if c.ProjectID == "" {
		c.ProjectID = utils.GetProjectIDEnvVariable()
	}
	c.ProjectID = strings.TrimSpace(c.ProjectID)
	return c.ProjectID
}

func (c *Config) setPublicKey() string {
	if c.PublicKey == "" {
		if publicKey := utils.GetPublicKeyEnvVariable(); publicKey != "" {
			c.PublicKey = publicKey
		} else {
			return ""
		}
	}
	return c.PublicKey
}

func (c *Config) setJWTEncryptionKeys() {
	if len(c.JWTEncryptionKeys) == 0 {
		if keys := utils.GetJWTEncryptionKeysEnvVariable(); keys != "" {
			c.JWTEncryptionKeys = []string{keys}
		}
	}
}

func (c *Config) setManagementKey() string {
	if c.ManagementKey == "" {
		if managementKey := utils.GetManagementKeyEnvVariable(); managementKey != "" {
			c.ManagementKey = managementKey
		} else {
			return ""
		}
	}
	return c.ManagementKey
}

func (c *Config) setAuthManagementKey() string {
	if c.AuthManagementKey == "" {
		if authKey := utils.GetAuthManagementKeyEnvVariable(); authKey != "" {
			c.AuthManagementKey = authKey
		} else {
			return ""
		}
	}
	return c.AuthManagementKey
}
