package auth

import (
	"context"
	goErrors "errors"
	"net/http"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/descope/go-sdk/descope"
	"github.com/descope/go-sdk/descope/api"
	"github.com/descope/go-sdk/descope/internal/utils"
	"github.com/descope/go-sdk/descope/logger"
	"github.com/descope/go-sdk/descope/sdk"
	"github.com/lestrrat-go/jwx/v3/jwt"
)

const SKEW = time.Second * 5

const (
	bearerAuthScheme = "bearer"
	dpopAuthScheme   = "dpop"
)

type AuthParams struct {
	ProjectID                  string
	PublicKey                  string
	SessionJWTViaCookie        bool
	CookieDomain               string
	CookieSameSite             http.SameSite
	sessionCookieName          string
	refreshCookieName          string
	fallBackSessionCookieNames []string
	fallBackRefreshCookieNames []string
	JWTLeeway                  time.Duration
	JWTEncryptionKeys          []string
	// Audience is the default expected audience of session tokens, empty for no check
	Audience []string
}

type defaultRequestTokensProvider struct {
	sessionCookieNames []string
	refreshCookieNames []string
}

func (d *defaultRequestTokensProvider) ProvideTokens(r *http.Request) (sessionToken string, refreshToken string) {
	if r == nil {
		return "", ""
	}

	// Header takes precedence over cookie.
	// If a client sends the same session token in both the Authorization header AND a cookie simultaneously, the header value wins
	// Auth-scheme comparison is case-insensitive per RFC 9110 11.1
	if scheme, tok, ok := parseAuthScheme(r.Header.Get(api.AuthorizationHeaderName)); ok && (scheme == bearerAuthScheme || scheme == dpopAuthScheme) {
		sessionToken = tok
	}

	if sessionToken == "" {
		for _, cookieName := range d.sessionCookieNames {
			if sessionCookie, _ := r.Cookie(cookieName); sessionCookie != nil {
				sessionToken = sessionCookie.Value
				break
			}
		}
	}

	for _, cookieName := range d.refreshCookieNames {
		refreshCookie, err := r.Cookie(cookieName)
		if err == nil {
			return sessionToken, refreshCookie.Value
		}
	}
	return sessionToken, ""
}

func parseAuthScheme(header string) (scheme, token string, ok bool) {
	header = strings.TrimSpace(header)
	if header == "" {
		return "", "", false
	}

	rawScheme, token, ok := strings.Cut(header, " ")
	if !ok || token == "" { // notest
		return "", "", false
	}
	scheme = strings.ToLower(rawScheme)
	return scheme, token, true
}

func (ap *AuthParams) SetCookieNames(refreshCookieName string, fallBackRefreshCookieNames []string, sessionCookieName string, fallBackSessionCookieNames []string) {
	ap.refreshCookieName = refreshCookieName
	ap.sessionCookieName = sessionCookieName
	ap.fallBackRefreshCookieNames = append(ap.fallBackRefreshCookieNames, ap.GetRefreshCookieName())
	ap.fallBackRefreshCookieNames = append(ap.fallBackRefreshCookieNames, fallBackRefreshCookieNames...)
	ap.fallBackSessionCookieNames = append(ap.fallBackSessionCookieNames, ap.GetSessionCookieName())
	ap.fallBackSessionCookieNames = append(ap.fallBackSessionCookieNames, fallBackSessionCookieNames...)
	ap.fallBackRefreshCookieNames = slices.DeleteFunc(ap.fallBackRefreshCookieNames, func(s string) bool { return s == "" })
	slices.Sort(ap.fallBackRefreshCookieNames)
	ap.fallBackRefreshCookieNames = slices.Compact(ap.fallBackRefreshCookieNames)
	ap.fallBackSessionCookieNames = slices.DeleteFunc(ap.fallBackSessionCookieNames, func(s string) bool { return s == "" })
	slices.Sort(ap.fallBackSessionCookieNames)
	ap.fallBackSessionCookieNames = slices.Compact(ap.fallBackSessionCookieNames)
}

func (ap *AuthParams) GetRefreshCookieName() string {
	if ap.refreshCookieName != "" {
		// notest
		return ap.refreshCookieName
	}
	return descope.RefreshCookieName
}

func (ap *AuthParams) GetSessionCookieName() string {
	if ap.sessionCookieName != "" {
		// notest
		return ap.sessionCookieName
	}
	return descope.SessionCookieName
}

func (ap *AuthParams) GetRefreshCookieNameWithFallback() []string {
	return ap.fallBackRefreshCookieNames
}

func (ap *AuthParams) GetSessionCookieNameWithFallback() []string {
	return ap.fallBackSessionCookieNames
}

type authenticationsBase struct {
	client             *api.Client
	conf               *AuthParams
	publicKeysProvider *Provider

	requestTokensProvider sdk.RequestTokensProvider
	dpopJTIStore          *dpopJTIStore
}

type authenticationService struct {
	authenticationsBase

	otp           sdk.OTP
	magicLink     sdk.MagicLink
	enchantedLink sdk.EnchantedLink
	totp          sdk.TOTP
	notp          sdk.NOTP
	password      sdk.Password
	webAuthn      sdk.WebAuthn
	oauth         sdk.OAuth
	saml          sdk.SAML
	sso           sdk.SSOServiceProvider
}

func NewAuth(conf AuthParams, c *api.Client, requestTokensProvider sdk.RequestTokensProvider) (*authenticationService, error) {
	return NewAuthWithProvider(conf, NewProvider(c, &conf), c, requestTokensProvider)
}

func NewAuthWithProvider(conf AuthParams, provider *Provider, c *api.Client, requestTokensProvider sdk.RequestTokensProvider) (*authenticationService, error) {
	if err := provider.loadEncryptionKeys(); err != nil {
		return nil, err
	}
	base := authenticationsBase{conf: &conf, client: c, dpopJTIStore: newDPoPJTIStore()}
	base.publicKeysProvider = provider
	if len(conf.GetSessionCookieNameWithFallback()) == 0 || len(conf.GetRefreshCookieNameWithFallback()) == 0 {
		conf.SetCookieNames("", nil, "", nil)
	}
	if requestTokensProvider == nil {
		requestTokensProvider = &defaultRequestTokensProvider{
			sessionCookieNames: conf.GetSessionCookieNameWithFallback(),
			refreshCookieNames: conf.GetRefreshCookieNameWithFallback(),
		}
	}
	base.requestTokensProvider = requestTokensProvider

	authenticationService := &authenticationService{authenticationsBase: base}
	authenticationService.otp = &otp{authenticationsBase: base}
	authenticationService.magicLink = &magicLink{authenticationsBase: base}
	authenticationService.enchantedLink = &enchantedLink{authenticationsBase: base}
	authenticationService.oauth = &oauth{authenticationsBase: base}
	authenticationService.saml = &saml{authenticationsBase: base}
	authenticationService.sso = &sso{authenticationsBase: base}
	authenticationService.webAuthn = &webAuthn{authenticationsBase: base}
	authenticationService.totp = &totp{authenticationsBase: base}
	authenticationService.notp = &notp{authenticationsBase: base}
	authenticationService.password = &password{authenticationsBase: base}

	return authenticationService, nil
}

func (auth *authenticationService) MagicLink() sdk.MagicLink {
	return auth.magicLink
}

func (auth *authenticationService) EnchantedLink() sdk.EnchantedLink {
	return auth.enchantedLink
}

func (auth *authenticationService) OTP() sdk.OTP {
	return auth.otp
}

func (auth *authenticationService) TOTP() sdk.TOTP {
	return auth.totp
}

func (auth *authenticationService) NOTP() sdk.NOTP {
	return auth.notp
}

func (auth *authenticationService) Password() sdk.Password {
	return auth.password
}

func (auth *authenticationService) OAuth() sdk.OAuth {
	return auth.oauth
}

func (auth *authenticationService) SAML() sdk.SAML {
	return auth.saml
}

func (auth *authenticationService) SSO() sdk.SSOServiceProvider {
	return auth.sso
}

func (auth *authenticationService) WebAuthn() sdk.WebAuthn {
	return auth.webAuthn
}

func (auth *authenticationService) Logout(request *http.Request, w http.ResponseWriter) error {
	_, err := auth.logout(request, w, nil)
	return err
}

func (auth *authenticationService) LogoutWithToken(refreshToken string, w http.ResponseWriter) error {
	_, err := auth.LogoutWithTokenAndOptions(refreshToken, w, nil)
	return err
}

func (auth *authenticationService) LogoutWithOptions(request *http.Request, w http.ResponseWriter, options *descope.LogoutOptions) (*descope.LogoutResponse, error) {
	return auth.logout(request, w, options)
}

func (auth *authenticationService) LogoutWithTokenAndOptions(refreshToken string, w http.ResponseWriter, options *descope.LogoutOptions) (*descope.LogoutResponse, error) {
	request := &http.Request{Header: http.Header{}}
	request.AddCookie(&http.Cookie{Name: auth.conf.GetRefreshCookieName(), Value: refreshToken})
	return auth.logout(request, w, options)
}

func (auth *authenticationService) logout(request *http.Request, w http.ResponseWriter, options *descope.LogoutOptions) (*descope.LogoutResponse, error) {
	if request == nil {
		return nil, utils.NewInvalidArgumentError("request")
	}

	ctx, _, refreshToken := auth.provideTokens(request.Context(), request)
	if refreshToken == "" {
		logger.LogDebug("Unable to find tokens from cookies")
		return nil, descope.ErrRefreshToken.WithMessage("Unable to find tokens from cookies")
	}

	_, err := auth.validateJWT(refreshToken)
	if err != nil {
		logger.LogDebug("Invalid refresh token")
		return nil, descope.ErrRefreshToken.WithMessage("Invalid refresh token")
	}

	// nil options send no body, as before options existed
	httpResponse, err := auth.client.DoPostRequest(ctx, api.Routes.Logout(), options, &api.HTTPRequest{}, refreshToken)
	if err != nil {
		return nil, err
	}
	res, err := extractLogoutResponse(httpResponse.BodyStr, options)
	if err != nil {
		return nil, err
	}
	if w == nil {
		return res, nil
	}

	cookies := httpResponse.Res.Cookies()

	jwtResponse, err := auth.extractJWTResponse(httpResponse.BodyStr)
	if err != nil {
		return nil, err
	}
	if jwtResponse == nil {
		jwtResponse = &descope.JWTResponse{}
	}
	if len(jwtResponse.CookiePath) == 0 {
		jwtResponse.CookiePath = "/"
	}
	jwtResponse.CookieMaxAge = 0
	jwtResponse.CookieExpiration = 0

	// delete cookies by not specifying max-age (e.i. max-age=0)
	cookies = append(cookies, auth.createCookie(&descope.Token{
		JWT:    "",
		Claims: map[string]any{claimAttributeName: auth.conf.GetSessionCookieName()},
	}, jwtResponse))
	cookies = append(cookies, auth.createCookie(&descope.Token{JWT: "",
		Claims: map[string]any{claimAttributeName: auth.conf.GetRefreshCookieName()},
	}, jwtResponse))

	setCookies(cookies, w)
	return res, nil
}

func (auth *authenticationService) LogoutAll(request *http.Request, w http.ResponseWriter) error {
	_, err := auth.logoutAll(request, w, nil)
	return err
}

func (auth *authenticationService) LogoutAllWithToken(refreshToken string, w http.ResponseWriter) error {
	_, err := auth.LogoutAllWithTokenAndOptions(refreshToken, w, nil)
	return err
}

func (auth *authenticationService) LogoutAllWithOptions(request *http.Request, w http.ResponseWriter, options *descope.LogoutOptions) (*descope.LogoutResponse, error) {
	return auth.logoutAll(request, w, options)
}

func (auth *authenticationService) LogoutAllWithTokenAndOptions(refreshToken string, w http.ResponseWriter, options *descope.LogoutOptions) (*descope.LogoutResponse, error) {
	request := &http.Request{Header: http.Header{}}
	request.AddCookie(&http.Cookie{Name: auth.conf.GetRefreshCookieName(), Value: refreshToken})
	return auth.logoutAll(request, w, options)
}

func (auth *authenticationService) logoutAll(request *http.Request, w http.ResponseWriter, options *descope.LogoutOptions) (*descope.LogoutResponse, error) {
	if request == nil {
		return nil, utils.NewInvalidArgumentError("request")
	}

	ctx, _, refreshToken := auth.provideTokens(request.Context(), request)
	if refreshToken == "" {
		logger.LogDebug("Unable to find tokens from cookies")
		return nil, descope.ErrRefreshToken.WithMessage("Unable to find tokens from cookies")
	}

	_, err := auth.validateJWT(refreshToken)
	if err != nil {
		logger.LogDebug("Invalid refresh token")
		return nil, descope.ErrRefreshToken.WithMessage("Invalid refresh token")
	}

	// nil options send no body, as before options existed
	httpResponse, err := auth.client.DoPostRequest(ctx, api.Routes.LogoutAll(), options, &api.HTTPRequest{}, refreshToken)
	if err != nil {
		return nil, err
	}
	res, err := extractLogoutResponse(httpResponse.BodyStr, options)
	if err != nil {
		return nil, err
	}
	if w == nil {
		return res, nil
	}

	cookies := httpResponse.Res.Cookies()

	jwtResponse, err := auth.extractJWTResponse(httpResponse.BodyStr)
	if err != nil {
		return nil, err
	}
	if jwtResponse == nil {
		jwtResponse = &descope.JWTResponse{}
	}
	if len(jwtResponse.CookiePath) == 0 {
		jwtResponse.CookiePath = "/"
	}
	jwtResponse.CookieMaxAge = 0
	jwtResponse.CookieExpiration = 0

	// delete cookies by not specifying max-age (e.i. max-age=0)
	cookies = append(cookies, auth.createCookie(&descope.Token{
		JWT:    "",
		Claims: map[string]any{claimAttributeName: auth.conf.GetSessionCookieName()},
	}, jwtResponse))
	cookies = append(cookies, auth.createCookie(&descope.Token{JWT: "",
		Claims: map[string]any{claimAttributeName: auth.conf.GetRefreshCookieName()},
	}, jwtResponse))

	setCookies(cookies, w)
	return res, nil
}

// extractLogoutResponse reads the SSO logout URL from a logout response. A logout without options never
// gets one, so its body isn't read, as before options existed.
func extractLogoutResponse(bodyStr string, options *descope.LogoutOptions) (*descope.LogoutResponse, error) {
	res := &descope.LogoutResponse{}
	if options == nil || bodyStr == "" {
		return res, nil
	}
	if err := utils.Unmarshal([]byte(bodyStr), res); err != nil {
		logger.LogError("Unable to parse logout response", err)
		return nil, err
	}
	return res, nil
}

func (auth *authenticationService) Me(request *http.Request) (*descope.UserResponse, error) {
	if request == nil {
		return nil, utils.NewInvalidArgumentError("request")
	}

	ctx, _, refreshToken := auth.provideTokens(request.Context(), request)
	if refreshToken == "" {
		logger.LogDebug("Unable to find tokens from cookies")
		return nil, descope.ErrRefreshToken.WithMessage("Unable to find tokens from cookies")
	}

	_, err := auth.validateJWT(refreshToken)
	if err != nil {
		logger.LogDebug("Invalid refresh token")
		return nil, descope.ErrRefreshToken.WithMessage("Invalid refresh token")
	}

	httpResponse, err := auth.client.DoGetRequest(ctx, api.Routes.Me(), &api.HTTPRequest{}, refreshToken)
	if err != nil {
		return nil, err
	}
	return auth.extractUserResponse(httpResponse.BodyStr)
}

func (auth *authenticationService) MyTenants(ctx context.Context, request *http.Request, dct bool, tenantIDs []string) (*descope.TenantsResponse, error) {
	if request == nil {
		return nil, utils.NewInvalidArgumentError("request")
	}

	if dct && len(tenantIDs) > 0 {
		return nil, utils.NewInvalidArgumentError("Only one of dct or tenant ids should be provided")
	}

	ctx, _, refreshToken := auth.provideTokens(ctx, request)
	if refreshToken == "" {
		logger.LogDebug("Unable to find tokens from cookies")
		return nil, descope.ErrRefreshToken.WithMessage("Unable to find tokens from cookies")
	}

	_, err := auth.validateJWT(refreshToken)
	if err != nil {
		logger.LogDebug("Invalid refresh token")
		return nil, descope.ErrRefreshToken.WithMessage("Invalid refresh token")
	}

	httpResponse, err := auth.client.DoPostRequest(ctx, api.Routes.MeTenants(), map[string]any{"dct": dct, "ids": tenantIDs}, &api.HTTPRequest{}, refreshToken)
	if err != nil {
		return nil, err
	}
	res := descope.TenantsResponse{}
	err = utils.Unmarshal([]byte(httpResponse.BodyStr), &res)
	if err != nil {
		logger.LogError("Unable to parse tenant response", err)
		return nil, err
	}
	return &res, nil
}

func (auth *authenticationService) History(request *http.Request) ([]*descope.UserHistoryResponse, error) {
	if request == nil {
		return nil, utils.NewInvalidArgumentError("request")
	}

	ctx, _, refreshToken := auth.provideTokens(request.Context(), request)
	if refreshToken == "" {
		logger.LogDebug("Unable to find tokens from cookies")
		return nil, descope.ErrRefreshToken.WithMessage("Unable to find tokens from cookies")
	}

	_, err := auth.validateJWT(refreshToken)
	if err != nil {
		logger.LogDebug("Invalid refresh token")
		return nil, descope.ErrRefreshToken.WithMessage("Invalid refresh token")
	}

	httpResponse, err := auth.client.DoGetRequest(ctx, api.Routes.History(), &api.HTTPRequest{}, refreshToken)
	if err != nil {
		return nil, err
	}
	return auth.extractUserHistoryResponse(httpResponse.BodyStr)
}

// Validate Session

func (auth *authenticationService) ValidateSessionWithRequest(request *http.Request, options ...descope.SessionValidationOption) (bool, *descope.Token, error) {
	if request == nil {
		return false, nil, utils.NewInvalidArgumentError("request")
	}
	audience, err := auth.expectedAudience(options)
	if err != nil {
		return false, nil, err
	}
	_, sessionToken, _ := auth.provideTokens(request.Context(), request)
	if sessionToken == "" {
		return false, nil, descope.ErrMissingArguments.WithMessage("Request doesn't contain session token")
	}
	ok, token, err := auth.validateSession(request.Context(), sessionToken, audience)
	if err != nil || !ok {
		return ok, token, err
	}
	if err := enforceDPoPIfNeeded(request, sessionToken, token, auth.dpopJTIStore); err != nil {
		return false, nil, err
	}
	return true, token, nil
}

// enforceDPoPIfNeeded rejects DPoP-scheme requests presenting an unbound token and validates
// the DPoP proof when the token has a cnf.jkt claim. Safe to call for any token
// (session or refresh); when called for a refresh token the scheme check guards against
// a client declaring DPoP intent while omitting the binding on the refresh token.
func enforceDPoPIfNeeded(r *http.Request, tokenString string, token *descope.Token, jtiStore *dpopJTIStore) error {
	scheme, _, ok := parseAuthScheme(r.Header.Get(api.AuthorizationHeaderName))
	jkt := token.GetDPoPThumbprint()
	if ok && scheme == dpopAuthScheme && jkt == "" {
		return descope.ErrInvalidToken.WithMessage("DPoP scheme used but token is not DPoP-bound (missing cnf.jkt)")
	}
	if jkt == "" {
		return nil
	}
	if tokenString == "" {
		return descope.ErrInvalidToken.WithMessage("DPoP-bound session requires the session token and its DPoP proof; a refresh token alone cannot prove possession")
	}
	// If the token is DPoP-bound (jkt present), a valid DPoP proof is required
	// regardless of whether the Authorization scheme is "Bearer" or "DPoP".
	dpopValues := r.Header.Values(dpopAuthScheme)
	if len(dpopValues) > 1 {
		return descope.ErrInvalidToken.WithMessage("multiple DPoP headers not allowed")
	}
	proof := ""
	if len(dpopValues) == 1 {
		proof = strings.TrimSpace(dpopValues[0])
	}
	return validateDPoPProof(proof, r.Method, dpopRequestURL(r), tokenString, jkt, time.Now, jtiStore)
}

func (auth *authenticationService) ValidateSessionWithToken(ctx context.Context, sessionToken string, options ...descope.SessionValidationOption) (bool, *descope.Token, error) {
	if sessionToken == "" {
		return false, nil, utils.NewInvalidArgumentError("sessionToken")
	}
	audience, err := auth.expectedAudience(options)
	if err != nil {
		return false, nil, err
	}
	return auth.validateSession(ctx, sessionToken, audience)
}

func (auth *authenticationService) validateSession(_ context.Context, sessionToken string, audience []string) (valid bool, token *descope.Token, err error) {
	token, err = auth.validateSessionToken(sessionToken)
	if err != nil {
		return false, nil, err
	}
	if err = validateAudience(token, audience); err != nil {
		return false, nil, err
	}
	return true, token, nil
}

// validateSessionToken validates the token and that it is a session token, without the audience
func (auth *authenticationService) validateSessionToken(sessionToken string) (*descope.Token, error) {
	token, err := auth.validateJWT(sessionToken)
	if err != nil {
		return nil, err
	}
	if isRefreshToken(token) {
		return nil, descope.ErrInvalidToken.WithMessage("refresh token cannot be used as a session token")
	}
	if !isSessionToken(token) {
		return nil, descope.ErrInvalidToken.WithMessage("token is not a session token")
	}
	return token, nil
}

// expectedAudience returns the audience a session token must hold: the one passed with
// descope.WithAudience, else the one set in the client config. Empty means no check.
func (auth *authenticationsBase) expectedAudience(options []descope.SessionValidationOption) ([]string, error) {
	o := descope.NewSessionValidationOptions(options...)
	if !o.AudienceSet {
		return auth.conf.Audience, nil
	}
	// an explicit audience with nothing to check must not turn the check off
	if len(o.Audience) == 0 || slices.Contains(o.Audience, "") {
		return nil, utils.NewInvalidArgumentError("audience")
	}
	return o.Audience, nil
}

// validateAudience passes when no audience is expected or the token's aud holds at least one expected value
func validateAudience(token *descope.Token, audience []string) error {
	if len(audience) == 0 {
		return nil
	}
	for _, expected := range audience {
		if slices.Contains(token.Audience, expected) {
			return nil
		}
	}
	return descope.ErrInvalidAudience.WithMessage("Token audience does not hold any of the expected values")
}

func isRefreshToken(token *descope.Token) bool {
	return token.Claims[claimAttributeName] == descope.RefreshCookieName || token.Claims[claimTokenType] == tokenTypeRefresh
}

// isSessionToken allows only session kinds, so other project-signed JWTs fail closed
func isSessionToken(token *descope.Token) bool {
	return token.Claims[claimAttributeName] == descope.SessionCookieName || token.Claims[claimTokenType] == tokenTypeAccess
}

// Refresh Session

func (auth *authenticationService) RefreshSessionWithRequest(request *http.Request, w http.ResponseWriter, options ...descope.SessionValidationOption) (bool, *descope.Token, error) {
	if request == nil {
		return false, nil, utils.NewInvalidArgumentError("request")
	}
	audience, err := auth.expectedAudience(options)
	if err != nil {
		return false, nil, err
	}
	ctx, _, refreshToken := auth.provideTokens(request.Context(), request)
	if refreshToken == "" {
		return false, nil, descope.ErrMissingArguments.WithMessage("Request doesn't contain refresh token")
	}
	return auth.refreshSession(ctx, refreshToken, w, audience)
}

func (auth *authenticationService) RefreshSessionWithToken(ctx context.Context, refreshToken string, options ...descope.SessionValidationOption) (bool, *descope.Token, error) {
	return auth.RefreshSessionWithTokenAndWriter(ctx, refreshToken, nil, options...)
}

func (auth *authenticationService) RefreshSessionWithTokenAndWriter(ctx context.Context, refreshToken string, w http.ResponseWriter, options ...descope.SessionValidationOption) (bool, *descope.Token, error) {
	if refreshToken == "" {
		return false, nil, utils.NewInvalidArgumentError("refreshToken")
	}
	audience, err := auth.expectedAudience(options)
	if err != nil {
		return false, nil, err
	}
	return auth.refreshSession(ctx, refreshToken, w, audience)
}

func (auth *authenticationService) RefreshSessionInfoWithToken(ctx context.Context, refreshToken string, options ...descope.SessionValidationOption) (bool, *descope.AuthenticationInfo, error) {
	if refreshToken == "" {
		return false, nil, utils.NewInvalidArgumentError("refreshToken")
	}
	audience, err := auth.expectedAudience(options)
	if err != nil {
		return false, nil, err
	}
	info, err := auth.refreshSessionInfo(ctx, refreshToken, nil, audience)
	if err != nil {
		// on an audience mismatch info still holds the refresh token
		return false, info, err
	}
	return true, info, nil
}

func (auth *authenticationService) refreshSession(ctx context.Context, refreshToken string, w http.ResponseWriter, audience []string) (bool, *descope.Token, error) {
	info, err := auth.refreshSessionInfo(ctx, refreshToken, w, audience)
	if err != nil {
		return false, nil, err
	}
	return true, info.SessionToken, nil
}

// refreshSessionInfo checks the audience on the new session token, not on the refresh token.
// The refresh has already happened by then, so a rotated refresh token must not be lost on a
// mismatch: cookies are written to w, and the refresh token is returned without the session token.
func (auth *authenticationService) refreshSessionInfo(ctx context.Context, refreshToken string, w http.ResponseWriter, audience []string) (*descope.AuthenticationInfo, error) {
	token, err := auth.validateJWT(refreshToken)
	if err != nil {
		return nil, err
	}

	httpResponse, err := auth.client.DoPostRequest(ctx, api.Routes.RefreshToken(), nil, &api.HTTPRequest{}, refreshToken)
	if err != nil {
		return nil, err
	}
	// the rotated refresh token, when refresh token rotation is enabled for the
	// project, is extracted from the response into info.RefreshToken
	info, err := auth.generateAuthenticationInfoWithRefreshToken(httpResponse, token, w)
	if err != nil {
		return nil, err
	}

	if info.SessionToken == nil { // notest
		return nil, descope.ErrUnexpectedResponse.WithMessage("Missing session token in refresh response")
	}
	if err = validateAudience(info.SessionToken, audience); err != nil {
		return &descope.AuthenticationInfo{RefreshToken: info.RefreshToken}, err
	}

	info.SessionToken.RefreshExpiration = token.Expiration
	return info, nil
}

// Validate & Refresh Session

func (auth *authenticationService) ValidateAndRefreshSessionWithRequest(request *http.Request, w http.ResponseWriter, options ...descope.SessionValidationOption) (bool, *descope.Token, error) {
	if request == nil {
		return false, nil, utils.NewInvalidArgumentError("request")
	}
	ctx, sessionToken, refreshToken := auth.provideTokens(request.Context(), request)
	valid, token, err := auth.validateAndRefreshSessionWithTokens(ctx, sessionToken, refreshToken, w, options)
	if valid { // refresh-only too: a refreshed DPoP-bound session still needs a proof
		if dpopErr := enforceDPoPIfNeeded(request, sessionToken, token, auth.dpopJTIStore); dpopErr != nil {
			return false, nil, dpopErr
		}
	}
	return valid, token, err
}

func (auth *authenticationService) ValidateAndRefreshSessionWithTokens(ctx context.Context, sessionToken, refreshToken string, options ...descope.SessionValidationOption) (bool, *descope.Token, error) {
	return auth.validateAndRefreshSessionWithTokens(ctx, sessionToken, refreshToken, nil, options)
}

func (auth *authenticationService) validateAndRefreshSessionWithTokens(ctx context.Context, sessionToken, refreshToken string, w http.ResponseWriter, options []descope.SessionValidationOption) (valid bool, token *descope.Token, err error) {
	if sessionToken == "" && refreshToken == "" {
		return false, nil, descope.ErrMissingArguments.WithMessage("Both sessionToken and refreshToken are empty")
	}
	audience, err := auth.expectedAudience(options)
	if err != nil {
		return false, nil, err
	}
	if sessionToken != "" {
		if token, err = auth.validateSessionToken(sessionToken); err == nil {
			// a live session issued for another audience is not refreshed: the new session
			// would fail the same way, after spending (and maybe rotating) the refresh token
			if err = validateAudience(token, audience); err != nil {
				return false, nil, err
			}
			return true, token, nil
		}
	}
	if refreshToken != "" {
		if valid, token, err = auth.refreshSession(ctx, refreshToken, w, audience); valid {
			return
		}
	}
	return false, nil, err
}

func (auth *authenticationService) ExchangeAccessKey(ctx context.Context, accessKey string, loginOptions *descope.AccessKeyLoginOptions) (success bool, SessionToken *descope.Token, err error) {
	// A third bearer part is read as the access key
	httpResponse, err := auth.client.DoPostRequest(ctx, api.Routes.ExchangeAccessKey(), newExchangeAccessKeyBody(loginOptions), &api.HTTPRequest{OmitManagementKey: true}, accessKey)
	if err != nil {
		logger.LogError("Failed to exchange access key", err)
		return false, nil, err
	}

	jwtResponse, err := auth.extractJWTResponse(httpResponse.BodyStr)
	if err != nil || jwtResponse == nil {
		return false, nil, descope.ErrUnexpectedResponse.WithMessage("Invalid data in access key response")
	}

	tokens, err := auth.extractTokens(jwtResponse)
	if err != nil { // notest
		errMsg := err.Error()
		if len(errMsg) == 0 {
			errMsg = "Missing token in JWT response"
		}
		return false, nil, descope.ErrUnexpectedResponse.WithMessage("%s", errMsg)
	}

	if len(tokens) == 0 {
		return false, nil, descope.ErrUnexpectedResponse.WithMessage("Missing token in JWT response")
	}

	return true, tokens[0], nil
}

func (auth *authenticationService) ValidatePermissions(ctx context.Context, token *descope.Token, permissions []string) bool {
	return auth.ValidateTenantPermissions(ctx, token, "", permissions)
}

func (auth *authenticationService) GetMatchedPermissions(ctx context.Context, token *descope.Token, permissions []string) []string {
	return auth.GetMatchedTenantPermissions(ctx, token, "", permissions)
}

func (auth *authenticationService) ValidateTenantPermissions(_ context.Context, token *descope.Token, tenant string, permissions []string) bool {
	if tenant != "" && !isAssociatedWithTenant(token, tenant) {
		return false
	}
	granted := getAuthorizationClaimItems(token, tenant, claimPermissions)
	for i := range permissions {
		if !slices.Contains(granted, permissions[i]) {
			return false
		}
	}
	return true
}

func (auth *authenticationService) GetMatchedTenantPermissions(_ context.Context, token *descope.Token, tenant string, permissions []string) []string {
	if tenant != "" && !isAssociatedWithTenant(token, tenant) {
		return []string{}
	}
	granted := getAuthorizationClaimItems(token, tenant, claimPermissions)
	matched := []string{}
	for i := range permissions {
		if slices.Contains(granted, permissions[i]) {
			matched = append(matched, permissions[i])
		}
	}
	return matched
}

func (auth *authenticationService) ValidateRoles(ctx context.Context, token *descope.Token, roles []string) bool {
	return auth.ValidateTenantRoles(ctx, token, "", roles)
}

func (auth *authenticationService) GetMatchedRoles(ctx context.Context, token *descope.Token, roles []string) []string {
	return auth.GetMatchedTenantRoles(ctx, token, "", roles)
}

func (auth *authenticationService) ValidateTenantRoles(_ context.Context, token *descope.Token, tenant string, roles []string) bool {
	if tenant != "" && !isAssociatedWithTenant(token, tenant) {
		return false
	}
	membership := getAuthorizationClaimItems(token, tenant, claimRoles)
	for i := range roles {
		if !slices.Contains(membership, roles[i]) {
			return false
		}
	}
	return true
}

func (auth *authenticationService) GetMatchedTenantRoles(_ context.Context, token *descope.Token, tenant string, roles []string) []string {
	if tenant != "" && !isAssociatedWithTenant(token, tenant) {
		return []string{}
	}
	membership := getAuthorizationClaimItems(token, tenant, claimRoles)
	matched := []string{}
	for i := range roles {
		if slices.Contains(membership, roles[i]) {
			matched = append(matched, roles[i])
		}
	}
	return matched
}

// Select Tenant

func (auth *authenticationService) SelectTenantWithRequest(ctx context.Context, tenantID string, request *http.Request, w http.ResponseWriter, options ...*descope.SelectTenantOptions) (*descope.AuthenticationInfo, error) {
	if request == nil {
		return nil, utils.NewInvalidArgumentError("request")
	}
	ctx, _, refreshToken := auth.provideTokens(ctx, request)
	if refreshToken == "" {
		return nil, descope.ErrMissingArguments.WithMessage("Request doesn't contain refresh token")
	}
	return auth.selectTenant(ctx, tenantID, refreshToken, w, options)
}

func (auth *authenticationService) SelectTenantWithToken(ctx context.Context, tenantID string, refreshToken string, options ...*descope.SelectTenantOptions) (*descope.AuthenticationInfo, error) {
	if refreshToken == "" {
		return nil, utils.NewInvalidArgumentError("refreshToken")
	}
	return auth.selectTenant(ctx, tenantID, refreshToken, nil, options)
}

func (auth *authenticationService) selectTenant(ctx context.Context, tenantID string, refreshToken string, w http.ResponseWriter, options []*descope.SelectTenantOptions) (*descope.AuthenticationInfo, error) {
	token, err := auth.validateJWT(refreshToken)
	if err != nil {
		return nil, err
	}

	body := map[string]any{"tenant": tenantID}
	for _, opt := range options {
		if opt != nil && opt.SSOAppID != "" {
			body["ssoAppId"] = opt.SSOAppID
		}
	}

	httpResponse, err := auth.client.DoPostRequest(ctx, api.Routes.SelectTenant(), body, &api.HTTPRequest{}, refreshToken)
	if err != nil {
		return nil, err
	}
	info, err := auth.generateAuthenticationInfoWithRefreshToken(httpResponse, token, w)
	if err != nil {
		return nil, err
	}
	// No need to check for error again because validateTokenError will return false for any non-nil error
	info.SessionToken.RefreshExpiration = token.Expiration
	return info, nil
}

func (auth *authenticationsBase) extractJWTResponse(bodyStr string) (*descope.JWTResponse, error) {
	if bodyStr == "" {
		return nil, nil
	}
	jRes := descope.JWTResponse{}
	err := utils.Unmarshal([]byte(bodyStr), &jRes)
	if err != nil {
		logger.LogError("Unable to parse jwt response", err)
		return nil, err
	}
	return &jRes, nil
}

func (auth *authenticationsBase) extractUserResponse(bodyStr string) (*descope.UserResponse, error) {
	res := descope.UserResponse{}
	err := utils.Unmarshal([]byte(bodyStr), &res)
	if err != nil {
		logger.LogError("Unable to parse user response", err)
		return nil, err
	}
	return &res, nil
}

func (auth *authenticationsBase) extractUserHistoryResponse(bodyStr string) ([]*descope.UserHistoryResponse, error) {
	res := []*descope.UserHistoryResponse{}
	err := utils.Unmarshal([]byte(bodyStr), &res)
	if err != nil {
		logger.LogError("Unable to parse user history response", err)
		return nil, err
	}
	return res, nil
}

func (auth *authenticationsBase) collectJwts(jwt, rJwt string, tokens []*descope.Token) ([]*descope.Token, error) {
	var err error
	var token *descope.Token
	if len(jwt) > 0 {
		var err1 error
		token, err1 = auth.validateJWT(jwt)
		if err1 == nil {
			tokens = append(tokens, token)
		} else {
			err = err1
		}
	}
	if len(rJwt) > 0 {
		token2, err2 := auth.validateJWT(rJwt)
		if err2 == nil {
			if token != nil {
				token.RefreshExpiration = token2.Expiration
			}
			token2.RefreshExpiration = token2.Expiration
			tokens = append(tokens, token2)
		} else {
			err = err2
		}
	}

	return tokens, err
}

func (auth *authenticationsBase) extractTokens(jRes *descope.JWTResponse) ([]*descope.Token, error) {
	if jRes == nil {
		return nil, nil
	}
	var tokens []*descope.Token

	tokens, err := auth.collectJwts(jRes.SessionJwt, jRes.RefreshJwt, tokens)
	if err != nil {
		return nil, err
	}
	return tokens, nil
}

func ValidateJWT(JWT string, publicKeysProvider *Provider) (*descope.Token, error) {
	signedJWT := JWT
	if isEncryptedToken(JWT) {
		var err error
		if signedJWT, err = publicKeysProvider.decryptToken(JWT); err != nil {
			return nil, err
		}
	}
	// Only compact serialization is accepted. In JWS JSON serialization the signature
	// covers only the embedded payload, while the parser builds claims from the whole
	// (unsigned) JSON document.
	if isJSONSerialized(signedJWT) {
		return nil, descope.ErrInvalidToken.WithMessage("Token is not in compact serialization")
	}
	leeway := getLeeway(publicKeysProvider)
	token, err := jwt.Parse([]byte(signedJWT), jwt.WithKeyProvider(publicKeysProvider), jwt.WithVerify(true), jwt.WithValidate(true), jwt.WithAcceptableSkew(leeway))
	if err != nil {
		// SECURITY WARNING: Fallback to unverified parsing for debugging/error inspection only
		// This should NEVER be used for authorization decisions
		logger.LogDebug("WARNING: JWT validation failed, parsing token without verification for error inspection only. This token MUST NOT be used for authorization. Error: %s", err.Error())
		var parseErr error
		token, parseErr = jwt.Parse([]byte(signedJWT), jwt.WithKeyProvider(publicKeysProvider), jwt.WithVerify(false), jwt.WithValidate(false), jwt.WithAcceptableSkew(leeway))
		if parseErr != nil {
			err = parseErr
		}
		err = convertTokenError(err)
	}

	// if the validation failed and we got an error from `convertTokenError` that's not
	// just about the token being invalid that would usually just mean that fetching
	// the public key failed because of something important, and we should include
	// the reason in the returned error
	if !publicKeysProvider.publicKeyExists() {
		logger.LogInfo("Cannot validate or refresh session, no public key available")
		if descope.ErrInvalidToken.Is(err) {
			err = descope.ErrPublicKey
		} else if !descope.ErrPublicKey.Is(err) {
			err = descope.ErrPublicKey.WithMessage("%s", err.Error())
		}
	}

	return descope.NewToken(JWT, token), err
}

// isJSONSerialized reports whether s is a JWS/JWT in JSON serialization rather than
// compact form. Compact JWS/JWE are base64url and never start with '{'.
func isJSONSerialized(s string) bool {
	return strings.HasPrefix(strings.TrimSpace(s), "{")
}

func (auth *authenticationsBase) validateJWT(JWT string) (*descope.Token, error) {
	return ValidateJWT(JWT, auth.publicKeysProvider)
}

func getLeeway(provider *Provider) time.Duration {
	if provider != nil && provider.conf != nil && provider.conf.JWTLeeway > 0 {
		return provider.conf.JWTLeeway
	}
	return SKEW
}

func (*authenticationsBase) verifyDeliveryMethod(method descope.DeliveryMethod, loginID string, user *descope.User) *descope.Error {
	varName := "loginID"
	if loginID == "" {
		return utils.NewInvalidArgumentError(varName)
	}

	switch method {
	case descope.MethodEmail:
		if len(user.Email) == 0 {
			user.Email = loginID
		} else {
			varName = "user.Email"
		}
		if !emailRegex.MatchString(user.Email) {
			return utils.NewInvalidArgumentError(varName)
		}
	case descope.MethodSMS:
		if len(user.Phone) == 0 {
			user.Phone = loginID
		} else {
			varName = "user.Phone"
		}
		if !phoneRegex.MatchString(user.Phone) {
			return utils.NewInvalidArgumentError(varName)
		}
	case descope.MethodVoice:
		if len(user.Phone) == 0 {
			user.Phone = loginID
		} else {
			varName = "user.Phone"
		}
		if !phoneRegex.MatchString(user.Phone) {
			return utils.NewInvalidArgumentError(varName)
		}
	case descope.MethodWhatsApp:
		if len(user.Phone) == 0 {
			user.Phone = loginID
		} else {
			varName = "user.Phone"
		}
		if !phoneRegex.MatchString(user.Phone) {
			return utils.NewInvalidArgumentError(varName)
		}
	}
	return nil
}

func (auth *authenticationsBase) exchangeToken(ctx context.Context, code string, url string, w http.ResponseWriter) (*descope.AuthenticationInfo, error) {
	if code == "" {
		return nil, utils.NewInvalidArgumentError("code")
	}

	httpResponse, err := auth.client.DoPostRequest(ctx, url, newExchangeTokenBody(code), nil, "")
	if err != nil {
		return nil, err
	}
	return auth.generateAuthenticationInfo(httpResponse, w)
}

func (auth *authenticationsBase) generateAuthenticationInfo(httpResponse *api.HTTPResponse, w http.ResponseWriter) (*descope.AuthenticationInfo, error) {
	return auth.generateAuthenticationInfoWithRefreshToken(httpResponse, nil, w)
}

func (auth *authenticationsBase) generateAuthenticationInfoWithRefreshToken(httpResponse *api.HTTPResponse, refreshToken *descope.Token, w http.ResponseWriter) (*descope.AuthenticationInfo, error) {
	jwtResponse, err := auth.extractJWTResponse(httpResponse.BodyStr)
	if err != nil {
		return nil, err
	}
	tokens, err := auth.extractTokens(jwtResponse)
	if err != nil {
		logger.LogError("Unable to extract tokens from request [%s]", err, httpResponse.Req.URL)
		return nil, err
	}

	cookies := httpResponse.Res.Cookies()
	var sessionToken *descope.Token
	for i := range tokens {
		addToCookie := true
		ckn, _ := tokens[i].Claims[claimAttributeName].(string)
		if slices.Contains(auth.conf.GetSessionCookieNameWithFallback(), ckn) {
			sessionToken = tokens[i]
			if !auth.conf.SessionJWTViaCookie {
				addToCookie = false
			}
		}
		if slices.Contains(auth.conf.GetRefreshCookieNameWithFallback(), ckn) {
			refreshToken = tokens[i]
		}
		if addToCookie {
			if ck := auth.createCookie(tokens[i], jwtResponse); ck != nil {
				cookies = append(cookies, ck)
			}
		}
	}

	sessionCookieNames := auth.conf.GetSessionCookieNameWithFallback()
	for i := range cookies {
		isSessionCookie := slices.Contains(sessionCookieNames, cookies[i].Name)
		if isSessionCookie && (sessionToken == nil || sessionToken.JWT == "") {
			sessionToken, err = auth.validateJWT(cookies[i].Value)
			if err != nil {
				logger.LogDebug("Validation of session token failed: %s", err.Error())
				return nil, err
			}
		} else if (refreshToken == nil || refreshToken.JWT == "") && slices.Contains(auth.conf.GetRefreshCookieNameWithFallback(), cookies[i].Name) {
			refreshToken, err = auth.validateJWT(cookies[i].Value)
			if err != nil {
				logger.LogDebug("Validation of refresh token failed: %s", err.Error())
				return nil, err
			}
		}
		// every session cookie, also one that arrives next to a body session token or under a fallback name
		if isSessionCookie {
			auth.dropMLDSASessionCookie(cookies[i])
		}
	}

	setCookies(cookies, w)
	return descope.NewAuthenticationInfo(jwtResponse, sessionToken, refreshToken), err
}

// dropMLDSASessionCookie expires a session cookie that holds an ML-DSA token: with the refresh cookie
// it reaches the 8 KB header limit of common proxies. An encrypted token hides its signing algorithm,
// so it is checked by the signed JWT inside.
func (auth *authenticationsBase) dropMLDSASessionCookie(ck *http.Cookie) {
	signed := ck.Value
	if isEncryptedToken(signed) {
		signed, _ = auth.publicKeysProvider.decryptToken(signed)
	}
	if isMLDSAToken(signed) {
		logger.LogInfo("Session token is ML-DSA signed, not setting it as a cookie")
		ck.Value = ""
		ck.MaxAge = -1
		ck.Expires = time.Unix(0, 0)
	}
}

func (auth *authenticationsBase) getValidRefreshToken(ctx context.Context, r *http.Request) (context.Context, string, error) {
	ctx, _, refreshToken := auth.provideTokens(ctx, r)
	if refreshToken == "" {
		logger.LogDebug("Unable to find tokens from cookies")
		return ctx, "", descope.ErrRefreshToken.WithMessage("Unable to find tokens from cookies")
	}
	return ctx, refreshToken, nil
}

func (auth *authenticationsBase) createCookie(token *descope.Token, jwtRes *descope.JWTResponse) *http.Cookie {
	// Take cookie domain for conf, fallback to JWTResponse
	cookieDomain := auth.conf.CookieDomain
	if cookieDomain == "" {
		cookieDomain = jwtRes.CookieDomain
	}

	cookieSameSite := auth.conf.CookieSameSite
	if cookieSameSite <= http.SameSiteDefaultMode || cookieSameSite > http.SameSiteNoneMode {
		cookieSameSite = http.SameSiteStrictMode
	}

	if token == nil {
		return nil // notest
	}
	name, ok := token.Claims[claimAttributeName].(string)
	if !ok {
		logger.LogDebug("Unable to find attribute name claim")
		return nil // notest
	}
	return &http.Cookie{
		Path:     jwtRes.CookiePath,
		Domain:   cookieDomain,
		Name:     name,
		Value:    token.JWT,
		HttpOnly: true,
		MaxAge:   int(jwtRes.CookieMaxAge),
		Expires:  time.Unix(int64(jwtRes.CookieExpiration), 0),
		SameSite: cookieSameSite,
		Secure:   true,
	}
}

// provideTokens returns the tokens of the request, and a context that passes its device binding on to Descope.
// Use that context for the calls made with these tokens.
func (auth *authenticationsBase) provideTokens(ctx context.Context, r *http.Request) (context.Context, string, string) {
	sessionToken, refreshToken := auth.requestTokensProvider.ProvideTokens(r)
	return utils.WithDeviceBinding(ctx, r), sessionToken, refreshToken
}

func convertTokenError(err error) error {
	if goErrors.Is(err, jwt.TokenExpiredError()) {
		return descope.ErrInvalidToken.WithMessage("Token has expired")
	}
	if goErrors.Is(err, jwt.TokenNotYetValidError()) {
		return descope.ErrInvalidToken.WithMessage("Token is not yet valid")
	}
	if goErrors.Is(err, jwt.ValidateError()) {
		return descope.ErrInvalidToken
	}
	if err != nil {
		var de *descope.Error
		if goErrors.As(err, &de) {
			return de
		}
		return descope.ErrInvalidToken.WithMessage("Failed to verify token: %s", err.Error())
	}
	return nil
}

func getAuthorizationClaimItems(token *descope.Token, tenant string, claim string) []string {
	items := []string{}

	// in case ValidateSession failed or there's no Claims map for some reason
	if token == nil || token.Claims == nil {
		return items
	}

	// look for the granted claim list in the appropriate place
	if tenant == "" {
		if v, ok := token.Claims[claim].([]any); ok {
			for i := range v {
				if item, ok := v[i].(string); ok {
					items = append(items, item)
				}
			}
		}
	} else {
		var claimValue []any
		if v, ok := token.GetTenantValue(tenant, claim).([]any); ok {
			claimValue = v
		} else if token.Claims[descope.ClaimDescopeCurrentTenant] == tenant && token.Claims[descope.ClaimAuthorizedTenants] == nil {
			// The token may have the current tenant in the "dct" claim and without the "tenants" claim
			// Note: We also must ensure that the tenants claim is not present because in the if "tenants" claim exists,
			// the top level claim represents for the project level roles/permissions
			if v, ok := token.Claims[claim].([]any); ok {
				claimValue = v
			}
		}

		for i := range claimValue {
			if item, ok := claimValue[i].(string); ok {
				items = append(items, item)
			}
		}
	}

	// warn if it seems like programmer forgot the tenant ID
	if len(items) == 0 && tenant == "" && len(token.GetTenants()) != 0 {
		logger.LogDebug("No authorization items found but tenant might need to be specified")
	}

	return items
}

func isAssociatedWithTenant(token *descope.Token, tenant string) bool {
	return slices.Contains(token.GetTenants(), tenant) || (token.Claims != nil && token.Claims[descope.ClaimDescopeCurrentTenant] == tenant)
}

func getPendingRefFromResponse(httpResponse *api.HTTPResponse) (*descope.EnchantedLinkResponse, error) {
	var response *descope.EnchantedLinkResponse
	if err := utils.Unmarshal([]byte(httpResponse.BodyStr), &response); err != nil {
		logger.LogError("Failed to load pending reference from response", err)
		return response, descope.ErrUnexpectedResponse.WithMessage("Failed to load pending reference")
	}
	return response, nil
}

func getPhonePendingRefFromResponse(httpResponse *api.HTTPResponse) (*descope.PhoneEnchantedLinkResponse, error) {
	var response *descope.PhoneEnchantedLinkResponse
	if err := utils.Unmarshal([]byte(httpResponse.BodyStr), &response); err != nil {
		logger.LogError("Failed to load pending reference from response", err)
		return response, descope.ErrUnexpectedResponse.WithMessage("Failed to load pending reference")
	}
	return response, nil
}

func getNOTPResponse(httpResponse *api.HTTPResponse) (*descope.NOTPResponse, error) {
	var response *descope.NOTPResponse
	if err := utils.Unmarshal([]byte(httpResponse.BodyStr), &response); err != nil {
		logger.LogError("Failed to load NOTP response from http response", err)
		return response, descope.ErrUnexpectedResponse.WithMessage("Failed to load NOTP response")
	}
	return response, nil
}

func composeURLMethod(base string, method descope.DeliveryMethod) string {
	return path.Join(base, string(method))
}

func composeSignInURL(method descope.DeliveryMethod) string {
	return composeURLMethod(api.Routes.SignInOTP(), method)
}

func composeSignUpURL(method descope.DeliveryMethod) string {
	return composeURLMethod(api.Routes.SignUpOTP(), method)
}

func composeSignUpOrInURL(method descope.DeliveryMethod) string {
	return composeURLMethod(api.Routes.SignUpOrInOTP(), method)
}

func composeSignUpTOTPURL() string {
	return api.Routes.SignUpTOTP()
}

func composeUpdateTOTPURL() string {
	return api.Routes.UpdateTOTP()
}

func composeNOTPSignInURL() string {
	return api.Routes.SignInNOTP()
}

func composeNOTPSignUpURL() string {
	return api.Routes.SignUpNOTP()
}

func composeNOTPSignUpOrInURL() string {
	return api.Routes.SignUpOrInNOTP()
}

func composeNOTPUpdateUserURL() string {
	return api.Routes.UpdateUserNOTP()
}

func composeNOTPGetSession() string {
	return api.Routes.GetNOTPSession()
}

func composeVerifyCodeURL(method descope.DeliveryMethod) string {
	return composeURLMethod(api.Routes.VerifyCode(), method)
}

func composeVerifyTOTPCodeURL() string {
	return api.Routes.VerifyTOTPCode()
}

func composeMagicLinkSignInURL(method descope.DeliveryMethod) string {
	return composeURLMethod(api.Routes.SignInMagicLink(), method)
}

func composeMagicLinkSignUpURL(method descope.DeliveryMethod) string {
	return composeURLMethod(api.Routes.SignUpMagicLink(), method)
}

func composeMagicLinkSignUpOrInURL(method descope.DeliveryMethod) string {
	return composeURLMethod(api.Routes.SignUpOrInMagicLink(), method)
}

func composeVerifyMagicLinkURL() string {
	return api.Routes.VerifyMagicLink()
}

func composeEnchantedLinkSignInURL(method descope.DeliveryMethod) string {
	return composeURLMethod(api.Routes.SignInEnchantedLink(), method)
}

func composeEnchantedLinkSignUpURL(method descope.DeliveryMethod) string {
	return composeURLMethod(api.Routes.SignUpEnchantedLink(), method)
}

func composeEnchantedLinkSignUpOrInURL(method descope.DeliveryMethod) string {
	return composeURLMethod(api.Routes.SignUpOrInEnchantedLink(), method)
}

func composeVerifyEnchantedLinkURL() string {
	return api.Routes.VerifyEnchantedLink()
}

func composeGetSession() string {
	return api.Routes.GetEnchantedLinkSession()
}

func composeUpdateUserEmailEnchantedLink() string {
	return api.Routes.UpdateUserEmailEnchantedlink()
}

func composeUpdateUserPhoneEnchantedLink() string {
	return composeURLMethod(api.Routes.UpdateUserPhoneEnchantedlink(), descope.MethodSMS)
}

func composeOAuthSignUpOrInURL() string {
	return api.Routes.OAuthSignUpOrIn()
}

func composeOAuthSignInURL() string {
	return api.Routes.OAuthSignIn()
}

func composeOAuthSignUpURL() string {
	return api.Routes.OAuthSignUp()
}

func composeOAuthUpdateUserURL() string {
	return api.Routes.OAuthUpdateUser()
}

func composeOAuthExchangeTokenURL() string {
	return api.Routes.ExchangeTokenOAuth()
}

func composeSAMLStartURL() string {
	return api.Routes.SAMLStart()
}

func composeSAMLExchangeTokenURL() string {
	return api.Routes.ExchangeTokenSAML()
}

func composeSSOStartURL() string {
	return api.Routes.SSOStart()
}
func composeSSOExchangeTokenURL() string {
	return api.Routes.ExchangeTokenSSO()
}

func composeUpdateUserEmailOTP() string {
	return api.Routes.UpdateUserEmailOTP()
}

func composeUpdateUserEmailMagicLink() string {
	return api.Routes.UpdateUserEmailMagiclink()
}

func composeUpdateUserPhoneMagiclink(method descope.DeliveryMethod) string {
	return composeURLMethod(api.Routes.UpdateUserPhoneMagicLink(), method)
}

func composeUpdateUserPhoneOTP(method descope.DeliveryMethod) string {
	return composeURLMethod(api.Routes.UpdateUserPhoneOTP(), method)
}

func redirectToURL(url string, w http.ResponseWriter) {
	if w == nil {
		return // notest
	}
	w.Header().Set(descope.RedirectLocationCookieName, url)
	w.WriteHeader(http.StatusTemporaryRedirect)
}

func setCookies(cookies []*http.Cookie, w http.ResponseWriter) {
	if w == nil {
		return
	}
	for i := range cookies {
		http.SetCookie(w, cookies[i])
	}
}

type Masked interface {
	GetMasked() string
}

type MaskedEmailRes struct {
	MaskedEmail string `json:"maskedEmail,omitempty"` // Masked email to which the message was sent
}

func (mer *MaskedEmailRes) GetMasked() string {
	return mer.MaskedEmail
}

type MaskedPhoneRes struct {
	MaskedPhone string `json:"maskedPhone,omitempty"` // Masked phone to which the message was sent
}

func (mer *MaskedPhoneRes) GetMasked() string {
	return mer.MaskedPhone
}

func getMaskedValue(method descope.DeliveryMethod) Masked {
	var m Masked
	switch method {
	case descope.MethodSMS:
		fallthrough
	case descope.MethodVoice:
		fallthrough
	case descope.MethodWhatsApp:
		m = &MaskedPhoneRes{}
	case descope.MethodEmail:
		m = &MaskedEmailRes{}
	}
	return m
}
