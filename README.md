[![CI](https://github.com/descope/go-sdk/actions/workflows/ci.yml/badge.svg)](https://github.com/descope/go-sdk/actions/workflows/ci.yml)

# Descope SDK for Go

The Descope SDK for Go provides convenient access to the Descope user management and authentication API
for a backend written in Go. You can read more on the [Descope Website](https://descope.com).

## Requirements

The SDK supports Go version 1.18 and above.

## Installing the SDK

Install the package with:

```bash
go get -u github.com/descope/go-sdk
```

## Setup

A Descope `Project ID` is required to initialize the SDK. Find it on the
[project page in the Descope Console](https://app.descope.com/settings/project).

```go
import "github.com/descope/go-sdk/descope/client"

// Initialized after setting the DESCOPE_PROJECT_ID env var
descopeClient, err := client.New()

// ** Or directly **
descopeClient, err := client.NewWithConfig(&client.Config{ProjectID: projectID})
```

### Auth Management Key

It is possible to disable public access to any the Descope authentication method APIs via the
the Descope console. In these cases, private access is still available by using an `Management Key`. This management
key needs to have the correct access control, either `Authentication` or `Full Access`, for the project
or the entire company. Create one in the [Descope Console](https://app.descope.com/settings/company/managementkeys),
and provide it as the `AuthManagementKey` in the Descope client initialization (see below).

**Note**: the authentication management key can, and probably should, be a different management key than
the one provided for [management API usage](#setup-1).

```go
import "github.com/descope/go-sdk/descope/client"

// Initialized after setting the DESCOPE_PROJECT_ID and the DESCOPE_AUTH_MANAGEMENT_KEY env vars
descopeClient, err := client.New()

// ** Or directly **
descopeClient, err := client.NewWithConfig(&client.Config{
    ProjectID: "project-ID",
    AuthManagementKey: "auth-management-key",
})
```

### JWT Validation Leeway

By default, the SDK uses a 5-second leeway (time skew) when validating JWT tokens to account for minor clock synchronization differences between systems.

```go
import "github.com/descope/go-sdk/descope/client"
import "time"

// Configure custom JWT validation leeway (e.g., 30 seconds)
descopeClient, err := client.NewWithConfig(&client.Config{
    ProjectID: "project-ID",
    JWTLeeway: 30 * time.Second, // Increase leeway to handle larger clock differences
})
```

If `JWTLeeway` is not set or set to 0, the SDK will use the default 5-second leeway for backward compatibility.

### Encrypted (JWE) Tokens

When JWT encryption is enabled for your project, session and refresh tokens are encrypted with your project's AES key, and the SDK needs that key to validate them. Set it in the `DESCOPE_JWT_ENCRYPTION_KEYS` environment variable, as a single JWK or a JWK Set:

```bash
export DESCOPE_JWT_ENCRYPTION_KEYS='{"kty":"oct","kid":"my-key-1","k":"..."}'

# after a rotation, keep the previous key next to the new one
export DESCOPE_JWT_ENCRYPTION_KEYS='{"keys":[{"kty":"oct","kid":"my-key-2","k":"..."},{"kty":"oct","kid":"my-key-1","k":"..."}]}'
```

Or pass the keys in `Config.JWTEncryptionKeys`, which takes precedence over the environment variable:

```go
descopeClient, err := client.NewWithConfig(&client.Config{
    ProjectID:         "project-ID",
    JWTEncryptionKeys: []string{currentKeyJWK, previousKeyJWK},
})
```

Each key must be a 256-bit JWK with `kty` `oct` and the `kid` Descope uses for it; an invalid key makes `NewWithConfig` return `descope.ErrInvalidArguments`. Tokens are matched to keys by `kid`, and tokens that are not encrypted are validated as before, so you can configure a new key before turning encryption on or rotating. Keep a previous key until the refresh tokens it encrypted have expired.

Every service that validates tokens needs these keys to read their claims. Descope encrypts with a new key as soon as it is set, so to turn encryption on or rotate without failing valid sessions:

1. Create the key yourself, e.g. `{"kty":"oct","kid":"my-key-2","k":"<base64url of 32 random bytes>"}`.
2. Add it to your keys, next to the current one, and deploy.
3. Upload it in the console (Project Settings > Security > JWT Encryption).
4. Remove the previous key once the project's refresh token timeout has passed.

## Usage

### Authentication Functions

These sections show how to use the SDK to perform various authentication/authorization functions:

1. [OTP Authentication](#otp-authentication)
2. [Magic Link](#magic-link)
3. [Enchanted Link](#enchanted-link)
4. [OAuth](#oauth)
5. [nOTP (WhatsApp)](#notp-whatsapp)
6. [SSO (SAML / OIDC)](#sso-saml--oidc)
7. [TOTP Authentication](#totp-authentication)
8. [Passwords](#passwords)
9. [Session Validation](#session-validation)
10. [Roles & Permission Validation](#roles--permission-validation)
11. [Tenant selection](#tenant-selection)
12. [Tenant User Isolation](#tenant-user-isolation)
13. [Logging Out](#logging-out)
14. [History](#history)
15. [My Tenants](#my-tenants)

### Management Functions

These sections show how to use the SDK to perform API management functions. Before using any of them, you will need to create a Management Key. The instructions for this can be found under [Setup](#setup-1).

1. [Manage Tenants](#manage-tenants)
2. [Manage Users](#manage-users)
3. [Manage Access Keys](#manage-access-keys)
4. [Manage SCIM Keys](#manage-scim-keys)
5. [Manage SSO Setting](#manage-sso-setting)
6. [Manage Permissions](#manage-permissions)
7. [Manage Roles](#manage-roles)
8. [Query SSO Groups](#query-sso-groups)
9. [Manage Custom Groups](#manage-custom-groups)
10. [Manage Flows](#manage-flows)
11. [Manage JWTs](#manage-jwts)
12. [Impersonate](#impersonate)
13. [Audit](#audit)
14. [Embedded Links](#embedded-links)
15. [Manage FGA (Fine-grained Authorization)](#manage-fga-fine-grained-authorization)
16. [Manage Project](#manage-project)
17. [Manage SSO Applications](#manage-sso-applications)
18. [Manage Lists](#manage-lists)
19. [Manage Management Keys](#manage-management-keys)
20. [Manage Descopers](#manage-descopers)
21. [Manage Engines](#manage-engines)
22. [Manage JWT Templates](#manage-jwt-templates)
23. [Manage Families](#manage-families)

If you wish to run any of our code samples and play with them, check out our [Code Examples](#code-examples) section.

If you're developing unit tests, see how you can use our `mocks` package in the [Unit Testing and Data Mocks](#unit-testing-and-data-mocks) section.

If you're performing end-to-end testing, check out the [Utils for your end to end (e2e) tests and integration tests](#utils-for-your-end-to-end-e2e-tests-and-integration-tests) section. You will need to use the `descopeClient` object created under [Setup](#setup-1) guide.

For rate limiting information, please refer to the [API Rate Limits](#api-rate-limits) section.

### Error Handling

Every SDK function that performs a network request or calls the Descope servers might fail, and in such cases they
return an `error` value with information about what went wrong. Usually the concrete type of the error value will
be a `*descope.Error`.

A typical case of error handling might look something like this:

```go
result, err := descopeClient.Auth.OTP().VerifyCode(ctx, descope.MethodEmail, "desmond@descope.com", "123456", nil)
if descope.IsError(err, "E061102") {
	// check for a Descope error with a specific error code
}
if errors.Is(err, descope.ErrInvalidOneTimeCode) {
	// for common error codes, you can use golang's errors.Is function instead
}
if descope.IsUnauthorizedError(err) {
	// check for a Descope error with a generic 401 status code, rather than a specific error code
}
if descopeErr := descope.AsError(err); descopeErr != nil {
	// access the Code or Description fields directly to handle the error or write it to a logger
}
if err != nil {
    // handle other error cases
}
```

---

### OTP Authentication

Send a user a one-time password (OTP) using your preferred delivery method (_Email / SMS / Voice call / WhatsApp_). An email address or phone number must be provided accordingly.

The user can either `sign up`, `sign in` or `sign up or in`

```go
// Every user must have a loginID. All other user information is optional
loginID := "desmond@descope.com"
user := &descope.User{
    Name: "Desmond Copeland",
    GivenName: "Desmond",
    FamilyName: "Copeland",
    Phone: "212-555-1234",
    Email: loginID,
}
maskedAddress, err := descopeClient.Auth.OTP().SignUp(context.Background(), descope.MethodEmail, loginID, user, nil)
if err != nil {
    if errors.Is(err, descope.ErrUserAlreadyExists) {
        // user already exists with this loginID
    }
    // handle other error cases
}
```

The user will receive a code using the selected delivery method. Verify that code using:

```go
// The optional `w http.ResponseWriter` adds the session and refresh cookies to the response automatically.
// Otherwise they're available via authInfo
authInfo, err := descopeClient.Auth.OTP().VerifyCode(context.Background(), descope.MethodEmail, loginID, code, w)
if err != nil {
    if errors.Is(err, descope.ErrInvalidOneTimeCode) {
        // the code was invalid, ask user to try again
    }
	if descope.IsError(err, "E061103") {
		// too many wrong otp attempts
	}
    if descope.IsUnauthorizedError(err) {
        // login was not allowed for some other reason
    }
    // handle other error cases
}
```

The session and refresh JWTs should be returned to the caller, and passed with every request in the session. Read more on [session validation](#session-validation)

### Magic Link

Send a user a Magic Link using your preferred delivery method (_Email / SMS / WhatsApp_).
The Magic Link will redirect the user to page where the its token needs to be verified.
This redirection can be configured in code, or globally in the [Descope Console](https://app.descope.com/settings/authentication/magiclink)

The user can either `sign up`, `sign in` or `sign up or in`

```go
// If configured globally, the redirect URI is optional. If provided however, it will be used
// instead of any global configuration
maskedAddress, err := descopeClient.Auth.MagicLink().SignUpOrIn(context.Background(), descope.MethodEmail, "desmond@descope.com", "http://myapp.com/verify-magic-link", nil)
if err {
    // handle error
}
```

To verify a magic link, your redirect page must call the validation function on the token (`t`) parameter (`https://your-redirect-address.com/verify?t=<token>`):

```go
// The optional `w http.ResponseWriter` adds the session and refresh cookies to the response automatically.
// Otherwise they're available via authInfo
authInfo, err := descopeClient.Auth.MagicLink().Verify(context.Background(), token, w)
if err != nil {
    // handle error
}
```

The session and refresh JWTs should be returned to the caller, and passed with every request in the session. Read more on [session validation](#session-validation)

### Enchanted Link

Using the Enchanted Link APIs enables users to sign in by clicking a link
delivered to their email address. The email will include 3 different links,
and the user will have to click the right one, based on the 2-digit number that is
displayed when initiating the authentication process.

This method is similar to [Magic Link](#magic-link) but differs in two major ways:

- The user must choose the correct link out of the three, instead of having just one
  single link.
- This supports cross-device clicking, meaning the user can try to log in on one device,
  like a computer, while clicking the link on another device, for instance a mobile phone.

The Enchanted Link will redirect the user to page where the its token needs to be verified.
This redirection can be configured in code per request, or set globally in the [Descope Console](https://app.descope.com/settings/authentication/enchantedlink).

The user can either `sign up`, `sign in` or `sign up or in`

```go
// If configured globally, the redirect URI is optional. If provided however, it will be used
// instead of any global configuration.
res, err := descopeClient.Auth.EnchantedLink().SignIn(context.Background(), loginID, "http://myapp.com/verify-enchanted-link", nil, nil)
if err != nil {
    // handle error
}
res.LinkID // should be displayed to the user so they can click the corresponding link in the email
res.PendingRef // Used to poll for a valid session
```

The enchanted link can also be delivered by SMS instead of email, using the `*WithPhone` variants.
These return a `PhoneEnchantedLinkResponse`, which carries `MaskedPhone` instead of `MaskedEmail`.

```go
res, err := descopeClient.Auth.EnchantedLink().SignUpOrInWithPhone(context.Background(), phone, "http://myapp.com/verify-enchanted-link", nil)
if err != nil {
    // handle error
}
res.LinkID      // should be displayed to the user so they can click the corresponding link in the text message
res.PendingRef  // Used to poll for a valid session, exactly as with email
res.MaskedPhone // Masked phone to which the text message was sent
```

`SignInWithPhone` and `SignUpWithPhone` mirror their email counterparts, and `UpdateUserPhone`
updates a user's phone via an enchanted link sent by SMS. Polling, verification and session
handling are identical for both delivery methods.

After sending the link, you must poll to receive a valid session using the `PendingRef` from
the previous step. A valid session will be returned only after the user clicks the right link.

```go
// Poll for a certain number of tries / time frame
for i := retriesCount; i > 0; i-- {
    authInfo, err := descopeClient.Auth.EnchantedLink().GetSession(context.Background(), res.PendingRef, w)
    if err == nil {
        // The user successfully authenticated using the correct link
        // The optional `w http.ResponseWriter` adds the session and refresh cookies to the response automatically.
        // Otherwise they're available via authInfo
        break
    }
    if errors.Is(err, descope.ErrEnchantedLinkUnauthorized) && i > 1 {
        // poll again after X seconds
        time.Sleep(time.Second * time.Duration(retryInterval))
        continue
    }
    if err != nil {
        // handle error
        break
    }
}
```

To verify an enchanted link, your redirect page must call the validation function on the token (`t`) parameter (`https://your-redirect-address.com/verify?t=<token>`). Once the token is verified, the session polling will receive a valid response.

```go
if err := descopeClient.Auth.EnchantedLink().Verify(context.Background(), token); err != nil {
    // token is invalid
} else {
    // token is valid
}
```

The session and refresh JWTs should be returned to the caller, and passed with every request in the session. Read more on [session validation](#session-validation)

### OAuth

Users can authenticate using their social logins, using the OAuth protocol. Configure your OAuth settings on the [Descope console](https://app.descope.com/settings/authentication/social). To start a flow call:

```go
// Choose an oauth provider out of the supported providers
// If configured globally, the return URL is optional. If provided however, it will be used
// instead of any global configuration.
// Redirect the user to the returned URL to start the OAuth redirect chain
url, err := descopeClient.Auth.OAuth().SignUpOrIn(context.Background(), "google", "https://my-app.com/handle-oauth", "", nil, nil, w)
if err != nil {
    // handle error
}
```

The user will authenticate with the authentication provider, and will be redirected back to the redirect URL, with an appended `code` HTTP URL parameter. Exchange it to validate the user:

```go
// The optional `w http.ResponseWriter` adds the session and refresh cookies to the response automatically.
// Otherwise they're available via authInfo
authInfo, err := descopeClient.Auth.OAuth().ExchangeToken(context.Background(), code, w)
if err != nil {
    // handle error
}
```

Users can also connect the social login account to their existing user:

```go
// A valid Refresh Token of the existing user is required and will be taken from the request header or cookies automatically.
// If allowAllMerge is 'true' the users will be merged also if there is no common identifier between the social provider and the existing user (like email).
url, err := descopeClient.Auth.OAuth().UpdateUser(context.Background(), "google", "https://my-app.com/handle-oauth", "", true, nil, nil, w)
if err != nil {
    // handle error
}
```

The session and refresh JWTs should be returned to the caller, and passed with every request in the session. Read more on [session validation](#session-validation)

### nOTP (WhatsApp)

Using the nOTP (WhatsApp) APIs enables users to log in using their WhatsApp account, according to the following process:
a. The user will be redirected to WhatsApp (with a QR Code or link) with a pre-filled message containing a 16-character alphanumeric code.
b. The user will send the message to the WhatsApp Application associated with the Descope project.
c. Descope will receive the message, validate the code, and send an approval message back to the user.
d. The user will be logged in after receiving the approval message.

Note: The nOTP (WhatsApp) authentication method should be configured in the Descope Console before using it

The user can either `sign up`, `sign in`, or `sign up or in`:

```go
loginID := "" // OR phone number
res, err := descopeClient.Auth.NOTP().SignUpOrIn(context.Background(), loginID, nil, nil)
if err != nil {
    // handle error
}

// The URL to redirect the user to initiate a conversation in the WhatsApp Web Application with the pre-filled message containing the code
res.RedirectURL
// A QR code image that can be displayed to the user to scan using their mobile device camera app to start the WhatsApp conversation
res.Image
// Used to poll for a valid session
res.PendingRef
```

After sending the link, you must poll to receive a valid session using the `PendingRef` from the previous step. A valid session will be returned only after the user sends the message to the WhatsApp Application associated with the Project with the code

```go
// Poll for a certain number of tries / time frame
for i := retriesCount; i > 0; i-- {
    authInfo, err := descopeClient.Auth.NOTP().GetSession(context.Background(), res.PendingRef, w)
    if err == nil {
        // The user successfully authenticated
        // The optional `w http.ResponseWriter` adds the session and refresh cookies to the response automatically.
        // Otherwise they're available via authInfo
        break
    }
    if errors.Is(err, descope.ErrNOTPUnauthorized) && i > 1 {
        // poll again after X seconds
        time.Sleep(time.Second * time.Duration(retryInterval))
        continue
    }
    if err != nil {
        // handle error
        break
    }
}
```

The verification process is conducted using the WhatsApp application by the user sending a message with the token included in the link. After sending the message, the user will receive an approval message back, and the session polling will then receive a valid response

The session and refresh JWTs should be returned to the caller, and passed with every request in the session. Read more on [session validation](#session-validation)

### SSO (SAML / OIDC)

Users can authenticate to a specific tenant using SAML or OIDC. Configure your SSO (SAML / OIDC) settings on the [Descope console](https://app.descope.com/settings/authentication/sso). To start a flow call:

```go
// Choose which tenant to log into
// If configured globally, the return URL is optional. If provided however, it will be used
// instead of any global configuration.
// Redirect the user to the returned URL to start the SSO SAML/OIDC redirect chain
url, err := descopeClient.Auth.SSO().Start("my-tenant-ID", "https://my-app.com/handle-saml", "", "", "", nil, nil, w)
if err != nil {
    // handle error
}
```

```go
//* Deprecated (use Auth.SSO().Start(..) instead) *//
//
// Choose which tenant to log into
// If configured globally, the return URL is optional. If provided however, it will be used
// instead of any global configuration.
// Redirect the user to the returned URL to start the SSO/SAML redirect chain
url, err := descopeClient.Auth.SAML().Start(context.Background(), "my-tenant-ID", "https://my-app.com/handle-saml", "", nil, nil, w)
if err != nil {
    // handle error
}
```

The user will authenticate with the authentication provider configured for that tenant, and will be redirected back to the redirect URL, with an appended `code` HTTP URL parameter. Exchange it to validate the user:

```go
// The optional `w http.ResponseWriter` adds the session and refresh cookies to the response automatically.
// Otherwise they're available via authInfo
authInfo, err := descopeClient.Auth.SSO().ExchangeToken(context.Background(), code, w)
if err != nil {
    // handle error
}

// When a tenant has multiple SSO configurations, authInfo.TenantSSOID holds the id
// of the SSO configuration that performed the authentication
ssoID := authInfo.TenantSSOID
```

```go
//* Deprecated (use Auth.SSO().ExchangeToken(..) instead) *//
//
// The optional `w http.ResponseWriter` adds the session and refresh cookies to the response automatically.
// Otherwise they're available via authInfo
authInfo, err := descopeClient.Auth.SAML().ExchangeToken(context.Background(), code, w)
if err != nil {
    // handle error
}
```

The session and refresh JWTs should be returned to the caller, and passed with every request in the session. Read more on [session validation](#session-validation)

### TOTP Authentication

The user can authenticate using an authenticator app, such as Google Authenticator.
Sign up like you would using any other authentication method. The sign up response
will then contain a QR code `Image` that can be displayed to the user to scan using
their mobile device camera app, or the user can enter the `Key` manually or click
on the link provided by the `ProvisioningURL`.

Existing users can add TOTP using the `update` function.

```go
// Every user must have a loginID. All other user information is optional
loginID := "desmond@descope.com"
user := &descope.User{
    Name: "Desmond Copeland",
    GivenName: "Desmond",
    FamilyName: "Copeland",
    Phone: "212-555-1234",
    Email: loginID,
}
totpResponse, err := descopeClient.Auth.TOTP().SignUp(context.Background(), loginID, user)
if err != nil {
    // handle error
}
// Use one of the provided options to have the user add their credentials to the authenticator
// totpResponse.ProvisioningURL
// totpResponse.Image
// totpResponse.Key
```

There are 3 different ways to allow the user to save their credentials in
their authenticator app - either by clicking the provisioning URL, scanning the QR
image or inserting the key manually. After that, signing in is done using the code
the app produces.

```go
// The optional `w http.ResponseWriter` adds the session and refresh cookies to the response automatically.
// Otherwise they're available via authInfo
authInfo, err := descopeClient.Auth.TOTP().SignInCode(context.Background(), loginID, code, nil, nil, w)
if err != nil {
    // handle error
}
```

The session and refresh JWTs should be returned to the caller, and passed with every request in the session. Read more on [session validation](#session-validation)

#### Deleting the TOTP Seed

Pass the loginId to the function to remove the user's TOTP seed.

```go
totpResponse, err := descopeClient.Management.User().RemoveTOTPSeed(context.Background(), loginID)
```

#### Removing Recovery Codes

Pass a login ID or user ID to the function to remove all of the user's recovery codes.

```go
err := descopeClient.Management.User().RemoveRecoveryCodes(context.Background(), loginID)
```

### Passwords

The user can also authenticate with a password, though it's recommended to
prefer passwordless authentication methods if possible. Sign up requires the
caller to provide a valid password that meets all the requirements configured
for the [password authentication method](https://app.descope.com/settings/authentication/password) in the Descope console.

```go
// Every user must have a loginID. All other user information is optional
loginID := "desmond@descope.com"
password := "qYlvi65KaX"
user := &descope.User{
    Name: "Desmond Copeland",
    GivenName: "Desmond",
    FamilyName: "Copeland",
    Email: loginID,
}
authInfo, err := descopeClient.Auth.Password().SignUp(context.Background(), loginID, user, password, nil)
if err != nil {
    // handle error
}
```

The user can later sign in using the same loginID and password.

```go
// The optional `w http.ResponseWriter` adds the session and refresh cookies to the response automatically.
// Otherwise they're available via authInfo
authInfo, err := descopeClient.Auth.Password().SignIn(context.Background(), loginID, password, w)
if err != nil {
    // handle error
}
```

The session and refresh JWTs should be returned to the caller, and passed with every request in the session. Read more on [session validation](#session-validation)

In case the user needs to update their password, one of two methods are available: Resetting their password or replacing their password

**Changing Passwords**

_NOTE: SendPasswordReset will only work if the user has a validated email address. Otherwise password reset prompts cannot be sent._

In the [password authentication method](https://app.descope.com/settings/authentication/password) in the Descope console, it is possible to define which alternative authentication method can be used in order to authenticate the user, in order to reset and update their password.

```go
// Start the reset process by sending a password reset prompt. In this example we'll assume
// that magic link is configured as the reset method. The optional redirect URL is used in the
// same way as in regular magic link authentication.
loginID := "desmond@descope.com"
redirectURL := "https://myapp.com/password-reset"
err := descopeClient.Auth.Password().SendPasswordReset(context.Background(), loginID, redirectURL, nil)
```

The magic link, in this case, must then be verified like any other magic link (see the [magic link section](#magic-link) for more details). However, after verifying the user, it is expected
to allow them to provide a new password instead of the old one. Since the user is now authenticated, this is possible via:

```go
// The request (r) is required to make sure the user is authenticated.
err := descopeClient.Auth.Password().UpdateUserPassword(context.Background(), loginID, newPassword, r)
```

`UpdateUserPassword` can always be called when the user is authenticated and has a valid session.

Alternatively, it is also possible to replace an existing active password with a new one.

```go
// Replaces the user's current password with a new one
authInfo, err := descopeClient.Auth.Password().ReplaceUserPassword(context.Background(), loginID, oldPassword, newPassword, w)
```

### Session Validation

Every secure request performed between your client and server needs to be validated. The client sends
the session and refresh tokens with every request, and they are validated using one of the following:

When using cookies you can call:

```go
// Validate the session. Will return an error if expired
if authorized, sessionToken, err := descopeClient.Auth.ValidateSessionWithRequest(r, w); !authorized {
    // unauthorized error
}

// If ValidateSessionWithRequest raises an exception, you will need to refresh the session using
if authorized, sessionToken, err := descopeClient.Auth.RefreshSessionWithRequest(r, w); !authorized {
    // unauthorized error
}

// Alternatively, you could combine the two and
// have the session validated and automatically refreshed when expired
if authorized, sessionToken, err := descopeClient.Auth.ValidateAndRefreshSessionWithRequest(r, w); !authorized {
    // unauthorized error
}
```

Alternatively, tokens can be validated directly:

```go
// Validate the session. Will return an error if expired
if authorized, sessionToken, err := descopeClient.Auth.ValidateSessionWithToken(context.Background(), sessionToken); !authorized {
    // unauthorized error
}

// If ValidateSessionWithRequest raises an exception, you will need to refresh the session using
if authorized, sessionToken, err := descopeClient.Auth.RefreshSessionWithToken(context.Background(), refreshToken); !authorized {
    // unauthorized error
}

// If refresh token rotation is enabled for the project, use RefreshSessionInfoWithToken to
// receive the full authentication info: the rotated refresh token is returned in
// authInfo.RefreshToken and must be used for subsequent refreshes
if authorized, authInfo, err := descopeClient.Auth.RefreshSessionInfoWithToken(context.Background(), refreshToken); !authorized {
    // unauthorized error
}

// Alternatively, you could combine the two and
// have the session validated and automatically refreshed when expired
if authorized, sessionToken, err := descopeClient.Auth.ValidateAndRefreshSessionWithTokens(context.Background(), sessionToken, refreshToken); !authorized {
    // unauthorized error
}
```

Choose the right session validation and refresh combination that suits your needs.

#### Audience Validation

By default the `aud` claim of the session token is not checked. If your project sets a custom audience
(for example with a JWT Template), validate it so that your API only accepts tokens that were issued for it.
Validation passes when the token's `aud` claim holds at least one of the expected values.

Set the expected audience once, when creating the client. It then applies to every `ValidateSession`, `RefreshSession`
and `ValidateAndRefreshSession` function, and to the middlewares that use them:

```go
descopeClient, err := client.NewWithConfig(&client.Config{ProjectID: projectID, Audience: []string{"my-audience"}})
```

Or pass it on a single call with `descope.WithAudience`, which replaces the audience of the client config for that call:

```go
authorized, sessionToken, err := descopeClient.Auth.ValidateSessionWithToken(context.Background(), sessionToken, descope.WithAudience("my-audience"))
if errors.Is(err, descope.ErrInvalidAudience) {
    // the token is valid, but it was issued for another audience
}

// the same option is accepted by the request, refresh and validate-and-refresh functions
authorized, sessionToken, err := descopeClient.Auth.ValidateAndRefreshSessionWithRequest(r, w, descope.WithAudience("my-audience", "my-other-audience"))
```

- The audience of a validated token is available in `sessionToken.Audience`.
- An empty list and empty audience values are rejected, both in the config and in `descope.WithAudience`, so a missing setting never turns the check off. Leave `Audience` unset (nil) for no check.
- On a refresh, the audience is checked on the new session token, after the refresh has taken place. So that a rotated refresh token is not lost on a mismatch, cookies are still written when a `ResponseWriter` is given, and `RefreshSessionInfoWithToken` returns the authentication info with only `RefreshToken` set, next to the error.
- `ValidateAndRefreshSession` does not refresh a session that is still valid but was issued for another audience.

#### DPoP (Sender-Constrained Tokens)

If your authorization server issues [DPoP-bound access tokens](https://www.rfc-editor.org/rfc/rfc9449) (tokens that contain a `cnf.jkt` claim), the Descope SDK automatically enforces proof-of-possession on every request.

No configuration is needed. When `ValidateSessionWithRequest` or `ValidateAndRefreshSessionWithRequest` is called:

- If the session token has a `cnf.jkt` claim, the `DPoP` header in the incoming request is validated (RFC 9449 §7.1–7.2).
- Plain Bearer tokens without `cnf.jkt` are unaffected — the check is skipped entirely.
- If a `DPoP`-scheme `Authorization` header is present but the token has no `cnf.jkt`, the request is rejected (downgrade-attack prevention).
- A request with only a refresh token that yields a DPoP-bound session is rejected. Send the session token (current or expired) with its DPoP proof.
- Each proof is accepted at most once: proofs must have an `iat` within ~60s, and a proof whose `jti` has already been seen (JTIs are retained for ~120s) is rejected as a replay. Clients must generate a fresh proof for every request, including retries.

> **Note:** The replay cache is held in memory per SDK client instance. When running multiple instances behind a load balancer, replay protection applies per instance, not across the deployment.

```go
// DPoP enforcement is automatic — use the same session validation calls as usual.
if authorized, sessionToken, err := descopeClient.Auth.ValidateSessionWithRequest(r, w); !authorized {
    // unauthorized (also rejects invalid or missing DPoP proofs for DPoP-bound tokens)
}
```

Token validation without an `http.Request` (`ValidateSessionWithToken`, `ValidateAndRefreshSessionWithTokens`) does **not** validate the DPoP proof, since the HTTP request context is unavailable. Use the request-based variants whenever DPoP enforcement is required.

Refreshed sessions return the same response as is returned when users first sign up / log in,
Make sure to return the session token from the response to the client if tokens are validated directly.

Usually, the tokens can be passed in and out via HTTP headers or via a cookie.
The implementation can defer according to your implementation. See our [examples](#code-examples) for a few examples.

If Roles & Permissions are used, validate them immediately after validating the session. See the [next section](#roles--permission-validation)
for more information.

#### Session Validation Using Middleware

Alternatively, you can validate the session using any supported builtin Go middleware (for example Chi or Mux)
instead of using the ValidateSessions function. This middleware will automatically detect the cookies from the
request and save the current user ID in the context for further usage. On failure, it will respond with `401 Unauthorized`.

```go
import "github.com/descope/go-sdk/descope/sdk"

// ...

r.Use(sdk.AuthenticationMiddleware(descopeClient.Auth, nil, nil))
```

### Roles & Permission Validation

When using Roles & Permission, it's important to validate the user has the required
authorization immediately after making sure the session is valid. Taking the `sessionToken`
received by the [session validation](#session-validation), call the following functions:

For multi-tenant uses:

```go
// You can validate specific permissions
if !descopeClient.Auth.ValidateTenantPermissions(context.Background(), sessionToken, "my-tenant-ID", []string{"Permission to validate"}) {
    // Deny access
}

// Or validate roles directly
if !descopeClient.Auth.ValidateTenantRoles(context.Background(), sessionToken, "my-tenant-ID", []string{"Role to validate"}) {
    // Deny access
}

matchedTenantRoles := descopeClient.Auth.GetTenantRoles(context.Background(), sessionToken, "my-tenant-ID", []string{"role-name1", "role-name2"})

matchedTenantPermissions := descopeClient.Auth.GetTenantPermissions(context.Background(), sessionToken, "my-tenant-ID", []string{"permission-name1", "permission-name2"})
```

When not using tenants use:

```go
// You can validate specific permissions
if !descopeClient.Auth.ValidatePermissions(context.Background(), sessionToken, []string{"Permission to validate"}) {
    // Deny access
}

// Or validate roles directly
if !descopeClient.Auth.ValidateRoles(context.Background(), sessionToken, []string{"Role to validate"}) {
    // Deny access
}

// Or get the matched roles/permissions
matchedRoles := descopeClient.Auth.GetMatchedRoles(context.Background(), sessionToken, []string{"role-name1", "role-name2"})

matchedPermissions := descopeClient.Auth.GetMatchedPermissions(context.Background(), sessionToken, []string{"permission-name1", "permission-name2"})
```

### Tenant selection

For a user that has permissions to multiple tenants, you can set a specific tenant as the current selected one
This will add an extra attribute to the refresh JWT and the session JWT with the selected tenant ID

```go
tenantID := "t1"
info, err := descopeClient.Auth.SelectTenantWithRequest(context.Background(), tenantID, r, w)
if err != nil {
    // failed to select a tenant
}
```

Or alternatively, work directly with refresh token

```go
tenantID := "t1"
refreshToken := "<a valid refresh token>"
info, err := descopeClient.Auth.SelectTenantWithToken(context.Background(), tenantID, refreshToken)
if err != nil {
    // failed to select a tenant
}
```

When the project's `restoreLastTenant` setting is on and the selection names an application, the selected tenant is
remembered for that application, and selected again at the user's next sign-in to it when no tenant is specified.
To name the application, pass its ID in the options:

```go
info, err := descopeClient.Auth.SelectTenantWithToken(context.Background(), tenantID, refreshToken, &descope.SelectTenantOptions{SSOAppID: "appId1"})
```

To sign in to a specific application and get the tenant the user last selected in it, pass its ID as `SSOAppID` in `LoginOptions`:

```go
maskedAddress, err := descopeClient.Auth.OTP().SignIn(context.Background(), descope.MethodEmail, loginID, r, &descope.LoginOptions{SSOAppID: "appId1"})
```

### Tenant User Isolation

When a project has Tenant User Isolation enabled, users with the same login ID in different tenants are treated as completely separate identities. To associate a sign-up or sign-in with a specific tenant in this mode, pass `TenantID` in the options struct:

```go
// Sign up alice scoped to tenant A — creates a tenant-isolated identity
signUpOptions := &descope.SignUpOptions{TenantID: "tenant-A"}
maskedAddress, err := descopeClient.Auth.OTP().SignUp(context.Background(), descope.MethodEmail, loginID, user, signUpOptions)
if err != nil {
    // handle error
}

// Verify the OTP code — tenant context is carried from the sign-up step
authInfo, err := descopeClient.Auth.OTP().VerifyCode(context.Background(), descope.MethodEmail, loginID, code, w)
if err != nil {
    // handle error
}
```

A few things to keep in mind:

- Only the sign-up/sign-in step requires `TenantID` — the verify step carries the tenant context automatically.
- If `TenantID` is omitted, the request uses the non-isolated (shared) identity, as if tenant isolation were not enabled.
- This is different from [`SelectTenant`](#tenant-selection), which switches the active tenant on an already-authenticated session. `TenantID` in `LoginOptions`/`SignUpOptions` scopes identity resolution at authentication time.

### Logging Out

You can log out a user from an active session by providing their `refreshToken` for that session.
After calling this function, you must invalidate or remove any cookies you have created. Providing
a `http.ResponseWriter` will do this automatically.

```go
// Refresh token will be taken from the request header or cookies automatically
// If provided, the optional `w http.ResponseWriter` will empty out the session cookies automatically.
descopeClient.Auth.Logout(request, w)
```

It is also possible to sign the user out of all the devices they are currently signed-in with. Calling `logoutAll` will
invalidate all user's refresh tokens. After calling this function, you must invalidate or remove any cookies you have created.

```go
// Refresh token will be taken from the request header or cookies automatically
// If provided, the optional `w http.ResponseWriter` will empty out the session cookies automatically.
descopeClient.Auth.LogoutAll(request, w)
```

When the user signed in through a tenant's SAML SSO configuration with single logout on, you can also log them
out of their SSO identity provider. Set `SSOLogout` in the logout options. The Descope session ends either way,
and when there is a logout to do at the identity provider, the response's `SSOLogoutURL` is set: send the browser
there. The identity provider logs the user out and sends the browser back to Descope, which redirects it to
`RedirectURL` (it must be in the project's approved domains; empty uses the SSO configuration's redirect URL).
`LogoutAllWithOptions` works the same way, and `LogoutWithTokenAndOptions` / `LogoutAllWithTokenAndOptions` take the
refresh token directly.

```go
res, err := descopeClient.Auth.LogoutWithOptions(request, w, &descope.LogoutOptions{
	SSOLogout:   true,
	RedirectURL: "https://my-app.com/signed-out",
})
if err != nil {
	// handle error
}
if res.SSOLogoutURL != "" {
	http.Redirect(w, request, res.SSOLogoutURL, http.StatusFound)
	return
}
http.Redirect(w, request, "/signed-out", http.StatusFound)
```

### History

You can get the current session user history.
The request requires a valid refresh token.

```go
// Refresh token will be taken from the request header or cookies automatically
loginHistoryRes, err := descopeClient.Auth.History(request)
if err == nil {
    for i := range loginHistoryRes {
        fmt.Println(loginHistoryRes[i].UserID)
        fmt.Println(loginHistoryRes[i].City)
        fmt.Println(loginHistoryRes[i].Country)
        fmt.Println(loginHistoryRes[i].IP)
        fmt.Println(loginHistoryRes[i].LoginTime)
    }
}
```

### My Tenants

You can get the current session user tenants.
The request requires a valid refresh token.
And either a boolean to receive the current selected tenant
Or a list of tenant IDs that this user is part of

```go
// Refresh token will be taken from the request header or cookies automatically
tenants, err := descopeClient.Auth.MyTenants(context.Background(), request, true, nil)
if err == nil {
    for i := range tenants.Tenants {

    }
}
```

## Management Functions

It is very common for some form of management or automation to be required. These can be performed
using the management functions. Please note that these actions are more sensitive as they are administrative
in nature. Please use responsibly.

### Setup

To use the management API you'll need a `Management Key` along with your `Project ID`.
Create one in the [Descope Console](https://app.descope.com/settings/company/managementkeys).

```go
import "github.com/descope/go-sdk/descope/client"

// Initialized after setting the DESCOPE_PROJECT_ID and the DESCOPE_MANAGEMENT_KEY env vars
descopeClient, err := client.New()

// ** Or directly **
descopeClient, err := client.NewWithConfig(&client.Config{
    ProjectID: "project-ID",

	// ManagementKey is required to use any of the management functions
	// It is not used to access authentication methods with disabled public access
    ManagementKey: "management-key",

	// AuthManagementKey is required to access authentication methods with disabled public access
	// It is not used to access any of the management functions
	AuthManagementKey: "auth-management-key",
})
```

### Manage Tenants

You can create, update, delete or load tenants:

```go
// The self provisioning domains or optional. If given they'll be used to associate
// Users logging in to this tenant

// Creating and updating tenants takes the &descope.TenantRequest type. This is an example of a &descope.TenantRequest
tenantRequest := &descope.TenantRequest{}
tenantRequest.Name = "My Tenant"
tenantRequest.SelfProvisioningDomains = []string{"domain.com"}
tenantRequest.CustomAttributes = map[string]any{"mycustomattribute": "Test"}

// Create tenant
err := descopeClient.Management.Tenant().Create(context.Background(), "My Tenant", tenantRequest)

// You can optionally set your own ID when creating a tenant
err := descopeClient.Management.Tenant().CreateWithID(context.Background(), "my-custom-id", tenantRequest)

// Update will override all fields as is. Use carefully.
err := descopeClient.Management.Tenant().Update(context.Background(), "my-custom-id", "My Tenant", tenantRequest)

// Patch will only change the fields that are set (non-nil), leaving everything else untouched.
disabled := true
tenantPatchRequest := &descope.PatchTenantRequest{ID: "my-custom-id", Disabled: &disabled}
err := descopeClient.Management.Tenant().Patch(context.Background(), tenantPatchRequest)

// Tenant deletion cannot be undone. Use carefully.
// Pass true to cascade value, in case you want to delete all users/keys associated only with this tenant
err := descopeClient.Management.Tenant().Delete(context.Background(), "my-custom-id", true)

// Load tenant by id
tenant, err := descopeClient.Management.Tenant().Load(context.Background(), "my-custom-id")

// Load all tenants
res, err := descopeClient.Management.Tenant().LoadAll(context.Background())
if err == nil {
    for _, tenant := range res {
        // Do something
    }
}

// Search tenants - takes the &descope.TenantSearchOptions type. This is an example of a &descope.TenantSearchOptions
searchOptions := &descope.TenantSearchOptions{}
searchOptions.IDs = []string{"my-custom-id"}
searchOptions.Names = []string{"My Tenant"}
searchOptions.SelfProvisioningDomains = []string{"domain.com", "company.com"}
searchOptions.CustomAttributes = map[string]any{"mycustomattribute": "Test"}
res, err := descopeClient.Management.Tenant().SearchAll(context.Background(), searchOptions)
if err == nil {
  for _, tenant := range res {
        // Do something
    }
}

// Load tenant settings by a tenant id
settings, err := descopeClient.Management.Tenant().GetSettings(context.Background())

settingsRequest := &descope.TenantSettings{}
settingsRequest.SelfProvisioningDomains = []string{"domain.com", "company.com"}
settingsRequest.RefreshTokenExpiration = 30
settingsRequest.RefreshTokenExpirationUnit = "days"
settingsRequest.SessionTokenExpiration = 30
settingsRequest.SessionTokenExpirationUnit = "minutes"
settingsRequest.EnableInactivity = true
settingsRequest.InactivityTime = 2
settingsRequest.InactivityTimeUnit = "days"
// Optionally configure the tenant's SSO Setup Suite, inherited by every SSO configuration link of the tenant
// (e.g. hide role mapping). Leave nil to keep the current SSO Setup Suite settings
settingsRequest.SSOSetupSuiteSettings = &descope.SSOSetupSuiteSettings{
	Enabled:          true,
	DisabledFeatures: &descope.SSOSetupSuiteDisabledFeatures{RoleMapping: true},
}

// update the tenant settings
err := descopeClient.Management.Tenant().ConfigureSettings(context.Background(), "My Tenant", settingsRequest)

// Generate tenant admin self service link for SSO Suite (valid for 24 hours)
// sso id can be provided for a specific sso configuration
// email can be provided to send the link to (email's templateID can be provided as well)
link, err := descopeClient.Management.Tenant().GenerateSSOConfigurationLink(context.Background(), "My Tenant", 60 * 60 * 24, "", "", "", "")

// Optionally pass an actor id as the last argument. When set it is recorded as the audit actor
// for actions taken inside the SSO Suite (instead of the temporary user). It is used as-is for
// audit attribution and is not validated.
link, err := descopeClient.Management.Tenant().GenerateSSOConfigurationLink(context.Background(), "My Tenant", 60 * 60 * 24, "", "", "", "my-admin-actor-id")

// Revoke tenant admin self service link for SSO Suite
// sso id can be provided for a specific sso configuration
err := descopeClient.Management.Tenant().RevokeSSOConfigurationLink(context.Background(), "My Tenant", "")

// Prove the tenant owns a domain: get the DNS TXT record values for the domain,
// publish any one of them as a TXT record on the domain, then verify it.
record, err := descopeClient.Management.Tenant().GetDomainVerificationRecord(context.Background(), "My Tenant", "example.com")
if err == nil {
    fmt.Println("Publish one of these TXT records on example.com:", record.TXTValues)
}

// Check the TXT record is published (DNS changes can take a few minutes to propagate).
// Returns an error when the TXT record is not found. Nothing is saved: when the project requires
// verified SSO domains, the record is checked again when the domain is added to the tenant,
// so keep it published until then.
verification, err := descopeClient.Management.Tenant().VerifyDomain(context.Background(), "My Tenant", "example.com")
if err == nil {
    fmt.Println("Verified:", verification.Verified)
}

// To skip the TXT record check for the domains a request adds, set IgnoreDomainVerification
// on the settings passed to Tenant().ConfigureSettings, SSO().ConfigureSAMLSettings,
// SSO().ConfigureSAMLSettingsByMetadata or SSO().ConfigureOIDCSettings.
// Only a project-wide management key may set it: tenant-scoped keys get an error.
// ConfigureSettings replaces every tenant setting, so start from the current ones.
settings, err := descopeClient.Management.Tenant().GetSettings(context.Background(), "My Tenant")
if err == nil {
    settings.Domains = append(settings.Domains, "example.com")
    settings.IgnoreDomainVerification = true
    err = descopeClient.Management.Tenant().ConfigureSettings(context.Background(), "My Tenant", settings)
}
```

### Manage Users

You can create, update, delete, logout, get user history and load users, as well as search according to filters:

```go
// A user must have a loginID, other fields are optional.
// Roles should be set directly if no tenants exist, otherwise set
// on a per-tenant basis.
userReq := &descope.UserRequest{}
userReq.Email = "desmond@descope.com"
userReq.Name = "Desmond Copeland"
userReq.GivenName = "Desmond"
userReq.FamilyName = "Copeland"
userReq.Tenants = []*descope.AssociatedTenant{
    {TenantID: "tenant-ID1", Roles: []string{"role-name1"}},
    {TenantID: "tenant-ID2"},
}
userReq.SSOAppIDs = []string{"appId1", "appId2"}
user, err := descopeClient.Management.User().Create(context.Background(), "desmond@descope.com", userReq)

// Alternatively, a user can be created and invited via an email message.
// Make sure to configure the invite URL in the Descope console prior to using this function,
// and that an email address is provided in the information.
userReqInvite := &descope.UserRequest{}
userReqInvite.Email = "desmond@descope.com"
userReqInvite.Name = "Desmond Copeland"
userReqInvite.Tenants = []*descope.AssociatedTenant{
    {TenantID: "tenant-ID1", Roles: []string{"role-name1"}},
    {TenantID: "tenant-ID2"},
}
userReqInvite.SSOAppIDs = []string{"appId1", "appId2"}
// options can be nil, and in this case, value will be taken from project settings page
options := &descope.InviteOptions{
	InviteURL: "https://sub.domain.com",
	// You can inject custom data into the template.
  	// Note that you first need to configure custom template in Descope Console
  	// For example: configure {{options_k1}} in the custom template, and pass { k1: 'v1' } as templateOptions
	TemplatesOptions: map[string]string{"k1": "v1",},
}
err := descopeClient.Management.User().Invite(context.Background(), "desmond@descope.com", userReqInvite, options)

// Invite multiple users with InviteBatch
options := &descope.InviteOptions{
	InviteURL: "https://sub.domain.com",
	// You can inject custom data into the template.
  	// Note that you first need to configure custom template in Descope Console
  	// For example: configure {{options_k1}} in the custom template, and pass { k1: 'v1' } as templateOptions
	TemplatesOptions: map[string]string{"k1": "v1",},
}
batchUsers := []*descope.BatchUser{}
u1 := &descope.BatchUser{}
u1.LoginID = "one"
u1.Email = "one@one.com"
u1.Roles = []string{"one"}
u1.SSOAppIDs = []string{"appId1", "appId2"}

u2 := &descope.BatchUser{}
u2.LoginID = "two"
u2.Email = "two@two.com"
u2.Roles = []string{"two"}

batchUsers = append(batchUsers, u1, u2)
users, err := descopeClient.Management.User().InviteBatch(context.Background(), batchUsers, options)

// Import users from another service by calling CreateBatch with each user's password hash
user := &descope.BatchUser{
    LoginID: "desmond@descope.com",
    Password: &descope.BatchUserPassword{
        Hashed: &descope.BatchUserPasswordHashed{
            Bcrypt: &descope.BatchUserPasswordBcrypt{
                Hash: "$2a$...",
            },
        },
    },
}
users, err := descopeClient.Management.User().CreateBatch(context.Background(), []*descope.BatchUser{user})

// Update will override all fields as is, including family memberships: a nil or empty
// FamilyAssociations removes the user from all of their families, and updating a dependent
// requires FamilyAssociations with the dependent's family. Use carefully, or use Patch instead.
userReqUpdate := &descope.UserRequest{}
userReqUpdate.Email = "desmond@descope.com"
userReqUpdate.Name = "Desmond Copeland"
userReqUpdate.Tenants = []*descope.AssociatedTenant{
    {TenantID: "tenant-ID1", Roles: []string{"role-name1"}},
    {TenantID: "tenant-ID2"},
}
userReqUpdate.SSOAppIDs = []string{"appId3"}
err := descopeClient.Management.User().Update(context.Background(), "desmond@descope.com", userReqUpdate)
// If needed, users can be updated using their ID as well
err := descopeClient.Management.User().Update(context.Background(), "<user-id>", userReqUpdate)

// On the other hand, the patch functionality will only change selected fields as is. Use carefully.
userReqPath := &descope.UserRequest{}
userReqPatch.Name = "Desmond Copeland Jr."
err := descopeClient.Management.User().Patch(context.Background(), "desmond@descope.com", userReqPatch)
// If needed, users can be patched using their ID as well
err := descopeClient.Management.User().Patch(context.Background(), "<user-id>", userReqPatch)

// Update loginID of a user, or remove a login ID (last login ID cannot be removed)
err := descopeClient.Management.User().UpdateLoginID(context.Background(), "desmond@descope.com", "bane@descope.com")

// Associate SSO application for a user.
user, err := descopeClient.Management.User().AddSSOApps(context.Background(), "desmond@descope.com",[]string{"appId1"})
// If needed, can be using the user ID as well
user, err := descopeClient.Management.User().AddSSOApps(context.Background(), "<user-id>",[]string{"appId1"})

// Set (associate) SSO application for a user.
user, err := descopeClient.Management.User().SetSSOApps(context.Background(), "desmond@descope.com",[]string{"appId1", "appId2"})
// If needed, can be using the user ID as well
user, err := descopeClient.Management.User().SetSSOApps(context.Background(), "<user-id>",[]string{"appId1", "appId2"})

// Remove SSO application association from a user.
user, err := descopeClient.Management.User().RemoveSSOApps(context.Background(), "desmond@descope.com",[]string{"appId2"})
// If needed, can be using the user ID as well
user, err := descopeClient.Management.User().RemoveSSOApps(context.Background(), "<user-id>",[]string{"appId2"})

// Manage the tenant a user last selected in each application. When the project's
// restoreLastTenant setting is on, that tenant is selected again at the user's next
// sign-in to the application when no tenant is specified.
lastTenants, err := descopeClient.Management.User().ListLastTenants(context.Background(), "desmond@descope.com")
for _, lastTenant := range lastTenants {
    // Do something with lastTenant.AppID, lastTenant.TenantID and lastTenant.ModifiedTime
}
// The user must be a member of the tenant
err = descopeClient.Management.User().SetLastTenant(context.Background(), "desmond@descope.com", "appId1", "tenantId1")
err = descopeClient.Management.User().DeleteLastTenant(context.Background(), "desmond@descope.com", "appId1")
// Pass an empty application ID to delete the user's values for all applications
err = descopeClient.Management.User().DeleteLastTenant(context.Background(), "desmond@descope.com", "")

// User deletion cannot be undone. Use carefully.
err := descopeClient.Management.User().Delete(context.Background(), "desmond@descope.com")
// If needed, users can be loaded using their ID as well
err := descopeClient.Management.User().Delete(context.Background(), "<user-id>")

// Multiple users can be deleted in a single request by their user IDs.
err = descopeClient.Management.User().DeleteBatch(context.Background(), []string{"<user-id-1>", "<user-id-2>"})

// Update a user's recovery email / phone (used for account recovery flows).
userRes, err = descopeClient.Management.User().UpdateRecoveryEmail(context.Background(), "desmond@descope.com", "recovery@descope.com", true)
userRes, err = descopeClient.Management.User().UpdateRecoveryPhone(context.Background(), "desmond@descope.com", "+15555555555", true)

// Manage the project-level user custom attribute definitions.
attrs, err := descopeClient.Management.User().GetCustomAttributes(context.Background())
attrs, err = descopeClient.Management.User().CreateCustomAttributes(context.Background(), []*descope.CustomAttribute{{Name: "tier", DisplayName: "Tier"}})
attrs, err = descopeClient.Management.User().DeleteCustomAttributes(context.Background(), []string{"tier"})

// Load specific user
userRes, err := descopeClient.Management.User().Load(context.Background(), "desmond@descope.com")
// If needed, users can be loaded using their ID as well
userRes, err := descopeClient.Management.User().Load(context.Background(), "<user-id>")

// LoadUsers by their user ID, there is an option to decide whether to get disabled/expired users or not
usersResp, total, err := descopeClient.Management.User().LoadUsers(context.Background(), []string{userID}, false)
if err == nil {
    for _, user := range usersResp {
        // Do something
    }
}

// Search all users, optionally according to tenant and/or role filter
// Results can be paginated using the limit and page parameters
usersResp, total, err := descopeClient.Management.User().SearchAll(context.Background(), &descope.UserSearchOptions{TenantIDs: []string{"my-tenant-id"}})
if err == nil {
    for _, user := range usersResp {
        // Do something
    }
}

// Search the users disabled in a tenant: StatusTenantID matches each user's status in that tenant
// instead of the project status
usersResp, total, err = descopeClient.Management.User().SearchAll(context.Background(), &descope.UserSearchOptions{
    TenantIDs:      []string{"my-tenant-id"},
    Statuses:       []descope.UserStatus{descope.UserStatusDisabled},
    StatusTenantID: "my-tenant-id",
})

// Logout given user from all its devices, by login ID
// Session types (optional string array) can be added to logout request
// Which will cause only session that were marked with this specific type to be revoked
err := descopeClient.Management.User().LogoutUser(context.Background(), "<login id>")

// Logout given user from all its devices, by user ID
// Session types (optional string array) can be added to logout request
// Which will cause only session that were marked with this specific type to be revoked
err := descopeClient.Management.User().LogoutUserByUserID(context.Background(), "<user id>")

// Logout sessions created in a time range (optionally only the given session types).
// Each session is logged out on its next refresh or validation. "before" defaults to the server's
// current time when nil; prefer leaving it nil over passing time.Now(), since a "before" in the
// future is rejected. Pass nil as the "after" time to logout all sessions created before the given
// time; at least one of the two is required. The range stays active for a year. Deleting it stops it
// from logging out matching sessions it hasn't logged out yet; sessions already logged out stay
// logged out. The returned range is what the server stored; the server may store a later "after"
// than requested, since a range cannot start before the capability's rollout in the environment.
// For example, logout sessions created in the last hour:
after := time.Now().Add(-time.Hour)
logoutRange, err := descopeClient.Management.User().LogoutSessionsCreatedBetween(context.Background(), nil, &after, "<session type>")

// List the active logout session ranges
logoutRanges, err := descopeClient.Management.User().ListLogoutSessionRanges(context.Background())

// Delete a logout sessions range by its ID. It stops logging out matching sessions it hasn't logged out yet;
// sessions already logged out stay logged out.
err := descopeClient.Management.User().DeleteLogoutSessionRange(context.Background(), logoutRange.ID)

// Get users' authentication history
loginHistoryRes, err := descopeClient.Management.User().History(context.Background(), []string{"<user id 1>", "<user id 2>"})
if err == nil {
    for i := range loginHistoryRes {
        fmt.Println(loginHistoryRes[i].UserID)
        fmt.Println(loginHistoryRes[i].City)
        fmt.Println(loginHistoryRes[i].Country)
        fmt.Println(loginHistoryRes[i].IP)
        fmt.Println(loginHistoryRes[i].LoginTime)
    }
}
```

#### Set or Expire User Password

You can set a new active password for a user, which they can then use to sign in. You can also set a temporary
password that the user will be forced to change on the next login.

```go
// Set a temporary password for the user which they'll need to replace it on next login
err := descopeClient.Management.User().SetTemporaryPassword(context.Background(), "<login-id>", "<some-password>")

// Set an active password for the user which they can use to login
err := descopeClient.Management.User().SetActivePassword(context.Background(), "<login-id>", "<some-password>")
```

For a user that already has a password, you can expire it to require them to change it on the next login.

```go
// Expire the user's active password
err := descopeClient.Management.User().ExpirePassword(context.Background(), "<login-id>")

// Later, if the user is signing in with an expired password, the returned error will be ErrPasswordExpired
authInfo, err := descopeClient.Auth.Password().SignIn(context.Background(), "<login-id>", "<some-password>", w)
if err != nil {
     if errors.Is(err, descope.ErrPasswordExpired) {
        // Handle a case when the error is expired, the user should replace/reset the password
        // Use descopeClient.Auth.Password().ReplaceUserPassword(context.Background(), "<login-id>", "<some-password>", "<new-password>", w)
     }
     // Handle other errors
}
```

### Manage Access Keys

You can create, update, delete or load access keys, as well as search according to filters:

```go
// An access key must have a name and expireTime, other fields are optional.
// Roles should be set directly if no tenants exist, otherwise set
// on a per-tenant basis.
// If userID is supplied, then authorization would be ignored, and access key would be bound to the users authorization
// If customClaims is supplied, then those claims will be present in the JWT returned by calls to ExchangeAccessKey.
// If description is supplied, then the access key will hold a descriptive text.
// If permittedIPs is supplied, then we will only allow using the access key from those IP addresses or CIDR ranges.
res, err := descopeClient.Management.AccessKey().Create(context.Background(), "access-key-1", "key-description", 0, nil, []*descope.AssociatedTenant{
		{TenantID: "tenant-ID1", RoleNames: []string{"role-name1"}},
    	{TenantID: "tenant-ID2"},
    },
	"",
    map[string]any{"k1": "v1"},
	nil, map[string]any{"attributeName": "attributeValue"}, nil)

// Load specific access key
res, err := descopeClient.Management.AccessKey().Load(context.Background(), "access-key-id")

// Search all access keys, optionally according to tenant and/or role filter
accessKeysResp, err := descopeClient.Management.AccessKey().SearchAll(context.Background(), &descope.AccessKeysSearchOptions{TenantIDs: []string{"my-tenant-id"}})
if err == nil {
    for _, accessKey := range accessKeysResp {
        // Do something
    }
}

// Update access key
// If description, roles, tenants, customClaims, permittedIPs, or customAttributes are nil, their existing values will be preserved. If you want to remove them, pass an empty slice or map.
updatedDescription := "Updated description"
res, err := descopeClient.Management.AccessKey().Update(context.Background(), "access-key-id", "updated-name", &updatedDescription, []string{"role"}, nil, map[string]any{"k1": "v1"}, []string{"1.2.3.4"}, map[string]any{"attributeName": "attributeValue"}, nil)

// An access key can be bound to a resource and a selection of the resource's permission scopes.
// Exchanging such a key returns a token whose audience is the resource's URIs, and whose permissions
// are only those granted by the selected scopes (capped by the user's permissions when userID is set).
// A key bound to a resource has no roles.
cleartext, res, err := descopeClient.Management.AccessKey().Create(context.Background(), "access-key-2", "", 0, nil, nil, "", nil, nil, nil,
	&descope.AccessKeyResource{ID: "resource-id", Scopes: []string{"read", "write"}})

// Update the selected scopes of a key bound to a resource, keeping its resource. A nil resource keeps both as they are.
res, err := descopeClient.Management.AccessKey().Update(context.Background(), "access-key-id", "access-key-2", nil, nil, nil, nil, nil, nil,
	&descope.AccessKeyResource{Scopes: []string{"read"}})

// Move a key to another resource (or bind a regular key without roles to one) by setting the resource ID.
// The scopes are required, since they are not carried over from the current resource.
res, err = descopeClient.Management.AccessKey().Update(context.Background(), "access-key-id", "access-key-2", nil, nil, nil, nil, nil, nil,
	&descope.AccessKeyResource{ID: "other-resource-id", Scopes: []string{"read"}})

// Remove the resource explicitly with Remove, turning the key back into a regular key that can have roles.
// This is rejected for a key created with a userID, and does nothing for a key with no resource.
res, err = descopeClient.Management.AccessKey().Update(context.Background(), "access-key-id", "access-key-2", nil, nil, nil, nil, nil, nil,
	&descope.AccessKeyResource{Remove: true})

// Access keys can be deactivated to prevent usage. This can be undone using "activate".
err := descopeClient.Management.AccessKey().Deactivate(context.Background(), "access-key-id")

// Disabled access keys can be activated once again.
err := descopeClient.Management.AccessKey().Activate(context.Background(), "access-key-id")

// Access key deletion cannot be undone. Use carefully.
err := descopeClient.Management.AccessKey().Delete(context.Background(), "access-key-id")

// The deactivate, activate and delete operations also have batch variants that
// accept multiple access key IDs in a single request.
err = descopeClient.Management.AccessKey().DeactivateBatch(context.Background(), []string{"id1", "id2"})
err = descopeClient.Management.AccessKey().ActivateBatch(context.Background(), []string{"id1", "id2"})
err = descopeClient.Management.AccessKey().DeleteBatch(context.Background(), []string{"id1", "id2"})
```

Exchange the access key and provide optional access key login options:

```go
loginOptions := &descope.AccessKeyLoginOptions{
	CustomClaims: map[string]any{"k1": "v1"},
}
ok, token, err := descopeClient.Auth.ExchangeAccessKey(context.Background(), "accessKey", loginOptions)

// For an access key bound to a resource, you can optionally name the resource you want a token for.
// It must exactly match one of the resource's URIs, otherwise the exchange fails.
ok, token, err = descopeClient.Auth.ExchangeAccessKey(context.Background(), "accessKey", &descope.AccessKeyLoginOptions{
	Resource: "https://api.example.com",
})
```

### Manage SCIM Keys

You can create and manage the SCIM access keys of a tenant. A SCIM key is the bearer token an identity provider uses to provision users into the tenant. An empty `ssoID` targets the tenant's default SSO configuration.

```go
// Create a SCIM key. Configure res.Cleartext as the bearer token and res.SCIMURL as the SCIM base URL
// in the identity provider. The cleartext is returned only once, so save it in a secure manner.
// An expireTime of 0 means the key never expires.
res, err := descopeClient.Management.SCIMKey().Create(context.Background(), "tenant-id", "sso-id", "scim-key", "", 0, []string{"1.2.3.4"})

// Rotate the tenant's SCIM keys: create a new key and revoke the old ones, here by deactivating them.
// A nil permittedIPs keeps the old key's IPs, an empty slice clears them, and any other slice replaces them.
// The expiry is not carried over: 0 means the new key never expires.
res, err := descopeClient.Management.SCIMKey().Rotate(context.Background(), "tenant-id", "sso-id", "", "", 0, descope.SCIMKeyRevokeModeDeactivate, nil)

// Update a key's expiry and permitted IPs. A nil value keeps the current one.
// An expireTime of 0 makes the key never expire, and an empty permittedIPs slice clears its IPs.
expireTime := time.Now().AddDate(1, 0, 0).Unix()
key, err := descopeClient.Management.SCIMKey().Update(context.Background(), "tenant-id", "sso-id", "key-id", &expireTime, []string{})

// Load the tenant's SCIM keys. An empty ssoID returns the keys of every SSO configuration.
keys, err := descopeClient.Management.SCIMKey().Load(context.Background(), "tenant-id", "")

// Revoke all the SCIM keys of an SSO configuration. This stops SCIM provisioning for it.
// descope.SCIMKeyRevokeModeDelete deletes the keys permanently, while
// descope.SCIMKeyRevokeModeDeactivate keeps them so they can be activated again.
revokedKeyIDs, err := descopeClient.Management.SCIMKey().Revoke(context.Background(), "tenant-id", "sso-id", descope.SCIMKeyRevokeModeDeactivate)

// Activate deactivated SCIM keys, naming them explicitly.
activatedKeyIDs, err := descopeClient.Management.SCIMKey().Activate(context.Background(), "tenant-id", "sso-id", []string{"key-id"})
```

### Manage SSO Setting

You can manage SSO (SAML or OIDC) settings for a specific tenant.

```go
// Load all tenant SSO settings
// You can pass ssoID in case using multi SSO and you want to load specific SSO configuration
ssoSettings, err := descopeClient.Management.SSO().LoadSettings(context.Background(), "tenant-id")

// You can get all configured SSO settings for a specific tenant ID (for multi SSO usage)
allSSOSettings, err := descopeClient.Management.SSO().LoadAllSettings(context.Background(), "tenant-id");

// Configure tenant SSO by OIDC settings
oidcSettings := &descope.SSOOIDCSettings{}
// You can pass ssoID in case using multi SSO and you want to configure specific SSO configuration
err = descopeClient.Management.SSO().ConfigureOIDCSettings("tenant-id", oidcSettings, "")
// OR
// Load all tenant SSO settings and use them to configure OIDC settings
ssoSettings, err := cc.HC.DescopeClient().Management.SSO().LoadSettings("tenant-id")
ssoSettings.Oidc.Name = "my prOvider"
ssoSettings.Oidc.AuthURL = authorizeEndpoint
...
ssoSettings.Oidc.Scope = []string{"openid", "profile", "email"}
usePkce := true // send a PKCE code challenge to the IdP; leave nil to keep the stored value
ssoSettings.Oidc.UsePkce = &usePkce
err = descopeClient.Management.SSO().ConfigureOIDCSettings("tenant-id", ssoSettings.Oidc, "")

// Configure tenant SSO by SAML settings
tenantID := "tenant-id" // Which tenant this configuration is for
idpURL := "https://idp.com"
entityID := "my-idp-entity-id"
idpCert := "<your-cert-here>"
redirectURL := "https://my-app.com/handle-saml" // Global redirect URL for SSO/SAML
domain := "domain.com" // Users logging in from this domain will be logged in to this tenant
samlSettings := &descope.SSOSAMLSettings{
	IdpURL: idpURL,
	IdpEntityID: entityID,
	IdpCert: idpCert,
	AttributeMapping: &descope.AttributeMapping{Email: "myEmail", ..},
	RoleMappings: []*descope.RoleMapping{{..}},
	DefaultSSORoles: []string{"role1", "role2"},
	FgaMappings: map[string]*descope.FGAGroupMapping{
		"idp-group1": {
			Relations: []*descope.FGAGroupMappingRelation{
				{Resource: "resource1", RelationDefinition: "relation1", Namespace: "namespace1"},
				{Resource: "resource2", RelationDefinition: "relation2", Namespace: "namespace1"},
			},
		},
		"idp-group2": {
			Relations: []*descope.FGAGroupMappingRelation{
				{Resource: "resource3", RelationDefinition: "relation3", Namespace: "namespace3"},
			},
		},
	},
}
// You can pass ssoID in case using multi SSO and you want to configure specific SSO configuration
err = descopeClient.Management.SSO().ConfigureSAMLSettings(context.Background(), tenantID, samlSettings, redirectURL, domain)

// Alternatively, configure using an SSO SAML metadata URL
samlSettings := &descope.SSOSAMLSettingsByMetadata{
	IdpMetadataURL: "https://idp.com/my-idp-metadata",
	AttributeMapping: &descope.AttributeMapping{Email: "myEmail", ..},
	RoleMappings: []*descope.RoleMapping{{..}},
	DefaultSSORoles: []string{"role1", "role2"},
	FgaMappings: map[string]*descope.FGAGroupMapping{
		"group1": {
			Relations: []*descope.FGAGroupMappingRelation{
				{Resource: "resource1", RelationDefinition: "relation1", Namespace: "namespace1"},
			},
		},
	},
}
// You can pass ssoID in case using multi SSO and you want to configure specific SSO configuration
err = descopeClient.Management.SSO().ConfigureSAMLSettingsByMetadata(context.Background(), tenantID, samlSettings, redirectURL, domain)

// DefaultFgaRelations grants FGA relations to every user who logs in through this SSO configuration
// when no FGA group mapping applies. It works the same on the metadata, OIDC and XAA settings. nil keeps
// the stored relations; an empty non-nil slice clears them.
samlSettings.DefaultFgaRelations = []*descope.FGAGroupMappingRelation{
	{Resource: "resource1", RelationDefinition: "viewer", Namespace: "namespace1"},
}

// Descope signs the SAML AuthnRequest it sends to the IdP. A few IdPs reject a signed request because
// their trusted provider entry holds no signing certificate for Descope - set DisableSignRequest on the
// settings (available on both variants above) to send the request unsigned for that configuration only.
samlSettings.DisableSignRequest = true

// A configuration can be classified as authentication only: a login through it verifies the person's
// identity and returns the IdP response, creating no user and issuing no session, so it grants no
// access to your application. AuthenticationOnly is a pointer because the server treats it as optional
// rather than as part of the full replacement - leave it nil and the stored classification is kept, so
// an ordinary settings edit cannot clear it by omission, and pass a pointer to false to clear it.
// The same field is on the OIDC and Cross-App Access settings, and setting it through any one of them
// classifies the whole configuration. Read it back from SSOTenantSettingsResponse.AuthenticationOnly.
authenticationOnly := true
samlSettings.AuthenticationOnly = &authenticationOnly

// JIT provisioning can be turned off per SSO configuration: a login through it then signs in only
// users who already exist (invited, or provisioned through SCIM) and refuses anyone else. It applies to
// the configuration named by the ssoID argument, or to the tenant's default configuration when ssoID is
// empty. Like AuthenticationOnly it is a pointer: nil keeps the stored value and false turns JIT back on.
// The same field is on the OIDC settings. Read it back from SSOTenantSettingsResponse.JITDisabled.
jitDisabled := true
samlSettings.JITDisabled = &jitDisabled

// Some IdPs send an audience in the SAML assertion other than the configuration's SP entity ID and can't
// be changed. List the audience values to accept in its place (available on both variants above): a value
// matches exactly, ignoring surrounding whitespace, and an empty string accepts an empty audience. Up to 20
// values of up to 1000 characters each. nil keeps the stored values, any other slice replaces them, and an
// empty non-nil slice clears them. Read them back from SSOSAMLSettingsResponse.AcceptedAudiences.
samlSettings.AcceptedAudiences = []string{"https://idp.com/audience"}

// SAML single logout can be turned on per SSO configuration: a logout with LogoutOptions.SSOLogout then also logs
// the user out of the IdP (see Logging Out). The IdP's single logout URL is taken from the IdP metadata, or set
// IdpSingleLogoutURL for a configuration set up by hand (HTTP-Redirect binding). Both are pointers like
// AuthenticationOnly: nil keeps the stored value, false turns single logout off and an empty URL clears it.
// In the IdP, set up single logout with the configuration's SpSingleLogoutURL (from LoadSettings) and
// Descope's SP signing certificate.
singleLogoutEnabled := true
idpSingleLogoutURL := "https://idp.com/slo"
samlSettings.SingleLogoutEnabled = &singleLogoutEnabled
samlSettings.IdpSingleLogoutURL = &idpSingleLogoutURL

// You can create new SSO configuration (aka multi SSO)
ssoID := "my-new-additional-sso-id"
displayName := "My additional SSO configuration"
createdSSOSettings, err := descopeClient.Management.SSO().NewSettings(context.Background(), "tenant-id", ssoID, displayName)

// To delete SSO settings, call the following method
// You can pass ssoID in case using multi SSO and you want to delete specific SSO configuration
err := descopeClient.Management.SSO().DeleteSettings(context.Background(), "tenant-id")

// To disable an SSO configuration without deleting it, set its auth type to none. Its settings,
// mappings and domains are kept, so re-enabling it needs no payload.
// You can pass ssoID in case using multi SSO and you want to disable a specific SSO configuration
err := descopeClient.Management.SSO().ConfigureAuthType(context.Background(), "tenant-id", descope.SSOAuthTypeNone, ssoID)
// Enable it again on the protocol it is configured for
err = descopeClient.Management.SSO().ConfigureAuthType(context.Background(), "tenant-id", descope.SSOAuthTypeSaml, ssoID)
```

Note: Certificates should have a similar structure to:

```
-----BEGIN CERTIFICATE-----
Certificate contents
-----END CERTIFICATE-----
```

### Manage Password Setting

You can manage password settings for tenants and projects.

```go
// You can get password settings for the project or for a specific tenant ID.
settings, err := descopeClient.Management.Password().GetSettings(context.Background(), "tenant-id")

// You can configure the project level or tenant level password settings. The update is performed as-is
// in an overriding manner - use carefully.
updatedSettings := &descope.PasswordSettings{
    Enabled:               true,
    MinLength:             8,
    Lowercase:             true,
    Uppercase:             true,
    Number:                true,
    NonAlphanumeric:       true,
    Expiration:            true,
    ExpirationWeeks:       3,
    Reuse:                 true,
    ReuseAmount:           3,
    Lock:                  true,
    LockAttempts:          5,
}
err := descopeClient.Management.Password().ConfigureSettings(context.Background(), "tenant-id", updatedSettings)
```

### Manage Permissions

You can create, update, delete or load permissions:

```go
// You can optionally set a description for a permission.
name := "My Permission"
description := "Optional description to briefly explain what this permission allows."
err := descopeClient.Management.Permission().Create(context.Background(), name, description)

// Update will override all fields as is. Use carefully.
newName := "My Updated Permission"
description = "A revised description",
err := descopeClient.Management.Permission().Update(context.Background(), name, newName, description)

// Permission deletion cannot be undone. Use carefully.
descopeClient.Management.Permission().Delete(context.Background(), newName)

// Bulk create, update or delete permissions in a single request.
err := descopeClient.Management.Permission().CreateBatch(context.Background(), []*descope.Permission{
    {Name: "Permission A", Description: "first"},
    {Name: "Permission B"},
})
err = descopeClient.Management.Permission().UpdateBatch(context.Background(), []*descope.PermissionUpdateRequest{
    {Name: "Permission A", NewName: "Permission A renamed"},
})
err = descopeClient.Management.Permission().DeleteBatch(context.Background(), []string{"Permission A renamed", "Permission B"}, nil)

// Load all permissions
res, err := descopeClient.Management.Permission().LoadAll(context.Background())
if err == nil {
    for _, permission := range res {
        // Do something
    }
}
```

### Manage Roles

You can create, update, delete or load roles:

```go
// You can optionally set a description and associated permission for a roles.
name := "My Role"
description := "Optional description to briefly explain what this role allows."
permissionNames := []string{"My Updated Permission"},
tenantID := "" // set here tenant ID value in order to create a role for a specific tenant
descopeClient.Management.Role().Create(context.Background(), name, description, permissionNames, tenantID)

// Update will override all fields as is. Use carefully.
newName := "My Updated Role"
description = "A revised description",
permissionNames = append(permissionNames, "Another Permission")
descopeClient.Management.Role().Update(context.Background(), name, tenantID, newName, description, permissionNames)

// Role deletion cannot be undone. Use carefully.
descopeClient.Management.Role().Delete(context.Background(), newName, tenantID)

// Bulk create, update or delete roles in a single request.
// CreateBatch and UpdateBatch return the affected roles.
createdRoles, err := descopeClient.Management.Role().CreateBatch(context.Background(), []*descope.Role{
    {Name: "Role A", PermissionNames: permissionNames},
    {Name: "Role B"},
})
updatedRoles, err := descopeClient.Management.Role().UpdateBatch(context.Background(), []*descope.RoleUpdateRequest{
    {Name: "Role A", NewName: "Role A renamed", PermissionNames: permissionNames},
})
err = descopeClient.Management.Role().DeleteBatch(context.Background(), []string{"Role A renamed", "Role B"}, tenantID, nil)

// Load all roles
res, err := descopeClient.Management.Role().LoadAll(context.Background())
if err == nil {
    for _, role := range res {
        // Do something
    }
}

// Search roles
res, err := descopeClient.Management.Role().Search(context.Background(), &descope.RoleSearchOptions{
	TenantIDs: []string{"tenant1", "tenant2"},
	RoleNames: []string{"name1"},
})
if err == nil {
    for _, role := range res {
        // Do something
    }
}
```

### Manage Scope Claim Mappings

You can manage the project-wide mapping of OIDC scopes to JWT claims:

```go
// Set the mapping (replaces any existing mapping). Each claim value may be a
// static string or a {{...}} template resolved at token-generation time.
err := descopeClient.Management.ScopeClaimMapping().Set(context.Background(), []*descope.ScopeClaimMappingEntry{
	{Scope: "email", Claims: map[string]string{"email": "{{user.email}}"}, Description: "email scope"},
	{Scope: "profile", Claims: map[string]string{"name": "{{user.name}}"}},
})

// Get the current mapping
mappings, err := descopeClient.Management.ScopeClaimMapping().Get(context.Background())
if err == nil {
    for _, entry := range mappings {
        // Do something
    }
}

// Delete the mapping
err = descopeClient.Management.ScopeClaimMapping().Delete(context.Background())
```

### Query SSO Groups

You can query SSO groups:

```go
// Load all groups for a given tenant id
res, err := descopeClient.Management.Group().LoadAllGroups(context.Background(), "tenant-id")
if err == nil {
    for _, group := range res {
        // Do something
    }
}

// Load all groups for the given user IDs (can be found in the user's JWT)
res, err := descopeClient.Management.Group().LoadAllGroupsForMembers(context.Background(), "tenant-id", []string{"user-id-1", "user-id-2"}, nil)
if err == nil {
    for _, group := range res {
        // Do something
    }
}

// Load all groups for the given user's loginIDs (used for sign-in)
res, err := descopeClient.Management.Group().LoadAllGroupsForMembers(context.Background(), "tenant-id", nil, []string{"login-id-1", "login-id-2"})
if err == nil {
    for _, group := range res {
        // Do something
    }
}

// Load all group's members by the given group id
res, err := descopeClient.Management.Group().LoadAllGroupMembers(context.Background(), "tenant-id", "group-id")
if err == nil {
    for _, group := range res {
        // Do something with group.members
    }
}
```

These functions also return the custom groups of the tenant (see [Manage Custom Groups](#manage-custom-groups)), which have their `Source` set to `custom`.

### Manage Custom Groups

Custom groups are tenant groups that are managed only through Descope: unlike SSO groups, they are never changed by the identity provider. Every member of a custom group has the roles of the group in the group's tenant, for as long as they are a member.

You can create, update, delete or import custom groups, and change their members and roles:

```go
// Create a custom group in a tenant. Only the name is required, and it must be unique among the custom groups of the tenant.
// The members are given by user IDs and/or login IDs, and must already be members of the tenant.
group, err := descopeClient.Management.Group().Create(context.Background(), "tenant-id", &descope.GroupRequest{
    Name:        "Engineering",
    Description: "Optional description of the group.",
    RoleNames:   []string{"Editor"},
    UserIDs:     []string{"user-id-1"},
    LoginIDs:    []string{"login-id-2"},
    FGARelations: []*descope.FGAGroupMappingRelation{
        {Resource: "doc1", RelationDefinition: "viewer", Namespace: "doc"},
    },
})
if err == nil {
    fmt.Println(group.ID)
}

// Update will override the name, description, roles and FGA relations as is. Use carefully.
// It does not change the members of the group.
group, err = descopeClient.Management.Group().Update(context.Background(), "tenant-id", "group-id", &descope.GroupRequest{
    Name:        "Engineering",
    Description: "A revised description",
    RoleNames:   []string{"Editor", "Viewer"},
})

// Add or remove members, by user IDs and/or login IDs.
// A single call takes up to 1,000 members, so fill a bigger group with several calls.
group, err = descopeClient.Management.Group().AddMembers(context.Background(), "tenant-id", "group-id", []string{"user-id-3"}, []string{"login-id-4"})
group, err = descopeClient.Management.Group().RemoveMembers(context.Background(), "tenant-id", "group-id", []string{"user-id-1"}, nil)

// Add or remove roles, by name
group, err = descopeClient.Management.Group().AddRoles(context.Background(), "tenant-id", "group-id", []string{"Viewer"})
group, err = descopeClient.Management.Group().RemoveRoles(context.Background(), "tenant-id", "group-id", []string{"Editor"})

// Import up to 100 custom groups in a single request.
// A group whose name already exists among the custom groups of its tenant is updated additively
// (roles and members are added, nothing is removed), so running the same import again does not create duplicates.
results, err := descopeClient.Management.Group().ImportGroups(context.Background(), []*descope.GroupImportRequest{
    {TenantID: "tenant-id", Name: "Engineering", RoleNames: []string{"Editor"}, LoginIDs: []string{"login-id-1"}},
    {TenantID: "tenant-id", Name: "Sales", Description: "The sales team"},
})
if err == nil {
    // There is a result for each group, in the same order
    for _, result := range results {
        if result.Failure != "" {
            // This group was not imported. The other groups are not affected
        } else if result.Created {
            // A new group was created with the ID result.GroupID
        }
    }
}

// Group deletion cannot be undone. Use carefully.
err = descopeClient.Management.Group().Delete(context.Background(), "tenant-id", "group-id")
```

These functions work on custom groups only, and return the group without its members. Use `LoadAllGroupMembers` to load them.

### Manage Flows

You can list, import and export flows and screens, or the project theme:

```go
// List all your flows
res, err := descopeClient.Management.Flow().ListFlows(context.Background())
if err == nil {
    fmt.Println(res.Total)
    fmt.Println(res.Flows[0].ID)
}

// Delete flows by ids
err := descopeClient.Management.Flow().DeleteFlows(context.Background(), []string{"flow-1", "flow-2"})

// Export the flow and it's matching screens based on the given id
res, err := descopeClient.Management.Flow().ExportFlow(context.Background(), "sign-up")
if err == nil {
    fmt.Println(res.Flow)
    fmt.Println(res.Screens)
}

// Import the given flow and screens as the given id
res, err := descopeClient.Management.Group().ImportFlow(context.Background(), "sign-up", flow, screens)
if err == nil {
    fmt.Println(res.Flow)
    fmt.Println(res.Screens)
}

// Export the current theme of the project
res, err := descopeClient.Management.Group().ExportTheme(context.Background())
if err == nil {
    fmt.Println(res)
}

// Import the given theme to the project
res, err := descopeClient.Management.Group().ImportTheme(context.Background(), theme)
if err == nil {
    fmt.Println(res)
}
```

### Manage JWTs

You can add custom claims to a valid JWT.

```go
updatedJWT, err := descopeClient.Management.JWT().UpdateJWTWithCustomClaims(context.Background(), "original-jwt", map[string]any{
    "custom-key1": "custom-value1",
    "custom-key2": "custom-value2",
}, 60*9)
if err != nil {
    // handle error
}
```

Generate a JWT for a user, simulating a signin request.
refreshDuration - a custom refresh duration in seconds for the impersonation JWT, 0 will use project configuration

```go
const res, err := updatedJWT, err := descopeClient.Management.JWT().SignIn(context.Background(), "dummy"), 0;
if err != nil {
    // handle error
}
```

Generate a JWT for a user, simulating a signup request.
refreshDuration - a custom refresh duration in seconds for the impersonation JWT, 0 will use project configuration

```go
const res, err := updatedJWT, err := descopeClient.Management.JWT().SignUp(context.Background(), "dummy", 0);
if err != nil {
    // handle error
}
```

Generate a JWT for a user, simulating a signup or in request.
refreshDuration - a custom refresh duration in seconds for the impersonation JWT, 0 will use project configuration

```go
const res, err := updatedJWT, err := descopeClient.Management.JWT().SignUpOrIn(context.Background(), "dummy", 0);
if err != nil {
    // handle error
}
```

### Impersonate

You can impersonate to another user
The impersonator user must have the `impersonation` permission in order for this request to work.
The response would be a refresh JWT of the impersonated user
TenantID would be the tenant to set as DCT claim, in case set
customClaims - would be extra claims that are needed on the JWT
refreshDuration - a custom refresh duration in seconds for the impersonation JWT, 0 will use project configuration

```go
refreshJWT, err := descopeClient.Management.JWT().Impersonate(context.Background(), "impersonator id", "login id", true, map[string]any{"k1":"v1"}, "T1", 0)
if err != nil {
    // handle error
}
```

After impersonation is done, you can call `StopImpersonation`, and get a jwt of the original actor
jwt - impersonation jwt
TenantID would be the tenant to set as DCT claim, in case set
customClaims - would be extra claims that are needed on the JWT
refreshDuration - a custom refresh duration in seconds for the impersonation JWT, 0 will use project configuration

```go
refreshJWT, err := descopeClient.Management.JWT().StopImpersonation(context.Background(), jwt, map[string]any{"k1":"v1"}, "T1", 0)
if err != nil {
    // handle error
}
```

### Embedded links

```go
// Embedded links can be created to directly receive a verifiable token without sending it.
// This token can then be verified using the magic link 'verify' function, either directly or through a flow.
token, err := descopeClient.Management.User().GenerateEmbeddedLink(context.Background(), "desmond@descope.com", map[string]any{"key1":"value1"}, timeout int64)
```

### Audit

You can perform an audit search for either specific values or full-text across the fields. Audit search is limited to the last 30 days.

```go
// Full text search on the last 10 days
res, err := descopeClient.Management.Audit().Search(context.Background(), &descope.AuditSearchOptions{From: time.Now().AddDate(0, 0, -10), Text: "some-text"})
if err == nil {
    fmt.Println(res)
}

// Search successful logins in the last 30 days
res, err := descopeClient.Management.Audit().Search(context.Background(), &descope.AuditSearchOptions{Actions: []string{"LoginSucceed"}})
if err == nil {
    fmt.Println(res)
}
```

You can also create audit event with data

```go
err := descopeClient.Management.Audit().CreateEvent(context.Background(), &descope.AuditCreateOptions{
	Action: "pencil.created",
	Type: "info", // info/warn/error
	ActorID: "UXXX",
	Data: map[string]string{},
	TenantID: "tenant-id",
})
```

### Manage FGA (Fine-grained Authorization)

Descope supports full relation based access control (ReBAC) using a zanzibar like schema and operations.
A schema is comprized of types (entities like documents, folders, orgs, etc.) and each type has relation definitions and permission to define relations to other types.

A simple example for a file system like schema would be:

```yaml
model AuthZ 1.0

type user

type org
  relation member: user
  relation parent: org

type folder
  relation parent: folder
  relation owner: user | org#member
  relation editor: user
  relation viewer: user

  permission can_create: owner | parent.owner
  permission can_edit: editor | can_create
  permission can_view: viewer | can_edit

type doc
  relation parent: folder
  relation owner: user | org#member
  relation editor: user
  relation viewer: user

  permission can_create: owner | parent.owner
  permission can_edit: editor | can_create
  permission can_view: viewer | can_edit
```

Descope SDK allows you to fully manage the schema and relations as well as perform simple (and not so simple) checks regarding the existence of relations.

```go
// Save schema
err := descopeClient.Management.FGA().SaveSchema(context.Background(), schema)

// Create a relation between a resource and user
err := descopeClient.Management.FGA().CreateRelations(context.Background(), []*descope.FGARelation {
    {
		Resource: "some-doc",
		ResourceType: "doc",
		Relation: "owner",
		Target: "u1",
		TargetType: "user"
    },
})

// Check if target has a relevant relation
// The answer should be true because an owner can also view
relations, err := descopeClient.Management.FGA().Check(context.Background(), []*descope.FGARelation{
    {
		Resource: "some-doc",
		ResourceType: "doc",
		Relation: "can_view",
		Target: "u1",
		TargetType: "user"
    }
})

// Supply a context map for CEL condition evaluation (ABAC). The backend may
// also have attributes of its own; this map is merged on top for evaluation.
checks, err := descopeClient.Management.FGA().CheckWithContext(
    context.Background(),
    []*descope.FGARelation{{Resource: "some-doc", ResourceType: "doc", Relation: "can_view", Target: "u1", TargetType: "user"}},
    map[string]any{"ip": "10.0.0.1", "role": "admin"},
)
info := checks[0].Info
if info.Conditional && len(info.MissingContext) > 0 {
    // supply the missing context variables and retry
}
if info.ConditionalErr != "" {
    // CEL evaluation failed; checks[0].Allowed is false
}
```

Response times of repeated FGA `Check` calls, especially in high volume scenarios, can be reduced to sub-millisecond scales by re-directing the calls to a Descope FGA Cache Proxy running in the same backend cluster as your application.
After setting up the proxy server via the Descope provided Docker image, set the `FGACacheURL` config property to be equal to the proxy URL to enable its use in the SDK, as shown in the example below:

```
	descopeClient, err := client.NewWithConfig(&client.Config{
		...
		FGACacheURL:         "https://10.0.0.4", // example FGA Cache Proxy URL, running inside the same backend cluster
		...
	})
```

If you are implementing SSO mappings with FGA, you can use the following functions to retrieve the mappable schema and search for specific resources:

```go
// Load the mappable schema for a specific tenant, used for SSO FGA mappings.
// This schema describes which resource types and relations can be mapped from IDP groups. Note not all the possible
// resources are returned in this call since the list is capped. Use `SearchMappableResources` to find more resources.
options := &descope.FGAMappableResourcesOptions{ResourcesLimit: 100} // optional limit for resources
mappableSchema, err := descopeClient.Management.FGA().LoadMappableSchema(context.Background(), "my-tenant-id", options)

// Search for specific resources that can be mapped for FGA SSO mappings based on the provided queries.
resourcesQueries := []*descope.FGAMappableResourcesQuery{
	{Type: "folder", Queries: []string{"f-"}},
	{Type: "doc", Queries: []string{"doc1", "doc2"}},
}
options := &descope.FGAMappableResourcesOptions{ResourcesLimit: 50} // optional limit for resources
mappableResources, err := descopeClient.Management.FGA().SearchMappableResources(context.Background(), "my-tenant-id", resourcesQueries, options)
```

### Manage Project

You can update a project's name, as well as clone the current project to create a new one:

```go
// Update project name
descopeClient.Management.Project().UpdateName(context.Background(), "project-name")

// Set project tags (free text)
descopeClient.Management.Project().UpdateTags(context.Background(), []string{"marketing", "health"})

// Clone the current project to a new one
// Note that this action is supported only with a pro license or above.
res, err := descopeClient.Management.Project().Clone(context.Background(), "new-project-name", "")
if err == nil {
	fmt.Println(cloneRes)
}

// Delete the current project. Kindly note that following calls on the `descopeClient` are
// most likely to fail because the current project has been deleted
err := descopeClient.Management.Project().Delete(context.Background())
```

With using a company management key you can get a list of all the projects in the company:

```go
projects, err := descopeClient.Management.Project().ListProjects(context.Background())
for _, p := range projects {
	fmt.Println(p.Name)
}
```

You can rotate, add, revoke and list the project's signing keys:

```go
// Rotate the signing key; a nil request defaults to RS256
key, err := descopeClient.Management.Project().RotateSignKey(context.Background(), &descope.RotateSignKeyRequest{Algorithm: "RS384", RevokeExisting: false})

// Create an additional signing key (RS384, ES384, ES256 or ML-DSA-44)
extra, err := descopeClient.Management.Project().CreateAdditionalSignKey(context.Background(), "ES256")

// List the unrevoked signing keys, newest first
keys, err := descopeClient.Management.Project().ListSignKeys(context.Background())
for _, k := range keys {
	fmt.Println(k.KeyID, k.Algorithm, k.Revocable)
}

// Revoke a signing key
err = descopeClient.Management.Project().RevokeSignKey(context.Background(), extra.KeyID)
```

You can manage your project's settings and configurations by exporting a snapshot.

```go
// Exports the current state of the project
exportRes, err := descopeClient.Management.Project().ExportSnapshot(context.Background(), nil)
if err != nil {
	// unexpected failure
}
files := exportRes.Files
```

You can also import previously exported snapshots into the same project or a different one.

```go
// Validate that an exported snapshot can be imported into the current project
validateReq := &descope.ValidateSnapshotRequest{Files: files}
validateRes, err := descopeClient.Management.Project().ValidateSnapshot(context.Background(), validateReq)
if err != nil {
	// unexpected failure
}
if !res.Ok {
	// validation failed, check Failures and MissingSecrets to fix this
}

// Get additional secrets if validation said we were missing any
inputSecrets := ...

// Import the previously exported snapshot into the current project
importReq := &descope.ImportSnapshotRequest{Files: files, InputSecrets: inputSecrets}
err := descopeClient.Management.Project().ImportSnapshot(context.Background(), importReq)
if err != nil {
	// handle import failure
}
```

Large snapshots can be imported asynchronously, polling until the import completes or fails.
The final status can be read only once, and only one import runs per project at a time.

```go
started, err := descopeClient.Management.Project().ImportSnapshotAsync(context.Background(), importReq)
if err != nil {
	// handle failure to start the import, e.g. another import is already running
}
for {
	process, err := descopeClient.Management.Project().GetImportSnapshotProcess(context.Background(), started.ImportID)
	if err != nil {
		// handle failure to get the import status
		break
	}
	if process.Status == descope.ImportSnapshotStatusCompleted {
		break
	}
	if process.Status == descope.ImportSnapshotStatusFailed {
		// check process.Error and the Failures of each step in process.Steps, then retry with the full snapshot
		break
	}
	time.Sleep(5 * time.Second)
}
```

### Manage SSO Applications

You can create, update, delete or load sso applications:

```go
// Create OIDC SSO application
req := &descope.OIDCApplicationRequest{Name: "My OIDC App", Enabled: true, LoginPageURL: "http://dummy.com"}
appID, err = descopeClient.Management.SSOApplication().CreateOIDCApplication(context.Background(), req)
// A logout at the app's end-session endpoint only ends the user's sessions. Set LogoutPropagation to
// "allApps" to also log the user out of their other applications. Set NotifyOnForceLogout to send the
// app's BackChannelLogoutURL a logout token when the user is force logged out.

//Create SAML SSO application
req := &descope.SAMLApplicationRequest{
	ID:               samlAppID,
	Name:             "samlApp",
	Enabled:          true,
	LoginPageURL:     "http://dummy.com",
	EntityID:         "eId11",
	AcsURL:           "http://dummy.com/acs",
	Certificate:      "cert",
	AttributeMapping: []descope.SAMLIDPAttributeMappingInfo{{Name: "attrName1", Type: "attrType1", Value: "attrValue1"}},
	GroupsMapping: []descope.SAMLIDPGroupsMappingInfo{
		{
			Name:       "grpName1",
			Type:       "grpType1",
			FilterType: "grpFilterType1",
			Value:      "grpValue1",
			Roles:      []descope.SAMLIDPRoleGroupMappingInfo{{ID: "rl1", Name: "rlName1"}},
		},
	},
	LogoutRedirectURL: "http://dummy.com/logout",
	// Optional SAML Single Logout (SLO): the service provider can log the user out with a signed
	// LogoutRequest, and it is sent one when a logout reaches the user's applications. Also see
	// SPSingleLogoutBinding ("redirect", "post" or "soap"), SingleLogoutPropagation ("none" or "allApps") and
	// SingleLogoutScope ("session" or "allSessions"). NotifyOnForceLogout also sends it a LogoutRequest
	// when the user is force logged out, which requires the "soap" binding.
	SingleLogoutEnabled: true,
	SPSingleLogoutURL:   "https://dummy.com/slo",
}
appID, err = descopeClient.Management.SSOApplication().CreateSAMLApplication(context.Background(), req)

// Create WS-Fed SSO application
req := &descope.WSFedApplicationRequest{
	ID:               wsFedAppID,
	Name:             "wsFedApp",
	Enabled:          true,
	LoginPageURL:     "http://dummy.com",
	Realm:            "realm",
	ReplyURL:         "http://dummy.com/reply",
	AttributeMapping: []descope.SAMLIDPAttributeMappingInfo{{Name: "attrName1", Type: "attrType1", Value: "attrValue1"}},
	GroupsMapping: []descope.SAMLIDPGroupsMappingInfo{
		{
			Name:       "grpName1",
			Type:       "grpType1",
			FilterType: "grpFilterType1",
			Value:      "grpValue1",
			Roles:      []descope.SAMLIDPRoleGroupMappingInfo{{ID: "rl1", Name: "rlName1"}},
		},
	},
	LogoutRedirectURL: "http://dummy.com/logout",
}
appID, err = descopeClient.Management.SSOApplication().CreateWSFedApplication(context.Background(), req)

// Update OIDC SSO application
// Update will override all fields as is. Use carefully.
err = tc.DescopeClient().Management.SSOApplication().UpdateOIDCApplication(context.TODO(),
	&descope.OIDCApplicationRequest{ID: oidcAppID, Name: "oidcNewAppName"
})

// Update SAML SSO application
// Update will override all fields as is. Use carefully.
req = &descope.SAMLApplicationRequest{
	ID: samlAppID, Name: "samlNewAppName",
	Enabled:      false,
	LoginPageURL: "http://dummyyyy.com",
	EntityID:     "eId22",
	AcsURL:       "http://dummy.com/acs",
	Certificate:  "cert",
}
err = tc.DescopeClient().Management.SSOApplication().UpdateSAMLApplication(context.Background(), req)

// Update WS-Fed SSO application
// Update will override all fields as is. Use carefully.
req = &descope.WSFedApplicationRequest{
	ID: wsFedAppID, Name: "wsFedNewAppName",
	Enabled:      false,
	LoginPageURL: "http://dummyyyy.com",
	Realm:        "realm",
	ReplyURL:     "http://dummy.com/reply",
}
err = tc.DescopeClient().Management.SSOApplication().UpdateWSFedApplication(context.Background(), req)

// Load SSO application by id
app, err = tc.DescopeClient().Management.SSOApplication().Load(context.Background(), "appId")

// Load all SSO applications
apps, err = tc.DescopeClient().Management.SSOApplication().LoadAll(context.Background())

// SSO application deletion cannot be undone. Use carefully.
descopeClient.DescopeClient().Management.SSOApplication().Delete(context.Background(), "appId")
```

### Manage Third Party Applications

You can create, update, delete or load third party applications, and create, search or delete consents related to any third party application:

```go
// Create third party application
req := &descope.ThirdPartyApplicationRequest{
	Name: "My OIDC App",
	Logo: "data:image/jpeg;base64...",
	LoginPageURL: "http://dummy.com",
	PermissionsScopes: []*descope.ThirdPartyApplicationScope{
		{Name: "read", Description: "Read all", Values: []string{"Support"}},
	},
	ScopeClaimMapping: []*descope.ThirdPartyApplicationScopeClaimMapping{
		{Scope: "base", Description: "Basic attribute requirements", Claims: map[string]string{"email": "{{user.email}}", "phone_number": "{{user.phone}}"}},
	},
}
appID, secret, err = descopeClient.Management.ThirdPartyApplication().CreateApplication(context.Background(), req)

// Update a third party application by id
// Update will override all fields as is. Use carefully.
err = tc.DescopeClient().Management.ThirdPartyApplication().UpdateApplication(context.TODO(), &descope.ThirdPartyApplicationRequest{ID: "my-id", Name: "my new name"})

// Patch a third party application by id
// Only the fields that are set are sent. Anything left nil keeps its current value.
newName := "my new name"
err = tc.DescopeClient().Management.ThirdPartyApplication().PatchApplication(context.TODO(), &descope.PatchThirdPartyApplicationRequest{ID: "my-id", Name: &newName})

// Override the project's token lifetimes for a single application (also accepted on create and update).
// Patching SessionSettings replaces the application's session settings as a whole.
err = tc.DescopeClient().Management.ThirdPartyApplication().PatchApplication(context.TODO(), &descope.PatchThirdPartyApplicationRequest{
	ID: "my-id",
	SessionSettings: &descope.ThirdPartyApplicationSessionSettings{
		Enabled:                    true,
		SessionTokenExpiration:     10,
		SessionTokenExpirationUnit: "minutes",
		RefreshTokenExpiration:     7,
		RefreshTokenExpirationUnit: "days",
	},
})

// Load third party application by id
app, err = tc.DescopeClient().Management.ThirdPartyApplication().LoadApplication(context.Background(), "appId")

// Load all third party applications with options for pagination
apps, total, err = tc.DescopeClient().Management.ThirdPartyApplication().LoadAllApplications(context.Background(), &descope.ThirdPartyApplicationSearchOptions{
    Page: 0,
    Limit: 100
})

// Mark an application as an Agentic Identity Hub client and set its owner (a user ID or login ID);
// the application's CreatedBy becomes that user's display name
agentic := true
owner := "owner@example.com"
err = tc.DescopeClient().Management.ThirdPartyApplication().PatchApplication(context.TODO(), &descope.PatchThirdPartyApplicationRequest{ID: "my-id", Agentic: &agentic, CreatedBy: &owner})

// Load the Agentic Identity Hub clients owned by a user, by the display name shown in CreatedBy
apps, total, err = tc.DescopeClient().Management.ThirdPartyApplication().LoadAllApplications(context.Background(), &descope.ThirdPartyApplicationSearchOptions{
    CreatedBy: "Ada Lovelace",
    Agentic:   &agentic,
})

// Delete a third party application.
// Deletion cannot be undone. Use carefully.
err = descopeClient.DescopeClient().Management.ThirdPartyApplication().DeleteApplication(context.Background(), "appId")

// Multiple third party applications can be deleted in a single request.
err = descopeClient.DescopeClient().Management.ThirdPartyApplication().DeleteApplicationBatch(context.Background(), []string{"appId1", "appId2"})

// Search third party applications consents by pages using a filter options, such as application id, user id, etc.
consents, total, err = descopeClient.DescopeClient().Management.ThirdPartyApplication().SearchConsents(context.Background(), &descope.ThirdPartyApplicationConsentSearchOptions{
	AppID: "appId"
})

// Create a user consent for a third party application, e.g. to migrate consents a user already granted in another system
// so they are not asked to consent again. AppID and UserID are required. The scopes must be defined by the application and
// include its mandatory scopes. They are merged into the user's existing consent for the same application and tenant.
// TenantID and ExpireTime (seconds since epoch, 0 means never expires) are optional.
// Consents of agentic applications cannot be created.
consent, err = descopeClient.DescopeClient().Management.ThirdPartyApplication().CreateConsent(context.Background(), &descope.ThirdPartyApplicationConsentCreateRequest{
	AppID:  "appId",
	UserID: "my-user",
	Scopes: []string{"read", "write"},
})

// Delete third party applications consents by filter options, such as application id, consent ids or user ids.
err = descopeClient.DescopeClient().Management.ThirdPartyApplication().DeleteConsents(context.Background(),  &descope.ThirdPartyApplicationConsentDeleteOptions{
	UserIDs: string{"my-user"}
})

```

### Manage Cross-App Access (XAA / ID-JAG)

Cross-App Access (XAA), built on the OAuth identity-assertion authorization grant (ID-JAG), lets a tenant trust one or more external OIDC issuers so that a token minted by a trusted issuer can be exchanged for a Descope token (the RFC 7523 `jwt-bearer` grant). XAA trust is configured **per SSO configuration** of a tenant, alongside the tenant's SAML/OIDC settings, through the SSO management API. Each SSO configuration is addressed by its `ssoID` (leave it empty for the tenant's default SSO configuration). Read the effective trust config back through the same SSO management API (`LoadXAASettings` / `LoadAllXAASettings`).

Configure the trusted issuers together with the config-level shared group/role mapping. Each issuer supports just-in-time (JIT) provisioning with the same attribute mapping as the SSO login JIT:

```go
err := descopeClient.Management.SSO().ConfigureXAASettings(context.Background(), "my-tenant-id", &descope.SSOXAASettings{
	Enabled: true,
	Settings: &descope.XAAJWTBearerSettings{
		Issuers: map[string]*descope.XAAIssuerSettings{
			// The map key is the trusted issuer URL.
			"https://issuer.example.com": {
				JWKsURI:             "https://issuer.example.com/.well-known/jwks.json",
				SignAlgorithm:       "RS256",
				UserInfoURI:         "https://issuer.example.com/userinfo",
				ExternalIDFieldName: "sub", // assertion claim used as the login id
				JITDisabled:         false, // JIT provisioning on: create/update the user from the assertion
				AttributeMapping: &descope.AttributeMapping{
					Email: "email",
					Name:  "name",
					Group: "groups", // assertion claim that carries the user's groups
				},
			},
		},
	},
	// Config-level shared group/role mapping (shared across SAML / OIDC / SCIM / XAA for this ssoID).
	RoleMappings: []*descope.RoleMapping{
		{Groups: []string{"admins"}, Role: "Tenant Admin"},
	},
	DefaultSSORoles: []string{"Member"},
}, "" /* ssoID, empty = default */)

// Load the XAA settings for a single SSO configuration.
xaa, err := descopeClient.Management.SSO().LoadXAASettings(context.Background(), "my-tenant-id", "" /* ssoID */)

// Load the XAA settings for every SSO configuration of the tenant.
allXAA, err := descopeClient.Management.SSO().LoadAllXAASettings(context.Background(), "my-tenant-id")

// Delete the XAA settings of a single SSO configuration (removes its trusted issuers from the tenant).
err = descopeClient.Management.SSO().DeleteXAASettings(context.Background(), "my-tenant-id", "" /* ssoID */)
```

> Group-to-role mapping is **not** configured per issuer. Role mapping (`RoleMappings`), default SSO roles (`DefaultSSORoles`), and FGA/group grants (`FgaMappings`) passed to `ConfigureXAASettings` are the config-level shared mapping: the same mapping is shared across SAML / OIDC / SCIM / XAA for that `ssoID`. Each issuer only maps the assertion's groups claim (via `AttributeMapping.Group`); how those group names resolve to roles is defined once, per SSO configuration. On load, this shared mapping is returned as `GroupsMapping` (role references by id and name), mirroring the SAML settings load shape.

### Manage Outbound Applications

You can create, update, delete, or load outbound applications:

```go
// Create an outbound application
app, err := descopeClient.Management.OutboundApplication().CreateApplication(context.Background(), &descope.OutboundApp{
    Name: "My Outbound App",
    Description: "Description",
    // ... other fields ...
})

// Update an outbound application
// Leave secret as nil, to not update it
app, err = descopeClient.Management.OutboundApplication().UpdateApplication(context.Background(), &descope.OutboundApp{
    ID: "app-id",
    Name: "Updated Name",
    // ... other fields ...
}, &secret)

// Delete an outbound application
err := descopeClient.Management.OutboundApplication().DeleteApplication(context.Background(), "app-id")

// Load an outbound application by id
app, err := descopeClient.Management.OutboundApplication().LoadApplication(context.Background(), "app-id")

// Load all outbound applications
apps, err := descopeClient.Management.OutboundApplication().LoadAllApplications(context.Background())
```

You can fetch tokens for a user or a tenant, by scopes or the latest one:

```go
// Fetch a user token with specific scopes
token, err := descopeClient.Management.OutboundApplication().FetchUserToken(context.Background(), &descope.FetchOutboundAppUserTokenRequest{
    AppID:  "app-id",
    UserID: "user-id",
    Scopes: []string{"read", "write"},
})

// Fetch the latest user token (ignores scopes)
token, err = descopeClient.Management.OutboundApplication().FetchLatestUserToken(context.Background(), &descope.FetchOutboundAppUserTokenRequest{
    AppID:  "app-id",
    UserID: "user-id",
})

// Fetch a tenant token with specific scopes / the latest tenant token
token, err = descopeClient.Management.OutboundApplication().FetchTenantToken(context.Background(), &descope.FetchOutboundAppTenantTokenRequest{
    AppID:    "app-id",
    TenantID: "tenant-id",
    Scopes:   []string{"read"},
})
token, err = descopeClient.Management.OutboundApplication().FetchLatestTenantToken(context.Background(), &descope.FetchOutboundAppTenantTokenRequest{
    AppID:    "app-id",
    TenantID: "tenant-id",
})

// List the IDs of the outbound apps a user currently holds a valid token for
appIDs, err := descopeClient.Management.OutboundApplication().ListAppsWithUserToken(context.Background(), "user-id", "" /* optional tenantId */)
```

For apikey-type outbound apps you can store a static API key, and for oauth-type apps you can
migrate (upload) existing tokens without requiring the user to re-run the OAuth flow:

```go
// Store a static API key for a user / tenant on an apikey-type app
err := descopeClient.Management.OutboundApplication().UploadUserAPIKey(context.Background(), &descope.UploadOutboundAppUserAPIKeyRequest{
    AppID:  "app-id",
    UserID: "user-id",
    APIKey: "the-users-api-key",
})
err = descopeClient.Management.OutboundApplication().UploadTenantAPIKey(context.Background(), &descope.UploadOutboundAppTenantAPIKeyRequest{
    AppID:    "app-id",
    TenantID: "tenant-id",
    APIKey:   "the-tenants-api-key",
})

// Upload (migrate) an existing OAuth token for a user / tenant
err = descopeClient.Management.OutboundApplication().UploadUserToken(context.Background(), &descope.UploadOutboundAppUserTokenRequest{
    OutboundAppUserTokenToUpload: descope.OutboundAppUserTokenToUpload{
        AppID:        "app-id",
        UserID:       "user-id",
        RefreshToken: "the-refresh-token",
        Scopes:       []string{"read", "write"},
    },
})

// Batch upload (all-or-nothing): inspect res.Failures to see which items were rejected
res, err := descopeClient.Management.OutboundApplication().BatchUploadUserTokens(context.Background(), []*descope.OutboundAppUserTokenToUpload{
    {AppID: "app-id", UserID: "user-1", AccessToken: "token-1"},
    {AppID: "app-id", UserID: "user-2", AccessToken: "token-2"},
})
```

### Manage Lists

You can create, update, delete, or load lists, as well as perform IP-specific operations:

```go
// Create a new list
listReq := &descope.ListRequest{
    Name:        "Blocked IPs",
    Description: "List of blocked IP addresses",
    Type:        descope.ListTypeIPs, // Can be ListTypeTexts, ListTypeIPs, or ListTypeJSON
    Data:        []string{"192.168.1.1", "10.0.0.1"},
}
list, err := descopeClient.Management.List().Create(context.Background(), listReq)

// Create a JSON list
jsonListReq := &descope.ListRequest{
    Name:        "Config Data",
    Description: "Configuration settings",
    Type:        descope.ListTypeJSON,
    Data:        map[string]any{"key": "value", "setting": 123},
}
list, err := descopeClient.Management.List().Create(context.Background(), jsonListReq)

// Update an existing list
// Update will override all fields as is. Use carefully.
updateReq := &descope.ListRequest{
    Name:        "Updated Blocked IPs",
    Description: "Updated description",
    Type:        descope.ListTypeIPs,
    Data:        []string{"192.168.1.1", "10.0.0.1", "172.16.0.1"},
}
list, err := descopeClient.Management.List().Update(context.Background(), "list-id", updateReq)

// Delete a list
// List deletion cannot be undone. Use carefully.
err := descopeClient.Management.List().Delete(context.Background(), "list-id")

// Load a list by ID
list, err := descopeClient.Management.List().Load(context.Background(), "list-id")

// Load a list by name
list, err := descopeClient.Management.List().LoadByName(context.Background(), "Blocked IPs")

// Load all lists in the project
lists, err := descopeClient.Management.List().LoadAll(context.Background())
if err == nil {
    for _, list := range lists {
        // Do something
    }
}

// Import multiple lists
listsToImport := []*descope.List{
    {
        ID:          "list-1",
        Name:        "List 1",
        Type:        descope.ListTypeIPs,
        Data:        []string{"192.168.1.1"},
    },
    {
        ID:          "list-2",
        Name:        "List 2",
        Type:        descope.ListTypeTexts,
        Data:        []string{"item1", "item2"},
    },
}
err := descopeClient.Management.List().Import(context.Background(), listsToImport)

// Add IP addresses to an IP list
// The list must be of type "ips". Duplicates are automatically ignored.
err := descopeClient.Management.List().AddIPs(context.Background(), "list-id", []string{"203.0.113.1", "198.51.100.1"})

// Remove IP addresses from an IP list
// The list must be of type "ips". Non-existent IPs are silently ignored.
err := descopeClient.Management.List().RemoveIPs(context.Background(), "list-id", []string{"192.168.1.1"})

// Check if an IP exists in an IP list
// The list must be of type "ips".
exists, err := descopeClient.Management.List().CheckIP(context.Background(), "list-id", "192.168.1.1")
if err == nil && exists {
    // IP is in the list
}

// Add text items to a text list
// The list must be of type "texts". Duplicates are automatically ignored.
err := descopeClient.Management.List().AddTexts(context.Background(), "list-id", []string{"item1", "item2"})

// Remove text items from a text list
// The list must be of type "texts". Non-existent texts are silently ignored.
err := descopeClient.Management.List().RemoveTexts(context.Background(), "list-id", []string{"item1"})

// Check if a text exists in a text list
// The list must be of type "texts".
exists, err := descopeClient.Management.List().CheckText(context.Background(), "list-id", "item1")
if err == nil && exists {
    // Text is in the list
}

// Check if multiple texts exist in a text list (up to 100 per call)
// The list must be of type "texts".
// When matchAll is false, returns true if any of the texts is in the list.
// When matchAll is true, returns true only if all of the texts are in the list.
exists, err := descopeClient.Management.List().CheckTexts(context.Background(), "list-id", []string{"item1", "item2"}, false)
if err == nil && exists {
    // At least one of the texts is in the list
}

// Clear all data from a list
// The list metadata (name, description, type) is preserved.
err := descopeClient.Management.List().Clear(context.Background(), "list-id")
```

### Manage Management Keys

You can create, update, delete, get, or search management keys:

```go
// Create a new management key.
// The name is required, other fields are optional.
// expiresIn is the expiration time in seconds (0 for no expiration).
// permittedIPs is an optional list of IP addresses or CIDR ranges allowed to use this key.
// reBac specifies the role-based access control configuration for the key.
reBac := &descope.MgmtKeyReBac{
    CompanyRoles: []string{"company-full-access"},
    ProjectRoles: []*descope.MgmtKeyProjectRole{
        {
            ProjectIDs: []string{"project-id-1", "project-id-2"},
            Roles:      []string{"project-admin"},
        },
    },
    TagRoles: []*descope.MgmtKeyTagRole{
        {
            Tags:  []string{"production"},
            Roles: []string{"read-only"},
        },
    },
}
key, cleartext, err := descopeClient.Management.ManagementKey().Create(
    context.Background(),
    "My Management Key",
    "Optional description",
    0, // expires in seconds (0 = no expiration)
    []string{"10.0.0.1", "192.168.1.0/24"}, // optional permitted IPs
    reBac,
)
// Save the cleartext token securely — it will not be returned again!

// Get a management key by ID
key, err := descopeClient.Management.ManagementKey().Get(context.Background(), "key-id")

// Search all management keys
keys, err := descopeClient.Management.ManagementKey().Search(context.Background(), nil)
if err == nil {
    for _, key := range keys {
        // Do something
    }
}

// Update an existing management key.
// IMPORTANT: All parameters except reBac will override existing values. Use carefully.
// reBac is optional: pass nil to keep the key's current roles, or pass a value to
// replace them. Changing the roles does not rotate the key's secret.
updatedKey, err := descopeClient.Management.ManagementKey().Update(
    context.Background(),
    "key-id",
    "Updated Key Name",
    "Updated description",
    []string{"10.0.0.2"},
    descope.MgmtKeyActive, // MgmtKeyActive or MgmtKeyInactive
    &descope.MgmtKeyReBac{
        ProjectRoles: []*descope.MgmtKeyProjectRole{
            {
                ProjectIDs: []string{"project-id-1"},
                Roles:      []string{"read-only"},
            },
        },
    }, // or nil to keep the current roles
)

// Delete management keys by IDs.
// IMPORTANT: This action is irreversible. Use carefully.
total, err := descopeClient.Management.ManagementKey().Delete(context.Background(), []string{"key-id-1", "key-id-2"})
```

### Manage Descopers

You can create, update, delete, get, or list descopers (users who have access to the Descope console):

```go
// Create one or more descopers. Each descoper must have a LoginID.
// Optionally set attributes (DisplayName, Email, Phone) and RBAC configuration.
// Set SendInvite to true to send an invitation email.
descopersToCreate := []*descope.DescoperCreate{
    {
        LoginID: "user@example.com",
        Attributes: &descope.DescoperAttributes{
            DisplayName: "John Doe",
            Email:       "user@example.com",
            Phone:       "+1234567890",
        },
        SendInvite: true,
        ReBac: &descope.DescoperRBAC{
            // Set exactly one of: IsCompanyAdmin, Projects, or Tags
            Projects: []*descope.DescoperProjectRole{
                {
                    ProjectIDs: []string{"project-id-1"},
                    Role:       descope.DescoperRoleAdmin, // Admin | Developer | Support | Auditor
                },
            },
        },
    },
}
descopers, total, err := descopeClient.Management.Descoper().Create(context.Background(), descopersToCreate)

// Get a specific descoper by ID
descoper, err := descopeClient.Management.Descoper().Get(context.Background(), "descoper-id")

// Update a descoper's attributes and/or RBAC configuration
// Note: all fields that are set will override existing values
updatedDescoper, err := descopeClient.Management.Descoper().Update(
    context.Background(),
    "descoper-id",
    &descope.DescoperAttributes{DisplayName: "Updated Name"},
    &descope.DescoperRBAC{IsCompanyAdmin: true},
)

// List all descopers
descopers, total, err := descopeClient.Management.Descoper().List(context.Background(), nil)
if err == nil {
    for _, descoper := range descopers {
        // Do something
    }
}

// Delete a descoper. Descoper deletion cannot be undone. Use carefully.
err := descopeClient.Management.Descoper().Delete(context.Background(), "descoper-id")
```

### Manage Engines

You can create, update, delete, load, and rotate the secret of engines:

```go
// Create a new engine. The returned engine includes its generated ID and secret.
// The secret is ONLY returned on Create (and RotateSecret) — store it securely,
// as it cannot be retrieved again afterwards.
engine, err := descopeClient.Management.Engine().Create(context.Background(), "my-engine")
if err == nil {
    fmt.Println("engine id:", engine.ID)
    fmt.Println("engine secret (store securely!):", engine.Secret)
}

// Update an existing engine's name. The returned engine does not include the secret.
engine, err = descopeClient.Management.Engine().Update(context.Background(), "engine-id", "renamed-engine")

// Load an engine by ID. The returned engine's secret is always empty.
engine, err = descopeClient.Management.Engine().Load(context.Background(), "engine-id")

// Load all engines for the project. The returned engines' secrets are always empty.
engines, err := descopeClient.Management.Engine().LoadAll(context.Background())
if err == nil {
    for _, e := range engines {
        // Do something
    }
}

// Rotate an engine's secret. The previous secret is immediately invalidated and the
// new secret is returned in cleartext — store it securely, as it cannot be retrieved again.
newSecret, err := descopeClient.Management.Engine().RotateSecret(context.Background(), "engine-id")

// Delete an engine by ID.
err = descopeClient.Management.Engine().Delete(context.Background(), "engine-id")
```

### Manage JWT Templates

You can create, update, delete, load, list and validate JWT templates, as well as
apply Descope's read-only library templates:

```go
// Create a new JWT template. The returned template includes its generated ID.
tmpl, err := descopeClient.Management.JWTTemplate().Create(context.Background(), &descope.JWTTemplate{
    Name:     "my-template",
    Template: map[string]any{"customClaim": "{{user.email}}"},
})

// Update an existing template (identified by its ID). All fields are overridden.
tmpl, err = descopeClient.Management.JWTTemplate().Update(context.Background(), &descope.JWTTemplate{
    ID:   "template-id",
    Name: "renamed-template",
})

// Load a template by ID, or list all templates in the project.
tmpl, err = descopeClient.Management.JWTTemplate().Load(context.Background(), "template-id")
templates, err := descopeClient.Management.JWTTemplate().List(context.Background())

// Validate a template by ID and/or an inline template before saving.
result, err := descopeClient.Management.JWTTemplate().Validate(context.Background(), "template-id", nil)
if err == nil && !result.Valid {
    for _, issue := range result.Issues {
        fmt.Println(issue.Field, issue.Code, issue.Message)
    }
}

// Browse the read-only starter templates shipped by Descope and apply one as a new template.
entries, err := descopeClient.Management.JWTTemplate().ListLibrary(context.Background())
entry, err := descopeClient.Management.JWTTemplate().LoadLibraryEntry(context.Background(), "library-entry-id")
tmpl, err = descopeClient.Management.JWTTemplate().ApplyFromLibrary(context.Background(), &descope.ApplyJWTTemplateFromLibraryRequest{
    LibraryEntryID: "library-entry-id",
    NameOverride:   "my-template-from-library",
})

// Delete a template by ID.
err = descopeClient.Management.JWTTemplate().Delete(context.Background(), "template-id")
```

### Manage Families

Families group a set of users, for example a guardian and their dependents. You can manage the
project's family settings, families, dependents (users with no login credentials of their own),
family memberships and the related custom attribute definitions:

```go
// Load and update the project's family account settings. Only the non-nil fields are updated.
settings, err := descopeClient.Management.Family().GetSettings(context.Background())
enabled := true
settings, err = descopeClient.Management.Family().ConfigureSettings(context.Background(), &descope.FamilySettingsRequest{Enabled: &enabled})

// Custom attributes defined on the family entity itself
attrs, err := descopeClient.Management.Family().CreateCustomAttributes(context.Background(), []*descope.CustomAttribute{
    {Name: "plan", Type: 1, DisplayName: "Plan"},
})
attrs, err = descopeClient.Management.Family().GetCustomAttributes(context.Background())
attrs, err = descopeClient.Management.Family().DeleteCustomAttributes(context.Background(), []string{"plan"})

// Family-scoped user custom attributes: user attributes whose values are held per family membership
attrs, err = descopeClient.Management.User().CreateFamilyScopedCustomAttributes(context.Background(), []*descope.CustomAttribute{
    {Name: "nickname", Type: 1, DisplayName: "Nickname"},
})
attrs, err = descopeClient.Management.User().GetFamilyScopedCustomAttributes(context.Background())
attrs, err = descopeClient.Management.User().DeleteFamilyScopedCustomAttributes(context.Background(), []string{"nickname"})

// Create a family. The family ID is generated automatically, or use CreateWithID to set your own.
family, err := descopeClient.Management.Family().Create(context.Background(), &descope.FamilyRequest{
    Name:             "My Family",
    CustomAttributes: map[string]any{"plan": "free"},
})
family, err = descopeClient.Management.Family().CreateWithID(context.Background(), "my-family-id", &descope.FamilyRequest{Name: "Other Family"})

// Update a family. Only the non-nil fields are updated. CustomAttributes replaces all of the
// family's custom attributes, it is not merged.
name := "My Renamed Family"
family, err = descopeClient.Management.Family().Update(context.Background(), family.ID, &descope.UpdateFamilyRequest{
    Name:             &name,
    CustomAttributes: map[string]any{"plan": "premium"},
})

// Search families. Passing nil returns all families.
families, err := descopeClient.Management.Family().SearchAll(context.Background(), &descope.FamilySearchOptions{
    IDs:              []string{family.ID},
    CustomAttributes: map[string]any{"plan": "premium"},
})

// Create a user straight into a family with a family role and family-scoped attribute values...
userReq := &descope.UserRequest{}
userReq.Email = "guardian@example.com"
userReq.FamilyAssociations = []*descope.AssociatedFamily{
    {FamilyID: family.ID, Roles: []string{"Family Admin"}, FamilyScopedAttributes: map[string]any{"nickname": "Mom"}},
}
user, err := descopeClient.Management.User().Create(context.Background(), "guardian@example.com", userReq)

// ...or add an existing user to families. This merges: omitting Roles or FamilyScopedAttributes on
// a family the user already belongs to leaves them unchanged.
user, err = descopeClient.Management.User().AddFamilies(context.Background(), "guardian@example.com", []*descope.AssociatedFamily{
    {FamilyID: family.ID, FamilyScopedAttributes: map[string]any{"nickname": "Mommy"}},
})
for _, userFamily := range user.UserFamilies {
    // userFamily.FamilyID, userFamily.Roles, userFamily.Permissions, userFamily.FamilyScopedAttributes
}

// Remove a user from families
user, err = descopeClient.Management.User().RemoveFamilies(context.Background(), "guardian@example.com", []string{family.ID})

// Create a dependent in a family. When LoginID is empty it is derived from the name.
// Email and phone are never used as the login ID, since a dependent may share them with a guardian.
dependent, err := descopeClient.Management.Family().CreateDependent(context.Background(), family.ID, &descope.FamilyDependentRequest{
    User:                   descope.User{Name: "Kid"},
    FamilyScopedAttributes: map[string]any{"nickname": "Kiddo"},
})

// Search users by family, optionally only dependents
isDependent := true
users, total, err := descopeClient.Management.User().SearchAll(context.Background(), &descope.UserSearchOptions{
    FamilyIDs: []string{family.ID},
    Dependent: &isDependent,
})

// Impersonate a dependent. The impersonator must be a member of the dependent's family and hold the
// "Family Impersonate Dependents" permission there. The last argument optionally scopes the
// impersonated session to the dependent's family.
jwt, err := descopeClient.Management.Family().ImpersonateDependent(context.Background(), "guardian@example.com", dependent.LoginIDs[0], family.ID)

// Stop impersonating and get a JWT for the acting user's own session
jwt, err = descopeClient.Management.Family().StopImpersonation(context.Background(), jwt, nil, 0)

// Dependent and family deletion cannot be undone. Use carefully.
err = descopeClient.Management.Family().DeleteDependent(context.Background(), dependent.UserID)
err = descopeClient.Management.Family().Delete(context.Background(), family.ID)
```

A complete runnable walkthrough is available in the [families example](https://github.com/descope/go-sdk/blob/main/examples/families).

## Code Examples

You can find various usage examples in the [examples folder](https://github.com/descope/go-sdk/blob/main/examples).

### Setup

To run the examples, set your `Project ID` by setting the `DESCOPE_PROJECT_ID` env var or directly
in the sample code.
Find your Project ID in the [Descope console](https://app.descope.com/settings/project).

```bash
export DESCOPE_PROJECT_ID=<ProjectID>
```

### Run an example

1. Run this command in your project to build the examples.

    ```bash
    make build
    ```

2. Run a specific example

    ```bash
    # Gin web app
    make run-gin-example

       # Gorilla Mux web app
       make run-example
    ```

### Using Visual Studio Code

To run Run and Debug using Visual Studio Code "Run Example: Gorilla Mux Web App" or "Run Example: Gin Web App"

The examples run on TLS at the following URL: [https://localhost:8085](https://localhost:8085).

## Unit Testing and Data Mocks

Simplify your unit testing by using our mocks package for testing your app without the need of going out to Descope services. By that, you can simply mock responses and errors and have assertion for the incoming data of each SDK method. You can find all mocks [here](https://github.com/descope/go-sdk/blob/main/descope/tests/mocks).

Mock usage examples:

- [Authentication](https://github.com/descope/go-sdk/blob/main/descope/tests/mocks/auth/authenticationmock_test.go)
- [Management](https://github.com/descope/go-sdk/blob/main/descope/tests/mocks/mgmt/managementmock_test.go)

In the following snippet we mocked the Descope Authentication and Management SDKs, and have assertions to check the actual inputs passed to the SDK:

```go
updateJWTWithCustomClaimsCalled := false
validateSessionResponse := "test1"
updateJWTWithCustomClaimsResponse := "test2"
api := DescopeClient{
    Auth: &mocksauth.MockAuthentication{
        MockSession: mocksauth.MockSession{
            ValidateSessionResponseSuccess: false,
            ValidateSessionResponse:        &descope.Token{JWT: validateSessionResponse},
            ValidateSessionError:           descope.ErrPublicKey,
        },
    },
    Management: &mocksmgmt.MockManagement{
        MockJWT: &mocksmgmt.MockJWT{
            UpdateJWTWithCustomClaimsResponse: updateJWTWithCustomClaimsResponse,
            UpdateJWTWithCustomClaimsAssert: func(jwt string, customClaims map[string]any) {
                updateJWTWithCustomClaimsCalled = true
                assert.EqualValues(t, "some jwt", jwt)
            },
        },
    },
}
ok, info, err := api.Auth.ValidateAndRefreshSessionWithRequest(nil, nil)
assert.False(t, ok)
assert.NotEmpty(t, info)
assert.EqualValues(t, validateSessionResponse, info.JWT)
assert.ErrorIs(t, err, descope.ErrPublicKey)

res, err := api.Management.JWT().UpdateJWTWithCustomClaims("some jwt", nil)
require.NoError(t, err)
assert.True(t, updateJWTWithCustomClaimsCalled)
assert.EqualValues(t, updateJWTWithCustomClaimsResponse, res)
```

### Utils for your end to end (e2e) tests and integration tests

To ease your e2e tests, we exposed dedicated management methods,
that way, you don't need to use 3rd party messaging services in order to receive sign-in/up Email, SMS, Voice call or WhatsApp, and avoid the need of parsing the code and token from them.

```go
// User for test can be created, this user will be able to generate code/link without
// the need of 3rd party messaging services.
// Test user must have a loginID, other fields are optional.
// Roles should be set directly if no tenants exist, otherwise set
// on a per-tenant basis.
user, err := descopeClient.Management.User().CreateTestUser(context.Background(), "desmond@descope.com", "desmond@descope.com", "", "Desmond Copeland", nil, []*descope.AssociatedTenant{
    {TenantID: "tenant-ID1", RoleNames: []string{"role-name1"}},
    {TenantID: "tenant-ID2"},
})

// Search all test users, optionally according to tenant and/or role filter
// Results can be paginated using the limit and page parameters
usersResp, total, err := descopeClient.Management.User().SearchAllTestUsers(context.Background(), &descope.UserSearchOptions{TenantIDs: []string{"my-tenant-id"}})
if err == nil {
    for _, user := range usersResp {
        // Do something
    }
}

// Now test user got created, and this user will be available until you delete it,
// you can use any management operation for test user CRUD.
// You can also delete all test users.
err = descopeClient.Management.User().DeleteAllTestUsers(context.Background())

// OTP code can be generated for test user, for example:
code, err := descopeClient.Management.User().GenerateOTPForTestUser(context.Background(), descope.MethodEmail, "desmond@descope.com", nil)
// Now you can verify the code is valid (using descopeClient.Auth.OTP().VerifyCode for example)

// Same as OTP, magic link can be generated for test user, for example:
link, err := descopeClient.Management.User().GenerateMagicLinkForTestUser(context.Background(), descope.MethodEmail, "desmond@descope.com", "", nil)
// Now you can verify the link is valid (using descopeClient.Auth.MagicLink().Verify for example)

// Enchanted link can be generated for test user, for example:
link, pendingRef, err := descopeClient.Management.User().GenerateEnchantedLinkForTestUser(context.Background(), "desmond@descope.com", "", nil)
// Now you can verify the link is valid (using descopeClient.Auth.EnchantedLink().Verify for example)
// *descope.LoginOptions can be provided to provide custom claims to the generated jwt.

// Note 1: The generate code/link methods, work only for test users, will not work for regular users.
// Note 2: In case of testing sign-in / sign-up methods with test users, need to make sure to generate the code prior calling the sign-in / sign-up methods (such as: descopeClient.Auth.MagicLink().SignUpOrIn)

```

# API Rate Limits

Handle API rate limits by comparing the error to the ErrRateLimitExceeded error, which includes the Info map with the key "RateLimitExceededRetryAfter." This key indicates how many seconds until the next valid API call can take place.

```go
err := descopeClient.Auth.MagicLink().SignUpOrIn(context.Background(), descope.MethodEmail, "desmond@descope.com", "http://myapp.com/verify-magic-link", nil)
if err != nil {
    if errors.Is(err, descope.ErrRateLimitExceeded) {
        if rateLimitErr, ok := err.(*descope.Error); ok {
            if retryAfterSeconds, ok := rateLimitErr.Info[descope.ErrorInfoKeys.RateLimitExceededRetryAfter].(int); ok {
                // This variable indicates how many seconds until the next valid API call can take place.
            }
        }
    }
     // handle other error cases
}
```

## Learn More

To learn more please see the [Descope Documentation and API reference page](https://docs.descope.com/).

## Contact Us

If you need help you can email [Descope Support](mailto:support@descope.com)

## License

The Descope SDK for Go is licensed for use under the terms and conditions of the [MIT license Agreement](https://github.com/descope/go-sdk/blob/main/LICENSE).
