package api

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"runtime/debug"
	"strings"
	"testing"
	"time"

	"github.com/descope/go-sdk/descope"
	"github.com/descope/go-sdk/descope/internal/utils"
	"github.com/descope/go-sdk/descope/tests/mocks"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func parseAuthorizationHeader(r *http.Request) (projectID, jwt, accessKey string) {
	reqToken := r.Header.Get(AuthorizationHeaderName)
	if splitToken := strings.Split(reqToken, BearerAuthorizationPrefix); len(splitToken) == 2 {
		bearer := splitToken[1]
		bearers := strings.Split(bearer, ":")
		projectID = bearers[0]
		if len(bearers) == 2 {
			if strings.Contains(bearers[1], ".") {
				jwt = bearers[1]
			} else {
				accessKey = bearers[1]
			}
		}
		if len(bearers) > 2 {
			jwt = bearers[1]
			accessKey = bearers[2]
		}
	}
	return
}

func TestClient(t *testing.T) {
	c := NewClient(ClientParams{})
	assert.NotNil(t, c.httpClient)
	assert.NotNil(t, c.headers)
}

func TestRequestWithDescopeHeaders(t *testing.T) {
	projectID := "test"
	c := NewClient(ClientParams{ProjectID: projectID, DefaultClient: mocks.NewTestClient(func(r *http.Request) (*http.Response, error) {
		assert.Nil(t, r.Body)
		assert.EqualValues(t, "golang", r.Header.Get("X-Descope-Sdk-Name"))
		assert.True(t, strings.HasPrefix(r.Header.Get("X-Descope-Sdk-Go-Version"), "go"))
		assert.Equal(t, projectID, r.Header.Get("x-descope-project-id"))
		// cannot test sdk-version since build info does not work in tests
		return &http.Response{StatusCode: http.StatusOK}, nil
	})})

	_, err := c.DoPostRequest(context.Background(), "path", nil, nil, "")
	require.NoError(t, err)
}

func TestSDKInfoFromBuildInfo(t *testing.T) {
	const sdkPath = "github.com/descope/go-sdk"
	tests := []struct {
		name    string
		build   *debug.BuildInfo
		version string
		sha     string
	}{
		{name: "no build info"},
		{name: "unrelated modules", build: &debug.BuildInfo{Deps: []*debug.Module{
			{Path: sdkPath + "/descope", Version: "v0.1.0", Sum: "wrong"},
			{Path: sdkPath + "-fork", Version: "v0.2.0", Sum: "wrong"},
		}}},
		{name: "dependency", build: &debug.BuildInfo{Deps: []*debug.Module{
			{Path: sdkPath + "/descope", Version: "v0.1.0"},
			{Path: sdkPath, Version: "v1.40.1", Sum: "h1:original"},
		}}, version: "v1.40.1", sha: "h1:original"},
		{name: "replaced dependency", build: &debug.BuildInfo{Deps: []*debug.Module{
			{Path: sdkPath, Version: "v1.40.1", Sum: "h1:original", Replace: &debug.Module{
				Path: sdkPath, Version: "v1.40.2", Sum: "h1:replacement",
			}},
		}}, version: "v1.40.2", sha: "h1:replacement"},
		{name: "local replacement", build: &debug.BuildInfo{Deps: []*debug.Module{
			{Path: sdkPath, Version: "v1.40.1", Sum: "h1:original", Replace: &debug.Module{Path: "../go-sdk"}},
		}}, version: "v1.40.1", sha: "h1:original"},
		{name: "partial replacement", build: &debug.BuildInfo{Deps: []*debug.Module{
			{Path: sdkPath, Version: "v1.40.1", Sum: "h1:original", Replace: &debug.Module{Version: "v1.40.2"}},
		}}, version: "v1.40.2", sha: "h1:original"},
		{name: "main module", build: &debug.BuildInfo{Main: debug.Module{Path: sdkPath, Version: "v1.40.1", Sum: "h1:main"}}, version: "v1.40.1", sha: "h1:main"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			info := sdkInfoFromBuildInfo(tt.build)
			assert.Equal(t, "golang", info.name)
			assert.NotEmpty(t, info.goVersion)
			assert.Equal(t, tt.version, info.version)
			assert.Equal(t, tt.sha, info.sha)
		})
	}
}

func TestSDKInfoHeaders(t *testing.T) {
	info := sdkInfoFromBuildInfo(&debug.BuildInfo{Deps: []*debug.Module{
		{Path: "github.com/descope/go-sdk", Version: "v1.40.1", Sum: "h1:original"},
	}})
	c := NewClient(ClientParams{DefaultClient: mocks.NewTestClient(func(r *http.Request) (*http.Response, error) {
		assert.Equal(t, "v1.40.1", r.Header.Get("x-descope-sdk-version"))
		assert.Equal(t, "h1:original", r.Header.Get("x-descope-sdk-sha"))
		return &http.Response{StatusCode: http.StatusOK}, nil
	})})
	c.sdkInfo = info

	_, err := c.DoGetRequest(context.Background(), "path", nil, "")
	require.NoError(t, err)
}

func TestGetRequest(t *testing.T) {
	projectID := "test"
	expectedResponse := "hey"
	c := NewClient(ClientParams{ProjectID: projectID, DefaultClient: mocks.NewTestClient(func(r *http.Request) (*http.Response, error) {
		assert.Nil(t, r.Body)
		assert.EqualValues(t, "/path", r.URL.Path)
		assert.EqualValues(t, "test=1", r.URL.RawQuery)
		actualProject, _, _ := parseAuthorizationHeader(r)
		assert.EqualValues(t, projectID, actualProject)
		return &http.Response{Body: io.NopCloser(strings.NewReader(expectedResponse)), StatusCode: http.StatusOK}, nil
	})})
	res, err := c.DoGetRequest(context.Background(), "path", &HTTPRequest{QueryParams: map[string]string{"test": "1"}}, "")
	require.NoError(t, err)
	assert.EqualValues(t, expectedResponse, res.BodyStr)
}

func TestPutRequest(t *testing.T) {
	type dummy struct {
		Test string
	}

	expectedOutput := &dummy{Test: "test"}
	expectedHeaders := map[string]string{"header1": "value1"}
	projectID := "test"
	accesskey := "accessKey"
	outputBytes, err := utils.Marshal(expectedOutput)
	require.NoError(t, err)
	c := NewClient(ClientParams{ProjectID: projectID, ManagementKey: accesskey, DefaultClient: mocks.NewTestClient(func(r *http.Request) (*http.Response, error) {
		assert.NotNil(t, r.Body)
		actualProject, _, actualAccessKey := parseAuthorizationHeader(r)
		assert.EqualValues(t, http.MethodPut, r.Method)
		assert.EqualValues(t, projectID, actualProject)
		assert.EqualValues(t, accesskey, actualAccessKey)
		assert.EqualValues(t, expectedHeaders["header1"], r.Header.Get("header1"))
		return &http.Response{Body: io.NopCloser(bytes.NewReader(outputBytes)), StatusCode: http.StatusOK}, nil
	})})

	actualOutput := &dummy{}
	res, err := c.DoPutRequest(context.Background(), "path", strings.NewReader("test"), &HTTPRequest{ResBodyObj: actualOutput, Headers: expectedHeaders}, "")
	require.NoError(t, err)
	assert.EqualValues(t, string(outputBytes), res.BodyStr)
	assert.EqualValues(t, expectedOutput, actualOutput)
}

func TestPostRequest(t *testing.T) {
	type dummy struct {
		Test string
	}

	expectedOutput := &dummy{Test: "test"}
	expectedHeaders := map[string]string{"header1": "value1"}
	projectID := "test"
	accesskey := "accessKey"
	jwtStr := "eyJhbGciOiJFUzM4NCIsImtpZCI6IjI4eVRTeDZRMGNpSzU4QWRDU3ZLZkNKcEJJTiIsInR5cCI6IkpXVCJ9.eyJleHAiOi01Njk3NzcxNjg2LCJpc3MiOiIyOHlUU3g2UTBjaUs1OEFkQ1N2S2ZDSnBCSU4iLCJzdWIiOiIyOHlldzQ3NTVLdElSNnhmMk1rV2lITDRYSnEifQ.fm5h2AlyOzUCVMIezSQf8wddE6xhcfqnSAzpG4SoOy6HK387T8hxcpbmCc7qbFOQfaPDdhVhqS7JkX7wessaTznbiK_xiDac6CkENgzrl_V8eMXEHt1HcyCW1s6IQd5D"
	outputBytes, err := utils.Marshal(expectedOutput)
	require.NoError(t, err)
	c := NewClient(ClientParams{ProjectID: projectID, ManagementKey: accesskey, DefaultClient: mocks.NewTestClient(func(r *http.Request) (*http.Response, error) {
		assert.NotNil(t, r.Body)
		actualProject, actualJwt, actualAccessKey := parseAuthorizationHeader(r)
		assert.EqualValues(t, http.MethodPost, r.Method)
		assert.EqualValues(t, projectID, actualProject)
		assert.EqualValues(t, accesskey, actualAccessKey)
		assert.EqualValues(t, jwtStr, actualJwt)
		assert.EqualValues(t, expectedHeaders["header1"], r.Header.Get("header1"))
		return &http.Response{Body: io.NopCloser(bytes.NewReader(outputBytes)), StatusCode: http.StatusOK}, nil
	})})

	actualOutput := &dummy{}
	res, err := c.DoPostRequest(context.Background(), "path", strings.NewReader("test"), &HTTPRequest{ResBodyObj: actualOutput, Headers: expectedHeaders}, RawCredential(jwtStr))
	require.NoError(t, err)
	assert.EqualValues(t, string(outputBytes), res.BodyStr)
	assert.EqualValues(t, expectedOutput, actualOutput)
}

func TestPostCustomHeaders(t *testing.T) {
	projectID := "test"
	headers := map[string]string{"test": "a", "test2": "b"}
	c := NewClient(ClientParams{ProjectID: projectID, CustomDefaultHeaders: headers, ExternalRequestID: func(_ context.Context) string {
		return "test-me"
	}, DefaultClient: mocks.NewTestClient(func(r *http.Request) (*http.Response, error) {
		assert.Nil(t, r.Body)
		for k, v := range headers {
			assert.EqualValues(t, v, r.Header.Get(k))
		}
		assert.EqualValues(t, "test-me", r.Header.Get("x-external-rid"))
		return &http.Response{StatusCode: http.StatusOK}, nil
	})})

	_, err := c.DoPostRequest(context.Background(), "path", nil, nil, "")
	require.NoError(t, err)
}

func TestPostCustomCookies(t *testing.T) {
	projectID := "test"
	expectedCookie := &http.Cookie{Name: "test", Value: "value"}
	c := NewClient(ClientParams{ProjectID: projectID, DefaultClient: mocks.NewTestClient(func(r *http.Request) (*http.Response, error) {
		assert.Nil(t, r.Body)
		assert.NotEmpty(t, r.Header.Get("Cookie"))
		assert.Contains(t, r.Header.Get("Cookie"), expectedCookie.Value)
		return &http.Response{StatusCode: http.StatusOK}, nil
	})})

	_, err := c.DoPostRequest(context.Background(), "path", nil, &HTTPRequest{Cookies: []*http.Cookie{expectedCookie}}, "")
	require.NoError(t, err)
}

func TestPostCustomURL(t *testing.T) {
	projectID := "test"
	body := "aaaa"
	c := NewClient(ClientParams{ProjectID: projectID, DefaultClient: mocks.NewTestClient(func(r *http.Request) (*http.Response, error) {
		assert.EqualValues(t, "overriden.com", r.URL.Hostname())
		assert.EqualValues(t, "/path", r.URL.Path)
		assert.EqualValues(t, "test=1", r.URL.RawQuery)
		b, err := io.ReadAll(r.Body)
		require.NoError(t, err)
		assert.EqualValues(t, body, string(b))
		return &http.Response{StatusCode: http.StatusOK}, nil
	})})

	req, err := http.NewRequest(http.MethodPost, "hello.com/path?test=1", bytes.NewBufferString(body))
	require.NoError(t, err)
	res, err := c.DoPostRequest(context.Background(), "path", nil, &HTTPRequest{Request: req, BaseURL: "https://overriden.com"}, "")
	require.NoError(t, err)
	assert.EqualValues(t, http.StatusOK, res.Res.StatusCode)
}

func TestPostCustomBaseURL(t *testing.T) {
	projectID := "test"
	url := "http://test.com"
	c := NewClient(ClientParams{ProjectID: projectID, DefaultClient: mocks.NewTestClient(func(r *http.Request) (*http.Response, error) {
		assert.EqualValues(t, fmt.Sprintf("%s/path", url), r.URL.String())
		return &http.Response{StatusCode: http.StatusOK}, nil
	})})

	res, err := c.DoPostRequest(context.Background(), "path", nil, &HTTPRequest{BaseURL: url}, "")
	require.NoError(t, err)
	assert.EqualValues(t, http.StatusOK, res.Res.StatusCode)
}

func TestPostUnauthorized(t *testing.T) {
	projectID := "test"
	c := NewClient(ClientParams{ProjectID: projectID, DefaultClient: mocks.NewTestClient(func(r *http.Request) (*http.Response, error) {
		assert.Nil(t, r.Body)
		return &http.Response{StatusCode: http.StatusUnauthorized}, nil
	})})

	_, err := c.DoPostRequest(context.Background(), "path", nil, nil, "")
	require.Error(t, err)
	assert.ErrorIs(t, err, descope.ErrInvalidResponse)
	assert.True(t, descope.IsUnauthorizedError(err))
}

func TestPostRateLimitExceeded(t *testing.T) {
	c := NewClient(ClientParams{ProjectID: "test", DefaultClient: mocks.NewTestClient(func(_ *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusTooManyRequests, Body: io.NopCloser(strings.NewReader(`{"errorCode":"E130429"}`))}, nil
	})})

	_, err := c.DoPostRequest(context.Background(), "path", nil, nil, "")
	require.ErrorIs(t, err, descope.ErrRateLimitExceeded)
	require.Nil(t, err.(*descope.Error).Info[descope.ErrorInfoKeys.RateLimitExceededRetryAfter])

	c = NewClient(ClientParams{ProjectID: "test", DefaultClient: mocks.NewTestClient(func(_ *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusTooManyRequests, Header: http.Header{"Retry-After": []string{"10"}}, Body: io.NopCloser(strings.NewReader(`{"errorCode":"E130429"}`))}, nil
	})})

	_, err = c.DoPostRequest(context.Background(), "path", nil, nil, "")
	require.ErrorIs(t, err, descope.ErrRateLimitExceeded)
	require.Equal(t, 10, err.(*descope.Error).Info[descope.ErrorInfoKeys.RateLimitExceededRetryAfter])
}

func TestPostDescopeError(t *testing.T) {
	projectID := "test"
	code := "this is an error"
	c := NewClient(ClientParams{ProjectID: projectID, DefaultClient: mocks.NewTestClient(func(r *http.Request) (*http.Response, error) {
		assert.Nil(t, r.Body)
		return &http.Response{StatusCode: http.StatusBadRequest, Body: io.NopCloser(strings.NewReader(fmt.Sprintf(`{ "errorCode": "%s" }`, code)))}, nil
	})})

	_, err := c.DoPostRequest(context.Background(), "path", nil, nil, "")
	require.Error(t, err)
	assert.EqualValues(t, code, err.(*descope.Error).Code)
}

func TestPostError(t *testing.T) {
	projectID := "test"
	expectedErr := "error here"
	c := NewClient(ClientParams{ProjectID: projectID, DefaultClient: mocks.NewTestClient(func(r *http.Request) (*http.Response, error) {
		assert.Nil(t, r.Body)
		return nil, fmt.Errorf("%s", expectedErr)
	})})

	_, err := c.DoPostRequest(context.Background(), "path", nil, nil, "")
	require.Error(t, err)
	assert.Contains(t, err.Error(), expectedErr)
}

func TestPostUnknownError(t *testing.T) {
	projectID := "test"
	code := "this is an error"
	c := NewClient(ClientParams{ProjectID: projectID, DefaultClient: mocks.NewTestClient(func(r *http.Request) (*http.Response, error) {
		assert.Nil(t, r.Body)
		return &http.Response{StatusCode: http.StatusBadRequest, Body: io.NopCloser(strings.NewReader(code))}, nil
	})})

	_, err := c.DoPostRequest(context.Background(), "path", nil, nil, "")
	require.Error(t, err)
	assert.ErrorIs(t, err, descope.ErrInvalidResponse)
}

func TestPostNotFoundError(t *testing.T) {
	projectID := "test"
	c := NewClient(ClientParams{ProjectID: projectID, DefaultClient: mocks.NewTestClient(func(r *http.Request) (*http.Response, error) {
		assert.Nil(t, r.Body)
		return &http.Response{StatusCode: http.StatusNotFound, Request: r}, nil
	})})

	_, err := c.DoPostRequest(context.Background(), "path", nil, nil, "")
	require.Error(t, err)
	assert.ErrorIs(t, err, descope.ErrInvalidResponse)
	assert.True(t, descope.IsNotFoundError(err))
}

func TestDoRequestDefault(t *testing.T) {
	projectID := "test"
	c := NewClient(ClientParams{ProjectID: projectID, DefaultClient: mocks.NewTestClient(func(r *http.Request) (*http.Response, error) {
		assert.Nil(t, r.Body)
		assert.True(t, strings.HasPrefix(r.URL.String(), defaultURL), "BaseURL should be defaultURL")
		assertValidUUIDHeader(t, r)
		return &http.Response{StatusCode: http.StatusOK}, nil
	})})

	_, err := c.DoRequest(context.Background(), http.MethodGet, "path", nil, nil, "")
	require.NoError(t, err)
}

func assertValidUUIDHeader(t *testing.T, r *http.Request) {
	assert.Equal(t, InstanceUUID(), r.Header.Get("x-descope-sdk-uuid"))
	_, err := uuid.Parse(r.Header.Get("x-descope-sdk-uuid"))
	require.NoError(t, err, "uuid header should be a valid uuid")
}

func TestRoutesSignInOTP(t *testing.T) {
	r := Routes.SignInOTP()
	assert.EqualValues(t, "/v1/auth/otp/signin", r)
}

func TestSkipVerifyValue(t *testing.T) {
	require.True(t, CertificateVerifyNever.SkipVerifyValue("foo"))
	require.False(t, CertificateVerifyAlways.SkipVerifyValue("foo"))
	require.False(t, CertificateVerifyAutomatic.SkipVerifyValue("https://.com"))
	require.False(t, CertificateVerifyAutomatic.SkipVerifyValue("https://example.com"))
	require.False(t, CertificateVerifyAutomatic.SkipVerifyValue("http://example.com"))
	require.False(t, CertificateVerifyAutomatic.SkipVerifyValue(defaultURL))
	require.False(t, CertificateVerifyAutomatic.SkipVerifyValue(defaultURL+"/v1/auth"))
	require.False(t, CertificateVerifyAutomatic.SkipVerifyValue(defaultAPIPrefix+"."+"use1"+defaultDomainName+"/v1/auth"))
	require.False(t, CertificateVerifyAutomatic.SkipVerifyValue(" http://example.com"))
	require.True(t, CertificateVerifyAutomatic.SkipVerifyValue("https://localhost"))
	require.True(t, CertificateVerifyAutomatic.SkipVerifyValue("https://apache/foo"))
	require.True(t, CertificateVerifyAutomatic.SkipVerifyValue("https://127.0.0.1"))
	require.True(t, CertificateVerifyAutomatic.SkipVerifyValue("https://example.com:8443"))
	require.True(t, CertificateVerifyAutomatic.SkipVerifyValue(""))
}

func TestNewClientTransportDefaults(t *testing.T) {
	tests := []struct {
		name             string
		conf             ClientParams
		skipVerifyWanted bool
	}{
		{"no base url", ClientParams{ProjectID: "P2aAc4T2V93bddihGEx2Ryhc8e5Z"}, false},
		{"no base url regional", ClientParams{ProjectID: "Puse1aAc4T2V93bddihGEx2Ryhc8e5Z"}, false},
		{"no base url no project id", ClientParams{}, false},
		{"explicit default base url", ClientParams{BaseURL: defaultURL}, false},
		{"explicit local base url", ClientParams{BaseURL: "https://localhost:8443"}, true},
		{"verify never", ClientParams{CertificateVerify: CertificateVerifyNever}, true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			c := NewClient(test.conf)
			httpClient, ok := c.httpClient.(*http.Client)
			require.True(t, ok)
			transport, ok := httpClient.Transport.(*http.Transport)
			require.True(t, ok)
			require.Equal(t, test.skipVerifyWanted, transport.TLSClientConfig.InsecureSkipVerify)
		})
	}
}

func TestBaseURLForProjectID(t *testing.T) {
	useURL := fmt.Sprintf("%s.use1.%s", defaultAPIPrefix, defaultDomainName)
	assert.EqualValues(t, defaultURL, baseURLForProjectID("P2aAc4T2V93bddihGEx2Ryhc8e5Z"))
	assert.EqualValues(t, defaultURL, baseURLForProjectID(""))
	assert.EqualValues(t, defaultURL, baseURLForProjectID("Puse"))
	assert.EqualValues(t, defaultURL, baseURLForProjectID("Puse1ar"))
	assert.EqualValues(t, useURL, baseURLForProjectID("Puse12aAc4T2V93bddihGEx2Ryhc8e5Zfoobar"))
	assert.EqualValues(t, useURL, baseURLForProjectID("Puse12aAc4T2V93bddihGEx2Ryhc8e5Z"))
}

// License Header Tests

func TestFetchLicense_Success(t *testing.T) {
	projectID := "test-project"
	expectedLicenseType := "tier4"

	c := NewClient(ClientParams{
		ProjectID:     projectID,
		ManagementKey: "test-key",
		DefaultClient: mocks.NewTestClient(func(r *http.Request) (*http.Response, error) {
			// Verify the request is to the correct endpoint
			assert.Contains(t, r.URL.Path, "mgmt/license")
			assert.EqualValues(t, http.MethodGet, r.Method)

			// Return a successful response with license type
			responseBody := fmt.Sprintf(`{"rateLimitTier": "%s"}`, expectedLicenseType)
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader(responseBody)),
			}, nil
		}),
	})

	rateLimitTier, err := c.FetchLicense(context.Background())
	require.NoError(t, err)
	assert.EqualValues(t, expectedLicenseType, rateLimitTier)
	assert.Empty(t, c.fgaLicenseType)
}

func TestFetchLicense_FGALicenseType(t *testing.T) {
	c := NewClient(ClientParams{
		ProjectID:     "test-project",
		ManagementKey: "test-key",
		DefaultClient: mocks.NewTestClient(func(_ *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader(`{"rateLimitTier": "tier4", "fgaLicenseType": "fga-enterprise"}`)),
			}, nil
		}),
	})

	rateLimitTier, err := c.FetchLicense(context.Background())
	require.NoError(t, err)
	assert.EqualValues(t, "tier4", rateLimitTier)
	assert.EqualValues(t, "fga-enterprise", c.fgaLicenseType)
}

func TestFetchLicense_APIError(t *testing.T) {
	projectID := "test-project"

	c := NewClient(ClientParams{
		ProjectID:     projectID,
		ManagementKey: "test-key",
		DefaultClient: mocks.NewTestClient(func(_ *http.Request) (*http.Response, error) {
			// Return an error response
			return &http.Response{
				StatusCode: http.StatusInternalServerError,
				Body:       io.NopCloser(strings.NewReader(`{"errorCode": "E999999", "errorDescription": "Internal error"}`)),
			}, nil
		}),
	})

	rateLimitTier, err := c.FetchLicense(context.Background())
	require.Error(t, err)
	assert.Empty(t, rateLimitTier)
}

func TestFetchLicense_NetworkError(t *testing.T) {
	projectID := "test-project"
	expectedErr := fmt.Errorf("network error")

	c := NewClient(ClientParams{
		ProjectID:     projectID,
		ManagementKey: "test-key",
		DefaultClient: mocks.NewTestClient(func(_ *http.Request) (*http.Response, error) {
			return nil, expectedErr
		}),
	})

	rateLimitTier, err := c.FetchLicense(context.Background())
	require.Error(t, err)
	assert.Empty(t, rateLimitTier)
	assert.Contains(t, err.Error(), "network error")
}

func TestSetRateLimitTier(t *testing.T) {
	projectID := "test-project"
	c := NewClient(ClientParams{ProjectID: projectID})

	// Initially, rateLimitTier should be empty
	assert.Empty(t, c.rateLimitTier)

	// Set license type
	expectedLicenseType := "tier2"
	c.SetRateLimitTier(expectedLicenseType)
	assert.EqualValues(t, expectedLicenseType, c.rateLimitTier)

	newLicenseType := "tier4"
	c.SetRateLimitTier(newLicenseType)
	assert.EqualValues(t, newLicenseType, c.rateLimitTier)

	// Set to empty string
	c.SetRateLimitTier("")
	assert.Empty(t, c.rateLimitTier)
}

func TestLicenseHeader_AddedWhenSet(t *testing.T) {
	projectID := "test-project"
	expectedLicenseType := "tier4"
	headerChecked := false

	c := NewClient(ClientParams{
		ProjectID: projectID,
		DefaultClient: mocks.NewTestClient(func(r *http.Request) (*http.Response, error) {
			// Verify the license header is present
			actualLicense := r.Header.Get("x-descope-license")
			assert.EqualValues(t, expectedLicenseType, actualLicense)
			headerChecked = true
			return &http.Response{StatusCode: http.StatusOK}, nil
		}),
	})

	// Set the license type
	c.SetRateLimitTier(expectedLicenseType)

	// Make a request and verify the header is added
	_, err := c.DoPostRequest(context.Background(), "test-path", nil, nil, "")
	require.NoError(t, err)
	assert.True(t, headerChecked, "License header check was not performed")
}

func TestLicenseHeader_NotAddedWhenEmpty(t *testing.T) {
	projectID := "test-project"
	headerChecked := false

	c := NewClient(ClientParams{
		ProjectID: projectID,
		DefaultClient: mocks.NewTestClient(func(r *http.Request) (*http.Response, error) {
			// Verify the license header is NOT present
			actualLicense := r.Header.Get("x-descope-license")
			assert.Empty(t, actualLicense, "License header should not be present when rateLimitTier is empty")
			headerChecked = true
			return &http.Response{StatusCode: http.StatusOK}, nil
		}),
	})

	// Do NOT set license type (should remain empty)
	assert.Empty(t, c.rateLimitTier)

	// Make a request and verify the header is NOT added
	_, err := c.DoPostRequest(context.Background(), "test-path", nil, nil, "")
	require.NoError(t, err)
	assert.True(t, headerChecked, "License header check was not performed")
}

func TestLicenseHeader_AddedToAllRequestTypes(t *testing.T) {
	projectID := "test-project"
	expectedLicenseType := "tier2"

	tests := []struct {
		name        string
		requestFunc func(*Client) error
	}{
		{
			name: "POST request",
			requestFunc: func(c *Client) error {
				_, err := c.DoPostRequest(context.Background(), "test-path", nil, nil, "")
				return err
			},
		},
		{
			name: "GET request",
			requestFunc: func(c *Client) error {
				_, err := c.DoGetRequest(context.Background(), "test-path", nil, "")
				return err
			},
		},
		{
			name: "PUT request",
			requestFunc: func(c *Client) error {
				_, err := c.DoPutRequest(context.Background(), "test-path", nil, nil, "")
				return err
			},
		},
		{
			name: "DELETE request",
			requestFunc: func(c *Client) error {
				_, err := c.DoDeleteRequest(context.Background(), "test-path", nil, "")
				return err
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			headerChecked := false

			c := NewClient(ClientParams{
				ProjectID: projectID,
				DefaultClient: mocks.NewTestClient(func(r *http.Request) (*http.Response, error) {
					// Verify the license header is present
					actualLicense := r.Header.Get("x-descope-license")
					assert.EqualValues(t, expectedLicenseType, actualLicense)
					headerChecked = true
					return &http.Response{StatusCode: http.StatusOK}, nil
				}),
			})

			// Set the license type
			c.SetRateLimitTier(expectedLicenseType)

			// Execute the request
			err := tt.requestFunc(c)
			require.NoError(t, err)
			assert.True(t, headerChecked, "License header check was not performed")
		})
	}
}

func TestLicenseHeader_UpdatedDynamically(t *testing.T) {
	projectID := "test-project"
	requestCount := 0

	c := NewClient(ClientParams{
		ProjectID: projectID,
		DefaultClient: mocks.NewTestClient(func(r *http.Request) (*http.Response, error) {
			requestCount++
			actualLicense := r.Header.Get("x-descope-license")

			switch requestCount {
			case 1:
				// First request: no license header
				assert.Empty(t, actualLicense)
			case 2:
				// Second request: "tier1" license
				assert.EqualValues(t, "tier1", actualLicense)
			case 3:
				// Third request: "tier4" license
				assert.EqualValues(t, "tier4", actualLicense)
			case 4:
				// Fourth request: no license header again
				assert.Empty(t, actualLicense)
			}

			return &http.Response{StatusCode: http.StatusOK}, nil
		}),
	})

	// Request 1: No license set
	_, err := c.DoPostRequest(context.Background(), "test-path", nil, nil, "")
	require.NoError(t, err)

	// Request 2: Set to "tier1"
	c.SetRateLimitTier("tier1")
	_, err = c.DoPostRequest(context.Background(), "test-path", nil, nil, "")
	require.NoError(t, err)

	// Request 3: Update to "tier4"
	c.SetRateLimitTier("tier4")
	_, err = c.DoPostRequest(context.Background(), "test-path", nil, nil, "")
	require.NoError(t, err)

	// Request 4: Clear license
	c.SetRateLimitTier("")
	_, err = c.DoPostRequest(context.Background(), "test-path", nil, nil, "")
	require.NoError(t, err)

	assert.EqualValues(t, 4, requestCount, "Expected 4 requests to be made")
}

func TestFGALicenseHeader(t *testing.T) {
	tests := []struct {
		name           string
		fgaLicenseType string
		path           string
		options        *HTTPRequest
		expected       string
	}{
		{name: "FGA path", fgaLicenseType: "fga-enterprise", path: Routes.ManagementFGACheck(), expected: "fga-enterprise"},
		{name: "FGA cache URL", fgaLicenseType: "fga-enterprise", path: Routes.ManagementFGACheck(), options: &HTTPRequest{BaseURL: "https://fgacache.example.com"}, expected: "fga-enterprise"},
		{name: "authz path", fgaLicenseType: "fga-enterprise", path: Routes.ManagementAuthzSchemaDelete(), expected: "fga-enterprise"},
		{name: "non-FGA path", fgaLicenseType: "fga-enterprise", path: Routes.ManagementUserLoad()},
		{name: "empty license", path: Routes.ManagementFGACheck()},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			headerChecked := false
			c := NewClient(ClientParams{
				ProjectID: "test-project",
				DefaultClient: mocks.NewTestClient(func(r *http.Request) (*http.Response, error) {
					_, present := r.Header["X-Descope-Fga-License"]
					assert.Equal(t, tt.expected != "", present)
					assert.EqualValues(t, tt.expected, r.Header.Get("x-descope-fga-license"))
					headerChecked = true
					return &http.Response{StatusCode: http.StatusOK}, nil
				}),
			})
			c.fgaLicenseType = tt.fgaLicenseType

			_, err := c.DoPostRequest(context.Background(), tt.path, nil, tt.options, "")
			require.NoError(t, err)
			assert.True(t, headerChecked)
		})
	}
}

// zeroRetryDelays replaces retryDelays with zero durations for the duration of a test,
// avoiding real sleeps while preserving the same retry count behaviour.
func withZeroRetryDelays(t *testing.T) {
	t.Helper()
	orig := retryDelays
	retryDelays = []time.Duration{0, 0, 0}
	t.Cleanup(func() { retryDelays = orig })
}

func TestRetryDelayConfig(t *testing.T) {
	// Verify the configured delay values without running actual retries.
	require.Len(t, retryDelays, 3)
	assert.Equal(t, 100*time.Millisecond, retryDelays[0])
	assert.Equal(t, 5*time.Second, retryDelays[1])
	assert.Equal(t, 5*time.Second, retryDelays[2])
}

func TestRetryOnRetryableStatusCodes(t *testing.T) {
	retryableCodes := []int{503, 520, 521, 522, 524, 530}

	for _, statusCode := range retryableCodes {
		t.Run(fmt.Sprintf("status_%d", statusCode), func(t *testing.T) {
			withZeroRetryDelays(t)

			callCount := 0
			c := NewClient(ClientParams{
				ProjectID: "test",
				DefaultClient: mocks.NewTestClient(func(_ *http.Request) (*http.Response, error) {
					callCount++
					if callCount == 1 {
						return &http.Response{
							StatusCode: statusCode,
							Body:       io.NopCloser(strings.NewReader("")),
						}, nil
					}
					return &http.Response{
						StatusCode: http.StatusOK,
						Body:       io.NopCloser(strings.NewReader(`"ok"`)),
					}, nil
				}),
			})

			res, err := c.DoGetRequest(context.Background(), "path", nil, "")
			require.NoError(t, err)
			assert.EqualValues(t, `"ok"`, res.BodyStr)
			assert.Equal(t, 2, callCount, "expected 2 calls (1 original + 1 retry)")
		})
	}
}

func TestRetryUpToThreeTimes(t *testing.T) {
	withZeroRetryDelays(t)

	callCount := 0
	c := NewClient(ClientParams{
		ProjectID: "test",
		DefaultClient: mocks.NewTestClient(func(_ *http.Request) (*http.Response, error) {
			callCount++
			return &http.Response{
				StatusCode: 503,
				Body:       io.NopCloser(strings.NewReader("")),
			}, nil
		}),
	})

	_, err := c.DoGetRequest(context.Background(), "path", nil, "")
	require.Error(t, err)
	// Original + 3 retries = 4 total calls
	assert.Equal(t, 4, callCount, "expected 4 calls (1 original + 3 retries)")
}

func TestNoRetryOnNonRetryableStatusCodes(t *testing.T) {
	nonRetryableCodes := []int{400, 401, 403, 404, 500, 502}

	for _, statusCode := range nonRetryableCodes {
		t.Run(fmt.Sprintf("status_%d", statusCode), func(t *testing.T) {
			withZeroRetryDelays(t)

			callCount := 0
			c := NewClient(ClientParams{
				ProjectID: "test",
				DefaultClient: mocks.NewTestClient(func(_ *http.Request) (*http.Response, error) {
					callCount++
					return &http.Response{
						StatusCode: statusCode,
						Body:       io.NopCloser(strings.NewReader(`{"errorCode":"E011001"}`)),
					}, nil
				}),
			})

			_, err := c.DoGetRequest(context.Background(), "path", nil, "")
			require.Error(t, err)
			assert.Equal(t, 1, callCount, "should not retry on status %d", statusCode)
		})
	}
}

func TestRetryWithRequestBody(t *testing.T) {
	withZeroRetryDelays(t)

	callCount := 0
	var receivedBodies []string
	c := NewClient(ClientParams{
		ProjectID: "test",
		DefaultClient: mocks.NewTestClient(func(r *http.Request) (*http.Response, error) {
			callCount++
			if r.Body != nil {
				b, err := io.ReadAll(r.Body)
				require.NoError(t, err)
				receivedBodies = append(receivedBodies, string(b))
			}
			if callCount == 1 {
				return &http.Response{
					StatusCode: 503,
					Body:       io.NopCloser(strings.NewReader("")),
				}, nil
			}
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader(`"ok"`)),
			}, nil
		}),
	})

	// Use DoRequest directly with an io.Reader body to test body buffering on retry
	res, err := c.DoRequest(context.Background(), http.MethodPost, "path", strings.NewReader(`{"key":"value"}`), nil, "")
	require.NoError(t, err)
	assert.EqualValues(t, `"ok"`, res.BodyStr)
	assert.Equal(t, 2, callCount)
	// Verify request body was sent correctly in both the original and retry request
	require.Len(t, receivedBodies, 2)
	assert.Equal(t, `{"key":"value"}`, receivedBodies[0])
	assert.Equal(t, `{"key":"value"}`, receivedBodies[1])
}

func TestRetrySucceedsOnThirdAttempt(t *testing.T) {
	withZeroRetryDelays(t)

	callCount := 0
	c := NewClient(ClientParams{
		ProjectID: "test",
		DefaultClient: mocks.NewTestClient(func(_ *http.Request) (*http.Response, error) {
			callCount++
			if callCount < 4 {
				return &http.Response{
					StatusCode: 530,
					Body:       io.NopCloser(strings.NewReader("")),
				}, nil
			}
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader(`"ok"`)),
			}, nil
		}),
	})

	res, err := c.DoGetRequest(context.Background(), "path", nil, "")
	require.NoError(t, err)
	assert.EqualValues(t, `"ok"`, res.BodyStr)
	assert.Equal(t, 4, callCount)
}

func TestRetryCancelledContext(t *testing.T) {
	orig := retryDelays
	retryDelays = []time.Duration{5 * time.Second, 5 * time.Second, 5 * time.Second}
	defer func() { retryDelays = orig }()

	firstCallDone := make(chan struct{})
	callCount := 0
	c := NewClient(ClientParams{
		ProjectID: "test",
		DefaultClient: mocks.NewTestClient(func(_ *http.Request) (*http.Response, error) {
			callCount++
			if callCount == 1 {
				close(firstCallDone)
			}
			return &http.Response{
				StatusCode: 503,
				Body:       io.NopCloser(strings.NewReader("")),
			}, nil
		}),
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	// Cancel once the first response has been received, before the retry sleep fires
	go func() {
		<-firstCallDone
		cancel()
	}()

	_, err := c.DoGetRequest(ctx, "path", nil, "")
	require.Error(t, err)
	assert.ErrorIs(t, err, context.Canceled)
	// Only the initial call should have been made; retry was aborted during sleep
	assert.Equal(t, 1, callCount)
}

func TestRetryWithOptionsRequestAndBody(t *testing.T) {
	withZeroRetryDelays(t)

	callCount := 0
	var receivedBodies []string
	c := NewClient(ClientParams{
		ProjectID: "test",
		DefaultClient: mocks.NewTestClient(func(r *http.Request) (*http.Response, error) {
			callCount++
			if r.Body != nil {
				b, err := io.ReadAll(r.Body)
				require.NoError(t, err)
				receivedBodies = append(receivedBodies, string(b))
			}
			if callCount == 1 {
				return &http.Response{
					StatusCode: 503,
					Body:       io.NopCloser(strings.NewReader("")),
				}, nil
			}
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader(`"ok"`)),
			}, nil
		}),
	})

	// Build a base request to set options.Request, and also pass a body
	baseReq, err := http.NewRequest(http.MethodPost, "http://example.com/path", nil)
	require.NoError(t, err)

	options := &HTTPRequest{Request: baseReq}
	res, err := c.DoRequest(context.Background(), http.MethodPost, "path", strings.NewReader(`{"key":"value"}`), options, "")
	require.NoError(t, err)
	assert.EqualValues(t, `"ok"`, res.BodyStr)
	assert.Equal(t, 2, callCount)
	// Body should be re-sent on retry
	require.Len(t, receivedBodies, 2)
	assert.Equal(t, `{"key":"value"}`, receivedBodies[0])
	assert.Equal(t, `{"key":"value"}`, receivedBodies[1])
}
