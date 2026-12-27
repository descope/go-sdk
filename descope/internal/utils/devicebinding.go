package utils

import (
	"context"
	"net/http"
	"strings"

	"github.com/descope/go-sdk/descope"
)

// SecureSessionSkippedHeaderName is sent by a browser that could not renew its device proof.
// https://w3c.github.io/webappsec-dbsc/#header-secure-session-skipped
const SecureSessionSkippedHeaderName = "Secure-Session-Skipped"

type deviceBindingKey struct{}

type deviceBinding struct {
	cookies []*http.Cookie
	skipped string
}

// WithDeviceBinding returns a context that carries the device binding cookies and header of an incoming request
func WithDeviceBinding(ctx context.Context, r *http.Request) context.Context {
	if ctx == nil || r == nil {
		return ctx
	}
	b := deviceBinding{skipped: r.Header.Get(SecureSessionSkippedHeaderName)}
	for _, c := range r.Cookies() {
		if c.Name == descope.DeviceBoundRefreshCookieName || strings.HasPrefix(c.Name, descope.DeviceBoundRefreshCookieName+"-") {
			b.cookies = append(b.cookies, c)
		}
	}
	if len(b.cookies) == 0 && b.skipped == "" {
		return ctx
	}
	return context.WithValue(ctx, deviceBindingKey{}, b)
}

// AddDeviceBinding adds the device binding that the context carries, if any, to a request to Descope
func AddDeviceBinding(ctx context.Context, req *http.Request) {
	b, _ := ctx.Value(deviceBindingKey{}).(deviceBinding)
	for _, c := range b.cookies {
		req.AddCookie(c)
	}
	if b.skipped != "" {
		req.Header.Set(SecureSessionSkippedHeaderName, b.skipped)
	}
}
