package relayer

import (
	"context"
	"strings"
)

// ClientInfoUnknown is logged for any client field that is absent from the
// User-Agent or fails validation.
const ClientInfoUnknown = "unknown"

// clientInfoMaxLen caps a single field. Real values are short ("1.9.5",
// "1234", "android"); anything longer is treated as garbage.
const clientInfoMaxLen = 32

// ClientInfo is the version-related subset of the app User-Agent that is
// safe to log. The User-Agent also carries Device / Resolution / Language /
// TimeZone etc.; those are deliberately not extracted (device model and
// locale are personal data and not needed to tell client versions apart).
type ClientInfo struct {
	App     string // AppName/
	Version string // Version/
	Build   string // Build/
	OS      string // OS/
}

type clientInfoContextKey struct{}

// ParseClientUserAgent extracts AppName / Version / Build / OS from an app
// User-Agent of the form
//
//	Version/1.9.5 Build/179 OS/ios OSVersion/18.4 Device/iPhone15,2 ... AppName/Mosavi ...
//
// (the mobile clients and the gateway's rewrite of browser
// UAs to "Version/x Build/1 OS/web ..." all use this layout). Tokens are split
// on whitespace and then on the first "/", the same way the gateway's
// useragent.ParseUserAgent does, and a repeated key keeps its last value as
// the gateway does. Fields that are missing or contain anything outside
// [A-Za-z0-9._+-] (or exceed 32 bytes) become "unknown". A raw browser UA
// ("Mozilla/...") is not an app UA - Safari's carries an unrelated
// "Version/17.1" - so it yields all "unknown".
func ParseClientUserAgent(ua string) ClientInfo {
	ci := ClientInfo{App: ClientInfoUnknown, Version: ClientInfoUnknown, Build: ClientInfoUnknown, OS: ClientInfoUnknown}
	if ua == "" || strings.Contains(ua, "Mozilla/") {
		return ci
	}
	for _, part := range strings.Fields(ua) {
		key, value, ok := strings.Cut(part, "/")
		if !ok {
			continue
		}
		var dst *string
		switch key {
		case "AppName":
			dst = &ci.App
		case "Version":
			dst = &ci.Version
		case "Build":
			dst = &ci.Build
		case "OS":
			dst = &ci.OS
		default:
			continue
		}
		if validClientField(value) {
			*dst = value
		} else {
			*dst = ClientInfoUnknown
		}
	}
	return ci
}

func validClientField(s string) bool {
	if s == "" || len(s) > clientInfoMaxLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case c == '.', c == '_', c == '-', c == '+':
		default:
			return false
		}
	}
	return true
}

// WithClientInfo stores ci in ctx for context-aware loggers.
func WithClientInfo(ctx context.Context, ci ClientInfo) context.Context {
	return context.WithValue(ctx, clientInfoContextKey{}, ci)
}

// GetClientInfo returns the ClientInfo stored by WithClientInfo, if any.
func GetClientInfo(ctx context.Context) (ClientInfo, bool) {
	if ctx == nil {
		return ClientInfo{}, false
	}
	ci, ok := ctx.Value(clientInfoContextKey{}).(ClientInfo)
	return ci, ok
}
