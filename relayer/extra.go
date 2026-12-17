package relayer

import "context"

const AUTH_CONTEXT_KEY = iota

// ClientIPContextKey stores the client IP taken from the X-Real-Ip header set
// by the edge gateway (falls back to the TCP peer address).
const ClientIPContextKey = "clientIP"

// QueryPathContextKey stores which entry point produced the filters handed to
// the ReqAccepter: "ws" (REQ), "count" (COUNT) or "http" (/query).
const QueryPathContextKey = "queryPath"

// GetClientIP returns the client IP stored in the context, or "".
func GetClientIP(ctx context.Context) string {
	return ctxString(ctx, ClientIPContextKey)
}

// GetQueryPath returns the query entry point stored in the context, or "".
func GetQueryPath(ctx context.Context) string {
	return ctxString(ctx, QueryPathContextKey)
}

func ctxString(ctx context.Context, key string) string {
	if ctx == nil {
		return ""
	}
	if v := ctx.Value(key); v != nil {
		if s, ok := v.(string); ok {
			return s
		}
	}
	return ""
}

func GetAuthStatus(ctx context.Context) (pubkey string, ok bool) {
	value := ctx.Value(AUTH_CONTEXT_KEY)
	if value == nil {
		return "", false
	}
	if ws, ok := value.(*WebSocket); ok {
		return ws.authed, true
	}
	return "", false
}

// GetUserAgent returns the User-Agent string stored in the context.
func GetUserAgent(ctx context.Context) string {
	if ctx != nil {
		if v := ctx.Value("userAgent"); v != nil {
			if s, ok := v.(string); ok {
				return s
			}
		}
	}
	return ""
}

// GetConnPubkey returns a pubkey associated with this connection, preferring
// authenticated pubkey (NIP-42). If not authenticated, it falls back to the
// optional "pubkey" provided via request header and stored in context.
func GetConnPubkey(ctx context.Context, ws *WebSocket) string {
	if ws != nil && ws.authed != "" {
		return ws.authed
	}
	if ctx != nil {
		if v := ctx.Value("userPubkey"); v != nil {
			if s, ok := v.(string); ok && s != "" {
				return s
			}
		}
	}
	return ""
}
