package idempotency

import (
	"context"
	"net/http"
)

type ctxKey struct{}

// WithKey stores the idempotency key in context. Called by middleware.
func WithKey(ctx context.Context, key string) context.Context {
	return context.WithValue(ctx, ctxKey{}, key)
}

// KeyFromContext returns the key or "" if absent. Services call this at
// the start of a mutating method:
//
//	idemKey := idempotency.KeyFromContext(ctx)
//	if idemKey != "" { ... Get/Store logic ... }
func KeyFromContext(ctx context.Context) string {
	if v, ok := ctx.Value(ctxKey{}).(string); ok {
		return v
	}
	return ""
}

// Middleware extracts the X-Idempotency-Key header and adds it to the
// request context. Apply this on every mutating route (POST/PUT/PATCH/DELETE).
// GET/HEAD/OPTIONS don't need idempotency — Middleware skips them.
func Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet, http.MethodHead, http.MethodOptions:
			next.ServeHTTP(w, r)
			return
		}
		if key := r.Header.Get("X-Idempotency-Key"); key != "" {
			r = r.WithContext(WithKey(r.Context(), key))
		}
		next.ServeHTTP(w, r)
	})
}
