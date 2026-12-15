// internal/factory/router.go
package factory

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"

	"github.com/bhavikachhabra/mbison-auth/internal/auth"
	"github.com/bhavikachhabra/mbison-auth/internal/idempotency"
	"github.com/bhavikachhabra/mbison-auth/internal/obs"
)

func buildRouter(f *Factory) chi.Router {
	r := chi.NewRouter()
	m := f.Metrics()

	r.Use(corsMiddleware(f.Config().Security.CORSOrigins, f.Config().IsProduction()))
	r.Use(middleware.RequestID)
	r.Use(middleware.RealIP)
	r.Use(m.Middleware)
	r.Use(obs.RequestLogger(f.Logger()))
	r.Use(middleware.Recoverer)
	r.Use(middleware.Timeout(30 * time.Second))
	r.Use(idempotency.Middleware)

	r.Handle("/metrics", obs.MetricsAuth(f.Config().MetricsToken, m.Handler()))

	r.Get("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"status": "ok", "service": "mbison-auth"})
	})
	r.Get("/readyz", func(w http.ResponseWriter, req *http.Request) {
		ctx, cancel := context.WithTimeout(req.Context(), 2*time.Second)
		defer cancel()
		if err := f.Health(ctx); err != nil {
			writeJSON(w, http.StatusServiceUnavailable, map[string]any{"status": "not_ready"})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"status": "ready"})
	})

	r.Route("/api/v1", func(r chi.Router) {
		globalLimiter := newRPSLimiter(int(f.Config().RateLimiting.GlobalRPS))
		authLimiter := newWindowLimiter(f.Config().RateLimiting.MPINVerifyPerMinute, time.Minute)
		r.Use(globalLimiter.Middleware)
		r.Use(authStrictRateLimitMiddleware(authLimiter))

		authn := auth.NewChainAuthenticator(
			auth.NewJWTAuthenticator(f.JWTService(), f.SessionService()),
			auth.NewDevAuthenticator(f.Config().Env, f.BootstrapAdminID(), f.Logger()),
		)

		f.AuthHandler().RegisterRoutes(r, authn, f.Config().InternalSecret)
		f.IdentityHandler().RegisterInternalRoutes(r, f.Config().InternalSecret)

		r.Route("/platform", func(r chi.Router) {
			r.Use(auth.RequireAuth(authn))
			r.Use(auth.RequirePlatformAdmin)
			f.AdminHandler().RegisterRoutes(r)
			f.PlatformDeviceHandler().RegisterRoutes(r)
			f.IdentityHandler().RegisterPlatformRoutes(r)
			f.AuditHandler().RegisterRoutes(r)

		})
	})

	return r
}

func corsMiddleware(allowed []string, isProd bool) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			origin := r.Header.Get("Origin")
			if origin != "" {
				w.Header().Add("Vary", "Origin")
				ok := !isProd && len(allowed) == 0
				for _, a := range allowed {
					if strings.TrimSpace(a) == origin {
						ok = true
						break
					}
				}
				if ok {
					w.Header().Set("Access-Control-Allow-Origin", origin)
					w.Header().Set("Access-Control-Allow-Credentials", "true")
					w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS")
					w.Header().Set("Access-Control-Allow-Headers", "Accept, Authorization, Content-Type, X-Device-ID, X-Company-ID, X-App-Code, X-Idempotency-Key")
				}
			}
			if r.Method == http.MethodOptions {
				w.WriteHeader(http.StatusNoContent)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}