package auth

import "github.com/go-chi/chi/v5"

func (h *Handler) RegisterRoutes(r chi.Router, authn Authenticator, internalSecret string) {
	r.Route("/auth", func(r chi.Router) {
		r.Post("/login", h.Login)
		r.Post("/select-company", h.SelectCompany)
		r.Post("/refresh", h.Refresh)

		r.Group(func(r chi.Router) {
			r.Use(RequireAuth(authn))
			r.Post("/password/change", h.ChangePassword)
			r.Post("/logout", h.Logout)
			r.Get("/me", h.Me)
		})
	})

	r.Route("/internal/auth", func(r chi.Router) {
		r.Use(RequireInternalSecret(internalSecret))
		r.Post("/sessions/validate", h.ValidateSessionInternal)
	})
}