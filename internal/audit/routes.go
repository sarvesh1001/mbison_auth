package audit

import (
	"github.com/go-chi/chi/v5"

	"github.com/bhavikachhabra/mbison-auth/internal/auth"
)

// RegisterRoutes mounts the audit endpoints on the parent router.
// Caller (factory/router.go) has already applied RequireAuth at the
// /platform scope — this function adds the audit-specific permission.
//
// Uses r.With(mw).Get(path, handler) instead of r.Route("/audit", ...)
// so /audit and /audit/{id} work WITHOUT trailing slash. Nested Route()
// with Get("/") would only match /audit/.
func (h *Handler) RegisterRoutes(r chi.Router) {
	r.With(auth.RequirePermission(auth.PermPlatformAuditView)).Get("/audit", h.List)
	r.With(auth.RequirePermission(auth.PermPlatformAuditView)).Get("/audit/{id}", h.GetByID)
}
