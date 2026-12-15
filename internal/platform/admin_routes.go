package platform

import (
	"github.com/go-chi/chi/v5"

	"github.com/bhavikachhabra/mbison-auth/internal/auth"
)

func (h *AdminHandler) RegisterRoutes(r chi.Router) {
	r.Route("/admins", func(r chi.Router) {
		r.With(auth.RequirePermission(auth.PermPlatformAdminUserView)).
			Get("/", h.List)
		r.With(auth.RequirePermission(auth.PermPlatformAdminUserView)).
			Get("/{id}", h.GetByID)
		r.With(auth.RequirePermission(auth.PermPlatformAdminUserManage)).
			Post("/{id}/reset-password", h.ResetPassword)
		r.With(auth.RequirePermission(auth.PermPlatformAdminUserManage)).
			Post("/", h.Create)
		r.With(auth.RequirePermission(auth.PermPlatformAdminUserManage)).
			Patch("/{id}", h.Update)
	})

	// Admin roles — read-only list for role picker
	r.With(auth.RequirePermission(auth.PermPlatformAdminUserView)).
		Get("/admin-roles", h.ListRoles)
}
