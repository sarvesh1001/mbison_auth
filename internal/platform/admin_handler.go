package platform

import (
	"encoding/json"
	"net/http"

	"github.com/go-chi/chi/v5"

	"github.com/bhavikachhabra/mbison-auth/internal/handler"
)

type AdminHandler struct {
	*handler.Base
	svc *AdminService
}

func NewAdminHandler(svc *AdminService) *AdminHandler {
	return &AdminHandler{Base: &handler.Base{}, svc: svc}
}

// POST /platform/admins
func (h *AdminHandler) Create(w http.ResponseWriter, r *http.Request) {
	var req CreateAdminRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		h.FailMsg(w, http.StatusBadRequest, "INVALID_BODY", "invalid JSON body")
		return
	}

	actor := h.MustActor(r.Context())
	admin, err := h.svc.Create(r.Context(), req, actor, h.ClientIP(r), h.UserAgent(r))
	if err != nil {
		h.Fail(w, err)
		return
	}

	location := "/api/v1/platform/admins/" + admin.ID.String()
	h.Created(w, location, toAdminResponse(admin))
}

// GET /platform/admins
func (h *AdminHandler) List(w http.ResponseWriter, r *http.Request) {
	f := ListAdminsFilter{
		Search: h.QueryString(r, "search", ""),
		Limit:  h.QueryInt(r, "limit", 20),
		Offset: h.QueryInt(r, "offset", 0),
	}
	f.RoleID = h.QueryUUIDPtr(r, "role_id")
	f.IsActive = h.QueryBoolPtr(r, "is_active")

	admins, total, err := h.svc.List(r.Context(), f)
	if err != nil {
		h.Fail(w, err)
		return
	}

	items := make([]AdminResponse, len(admins))
	for i, a := range admins {
		items[i] = toAdminResponse(a)
	}
	hasNext := int64(f.Offset+f.Limit) < total
	hasPrev := f.Offset > 0

	h.Success(w, ListAdminsResponse{
		Items:       items,
		Total:       total,
		Limit:       f.Limit,
		Offset:      f.Offset,
		HasNext:     hasNext,
		HasPrevious: hasPrev,
	})
}

// GET /platform/admins/{id}
func (h *AdminHandler) GetByID(w http.ResponseWriter, r *http.Request) {
	idStr := chi.URLParam(r, "id")
	admin, err := h.svc.GetByID(r.Context(), idStr)
	if err != nil {
		h.Fail(w, err)
		return
	}
	h.Success(w, toAdminResponse(admin))
}

// PATCH /platform/admins/{id}
func (h *AdminHandler) Update(w http.ResponseWriter, r *http.Request) {
	idStr := chi.URLParam(r, "id")
	var req UpdateAdminRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		h.FailMsg(w, http.StatusBadRequest, "INVALID_BODY", "invalid JSON body")
		return
	}

	actor := h.MustActor(r.Context())
	admin, err := h.svc.Update(r.Context(), idStr, req, actor, h.ClientIP(r), h.UserAgent(r))
	if err != nil {
		h.Fail(w, err)
		return
	}
	h.Success(w, toAdminResponse(admin))
}

// GET /platform/admin-roles
func (h *AdminHandler) ListRoles(w http.ResponseWriter, r *http.Request) {
	roles, err := h.svc.ListRoles(r.Context())
	if err != nil {
		h.Fail(w, err)
		return
	}
	items := make([]AdminRoleResponse, len(roles))
	for i, role := range roles {
		items[i] = AdminRoleResponse{
			ID:              role.ID,
			Name:            role.Name,
			Level:           role.Level,
			Type:            role.Type,
			IsSystemRole:    role.IsSystemRole,
			Description:     role.Description,
			PermissionCount: role.PermissionCount,
		}
	}
	h.Success(w, items)
}

func toAdminResponse(a *AdminUser) AdminResponse {
	return AdminResponse{
		ID:        a.ID,
		Username:  a.Username,
		FullName:  a.FullName,
		Phone:     a.Phone, // decrypted by repository, exposed in API response
		Role:      RoleBrief{ID: a.RoleID, Name: a.RoleName, Type: a.RoleType},
		ReportsTo: a.ReportsTo,
		IsActive:  a.IsActive,
		LastLogin: a.LastLogin,
		CreatedAt: a.CreatedAt,
		UpdatedAt: a.UpdatedAt,
	}
}
func (h *AdminHandler) ResetPassword(w http.ResponseWriter, r *http.Request) {
	idStr := chi.URLParam(r, "id")
	var req ResetAdminPasswordRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		h.FailMsg(w, http.StatusBadRequest, "INVALID_BODY", "invalid JSON body")
		return
	}
	actor := h.MustActor(r.Context())
	if err := h.svc.ResetPassword(r.Context(), idStr, req, actor, h.ClientIP(r), h.UserAgent(r)); err != nil {
		h.Fail(w, err)
		return
	}
	h.Success(w, map[string]any{"password_reset": true, "admin_id": idStr})
}
