package identity

import (
	"encoding/json"
	"log/slog"
	"net"
	"net/http"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/bhavikachhabra/mbison-auth/internal/apperr"
	"github.com/bhavikachhabra/mbison-auth/internal/auth"
)

type Handler struct {
	svc *Service
}

func NewHandler(svc *Service) *Handler { return &Handler{svc: svc} }

func (h *Handler) RegisterPlatformRoutes(r chi.Router) {
	r.Get("/identity/companies", h.ListCompanies)
	r.Post("/identity/companies", h.CreateCompany)
	r.Get("/identity/companies/{companyUUID}/users", h.ListCompanyUsers)
	r.Patch("/identity/companies/{companyUUID}/users/{userID}", h.UpdateCompanyUser)
	r.Post("/identity/companies/{companyUUID}/owner/reset-password", h.ResetOwnerPassword)
}

func (h *Handler) ListCompanyUsers(w http.ResponseWriter, r *http.Request) {
	cid, err := uuid.Parse(chi.URLParam(r, "companyUUID"))
	if err != nil {
		writeErr(w, apperr.Validation("INVALID_UUID", "companyUUID must be a UUID"))
		return
	}
	items, err := h.svc.ListCompanyUsers(r.Context(), cid)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeOK(w, http.StatusOK, items)
}

func (h *Handler) UpdateCompanyUser(w http.ResponseWriter, r *http.Request) {
	cid, err := uuid.Parse(chi.URLParam(r, "companyUUID"))
	if err != nil {
		writeErr(w, apperr.Validation("INVALID_UUID", "companyUUID must be a UUID"))
		return
	}
	uid, err := uuid.Parse(chi.URLParam(r, "userID"))
	if err != nil {
		writeErr(w, apperr.Validation("INVALID_UUID", "userID must be a UUID"))
		return
	}
	var req UpdateCompanyUserInput
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, apperr.Validation("INVALID_BODY", "invalid JSON body"))
		return
	}
	actor := auth.MustFromContext(r.Context())
	if err := h.svc.UpdateCompanyUser(r.Context(), cid, uid, req, actor, extractIP(r), r.UserAgent()); err != nil {
		writeErr(w, err)
		return
	}
	writeOK(w, http.StatusOK, map[string]bool{"updated": true})
}

func (h *Handler) ResetOwnerPassword(w http.ResponseWriter, r *http.Request) {
	cid, err := uuid.Parse(chi.URLParam(r, "companyUUID"))
	if err != nil {
		writeErr(w, apperr.Validation("INVALID_UUID", "companyUUID must be a UUID"))
		return
	}
	var req ResetOwnerPasswordInput
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, apperr.Validation("INVALID_BODY", "invalid JSON body"))
		return
	}
	actor := auth.MustFromContext(r.Context())
	uid, err := h.svc.ResetOwnerPassword(r.Context(), cid, req, actor, extractIP(r), r.UserAgent())
	if err != nil {
		writeErr(w, err)
		return
	}
	writeOK(w, http.StatusOK, map[string]any{"password_reset": true, "user_id": uid})
}
func (h *Handler) ListCompanies(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query().Get("search")
	items, err := h.svc.ListCompanies(r.Context(), q, 50, 0)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeOK(w, http.StatusOK, items)
}
func (h *Handler) RegisterInternalRoutes(r chi.Router, internalSecret string) {
	r.Route("/internal/identity", func(r chi.Router) {
		r.Use(auth.RequireInternalSecret(internalSecret))
		r.Post("/users", h.EnsureUser)
	})
}

func (h *Handler) CreateCompany(w http.ResponseWriter, r *http.Request) {
	var req CreateCompanyInput
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, apperr.Validation("INVALID_BODY", "invalid JSON body"))
		return
	}
	actor := auth.MustFromContext(r.Context())
	res, err := h.svc.CreateCompany(r.Context(), req, actor, extractIP(r), r.UserAgent())
	if err != nil {
		writeErr(w, err)
		return
	}
	writeOK(w, http.StatusCreated, res)
}

func (h *Handler) EnsureUser(w http.ResponseWriter, r *http.Request) {
	var req EnsureUserInput
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, apperr.Validation("INVALID_BODY", "invalid JSON body"))
		return
	}
	res, err := h.svc.EnsureCompanyUser(r.Context(), req)
	if err != nil {
		writeErr(w, err)
		return
	}
	writeOK(w, http.StatusOK, res)
}

func extractIP(r *http.Request) string {
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		if idx := strings.Index(xff, ","); idx > 0 {
			xff = xff[:idx]
		}
		if ip := strings.TrimSpace(xff); net.ParseIP(ip) != nil {
			return ip
		}
	}
	if xri := r.Header.Get("X-Real-IP"); xri != "" && net.ParseIP(xri) != nil {
		return xri
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err == nil && net.ParseIP(host) != nil {
		return host
	}
	return ""
}

func writeOK(w http.ResponseWriter, status int, data any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "data": data})
}

func writeErr(w http.ResponseWriter, err error) {
	status := apperr.StatusOf(err)
	if status >= 500 {
		slog.Error("identity request failed", "code", apperr.CodeOf(err), "err", err)
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"success": false,
		"error":   map[string]any{"code": apperr.CodeOf(err), "message": apperr.MessageOf(err)},
	})
}
