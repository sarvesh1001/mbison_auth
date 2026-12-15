package audit

import (
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/bhavikachhabra/mbison-auth/internal/apperr"
	"github.com/bhavikachhabra/mbison-auth/internal/handler"
)

type Handler struct {
	*handler.Base
	svc *Service
}

func NewHandler(svc *Service) *Handler {
	return &Handler{
		Base: &handler.Base{},
		svc:  svc,
	}
}

// List handles GET /api/v1/platform/audit.
func (h *Handler) List(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()

	f := ListFilter{}
	f.Search = strings.TrimSpace(q.Get("search"))

	if len(f.Search) > 200 {
		h.Fail(w, apperr.Validation(
			"INVALID_SEARCH",
			"search must not exceed 200 characters",
		))
		return
	}
	if v := q.Get("company_id"); v != "" {
		id, err := strconv.ParseInt(v, 10, 64)
		if err != nil {
			h.Fail(w, apperr.Validation(
				"INVALID_COMPANY_ID",
				"company_id must be an integer",
			))
			return
		}
		f.CompanyID = &id
	}

	if v := q.Get("admin_id"); v != "" {
		id, err := parseUUID(v)
		if err != nil {
			h.Fail(w, apperr.Validation(
				"INVALID_ADMIN_ID",
				"admin_id must be a UUID",
			))
			return
		}
		f.PlatformAdminID = &id
	}

	if v := q.Get("user_id"); v != "" {
		id, err := parseUUID(v)
		if err != nil {
			h.Fail(w, apperr.Validation(
				"INVALID_USER_ID",
				"user_id must be a UUID",
			))
			return
		}
		f.CompanyUserID = &id
	}

	f.Action = q.Get("action")
	f.EntityType = q.Get("entity_type")
	f.EntityID = q.Get("entity_id")

	if v := q.Get("from"); v != "" {
		t, err := time.Parse(time.RFC3339, v)
		if err != nil {
			h.Fail(w, apperr.Validation(
				"INVALID_FROM",
				"from must be RFC3339",
			))
			return
		}
		f.FromTime = &t
	}

	if v := q.Get("to"); v != "" {
		t, err := time.Parse(time.RFC3339, v)
		if err != nil {
			h.Fail(w, apperr.Validation(
				"INVALID_TO",
				"to must be RFC3339",
			))
			return
		}
		f.ToTime = &t
	}

	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 200 {
			h.Fail(w, apperr.Validation(
				"INVALID_LIMIT",
				"limit must be 1-200",
			))
			return
		}
		f.Limit = n
	} else {
		f.Limit = 50
	}

	if v := q.Get("offset"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 {
			h.Fail(w, apperr.Validation(
				"INVALID_OFFSET",
				"offset must be >= 0",
			))
			return
		}
		f.Offset = n
	}

	logs, total, err := h.svc.List(r.Context(), f)
	if err != nil {
		h.Fail(w, err)
		return
	}

	h.Success(w, map[string]any{
		"items":  logs,
		"total":  total,
		"limit":  f.Limit,
		"offset": f.Offset,
	})
}

// GetByID handles GET /api/v1/platform/audit/{id}.
func (h *Handler) GetByID(w http.ResponseWriter, r *http.Request) {
	idStr := chi.URLParam(r, "id")

	id, err := strconv.ParseInt(idStr, 10, 64)
	if err != nil {
		h.Fail(w, apperr.Validation(
			"INVALID_ID",
			"id must be an integer",
		))
		return
	}

	log, err := h.svc.GetByID(r.Context(), id)
	if err != nil {
		h.Fail(w, err)
		return
	}

	h.Success(w, log)
}

func parseUUID(value string) (uuid.UUID, error) {
	return uuid.Parse(value)
}
