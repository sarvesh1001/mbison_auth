package platform

import (
	"encoding/json"
	"errors"
	"net/http"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/bhavikachhabra/mbison-auth/internal/apperr"
	"github.com/bhavikachhabra/mbison-auth/internal/audit"
	"github.com/bhavikachhabra/mbison-auth/internal/auth"
	"github.com/bhavikachhabra/mbison-auth/internal/db"
	"github.com/bhavikachhabra/mbison-auth/internal/handler"
)

type DeviceHandler struct {
	*handler.Base
	db         *db.Client
	sessionSvc *auth.SessionService
	audit      *audit.Service
}

func NewDeviceHandler(dbClient *db.Client, sessionSvc *auth.SessionService, auditSvc *audit.Service) *DeviceHandler {
	return &DeviceHandler{Base: &handler.Base{}, db: dbClient, sessionSvc: sessionSvc, audit: auditSvc}
}

func (h *DeviceHandler) RegisterRoutes(r chi.Router) {
	r.With(auth.RequirePermission(auth.PermPlatformCompanyView)).
		Get("/companies/{companyUUID}/devices", h.ListByCompany)
	r.With(auth.RequirePermission(auth.PermPlatformDeviceRevoke)).
		Post("/devices/{deviceID}/revoke", h.Revoke)
}

func (h *DeviceHandler) ListByCompany(w http.ResponseWriter, r *http.Request) {
	companyUUID, ok := h.UUIDParam(w, r, "companyUUID")
	if !ok {
		return
	}
	var companyID int64
	err := h.db.DBTX().QueryRow(r.Context(), `SELECT id FROM companies WHERE company_uuid = $1`, companyUUID).Scan(&companyID)
	if errors.Is(err, pgx.ErrNoRows) {
		h.Fail(w, apperr.NotFound("COMPANY_NOT_FOUND", "company not found"))
		return
	}
	if err != nil {
		h.Fail(w, apperr.Internal(err))
		return
	}

	devices, err := h.sessionSvc.ListCompanyDevices(r.Context(), companyID)
	if err != nil {
		h.Fail(w, apperr.Internal(err))
		return
	}
	h.Success(w, devices)
}

type revokeDeviceReq struct {
	Reason string `json:"reason"`
}

func (h *DeviceHandler) Revoke(w http.ResponseWriter, r *http.Request) {
	deviceID := chi.URLParam(r, "deviceID")
	var req revokeDeviceReq
	if r.ContentLength > 0 {
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			h.FailMsg(w, http.StatusBadRequest, "INVALID_BODY", "invalid JSON body")
			return
		}
	}

	actor := h.MustActor(r.Context())
	if err := h.sessionSvc.RevokeDevice(r.Context(), deviceID, actor.AdminID, req.Reason); err != nil {
		h.Fail(w, err)
		return
	}

	_ = h.audit.LogStandalone(r.Context(), audit.Entry{
		Action:     "device.revoke",
		EntityType: "company_device",
		EntityID:   deviceID,
		Actor:      actor,
		After:      audit.JSONOf(map[string]any{"device_id": deviceID, "reason": req.Reason}),
		IPAddress:  h.ClientIP(r),
		UserAgent:  h.UserAgent(r),
	})

	h.Success(w, map[string]any{"revoked": true, "device_id": deviceID})
}

var _ = uuid.Nil
