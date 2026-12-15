package auth

import (
	"encoding/json"
	"log/slog"
	"net"
	"net/http"
	"strings"

	"github.com/google/uuid"

	"github.com/bhavikachhabra/mbison-auth/internal/apperr"
)

type Handler struct {
	passSvc    *PasswordService
	sessionSvc *SessionService
}

func NewHandler(passSvc *PasswordService, sessionSvc *SessionService) *Handler {
	return &Handler{passSvc: passSvc, sessionSvc: sessionSvc}
}

type deviceBody struct {
	DeviceID   string `json:"device_id"`
	Platform   string `json:"platform"`
	DeviceName string `json:"device_name,omitempty"`
	AppVersion string `json:"app_version,omitempty"`
	OSVersion  string `json:"os_version,omitempty"`
}

type loginBody struct {
	Identifier  string      `json:"identifier"`
	Password    string      `json:"password"`
	ActorType   string      `json:"actor_type,omitempty"`
	App         string      `json:"app,omitempty"` // "store" (default), "hr", "invoice"
	CompanyUUID *uuid.UUID  `json:"company_uuid,omitempty"`
	Device      *deviceBody `json:"device,omitempty"`
}

type selectCompanyBody struct {
	SelectionToken string    `json:"selection_token"`
	CompanyUUID    uuid.UUID `json:"company_uuid"`
}

type refreshBody struct {
	RefreshToken string `json:"refresh_token"`
}

type changePasswordBody struct {
	CurrentPassword string `json:"current_password"`
	NewPassword     string `json:"new_password"`
}

type validateSessionBody struct {
	JTI         string `json:"jti"`
	DeviceID    string `json:"device_id"`
	SessionType string `json:"session_type"`
	AdminID     string `json:"admin_id,omitempty"`
}

func (h *Handler) Login(w http.ResponseWriter, r *http.Request) {
	var req loginBody
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSONFailure(w, apperr.Validation("INVALID_BODY", "invalid JSON body"))
		return
	}

	var dev DeviceInfo
	if req.Device != nil {
		dev = DeviceInfo{
			DeviceID:   strings.TrimSpace(req.Device.DeviceID),
			Platform:   strings.ToLower(strings.TrimSpace(req.Device.Platform)),
			DeviceName: strings.TrimSpace(req.Device.DeviceName),
			AppVersion: strings.TrimSpace(req.Device.AppVersion),
			OSVersion:  strings.TrimSpace(req.Device.OSVersion),
		}
	}
	if dev.DeviceID == "" {
		dev.DeviceID = strings.TrimSpace(r.Header.Get("X-Device-ID"))
	}

	appCode := strings.ToLower(strings.TrimSpace(req.App))
	if appCode == "" {
		appCode = strings.ToLower(strings.TrimSpace(r.Header.Get("X-App-Code")))
	}

	resp, err := h.passSvc.Login(r.Context(), PasswordLoginInput{
		Identifier:  req.Identifier,
		Password:    req.Password,
		ActorType:   req.ActorType,
		AppCode:     appCode,
		CompanyUUID: req.CompanyUUID,
		Device:      dev,
		IPAddress:   extractClientIP(r),
		UserAgent:   r.UserAgent(),
	})
	if err != nil {
		writeJSONFailure(w, err)
		return
	}
	writeJSONSuccess(w, http.StatusOK, resp)
}

func (h *Handler) SelectCompany(w http.ResponseWriter, r *http.Request) {
	var req selectCompanyBody
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSONFailure(w, apperr.Validation("INVALID_BODY", "invalid JSON body"))
		return
	}
	if req.CompanyUUID == uuid.Nil {
		writeJSONFailure(w, apperr.Validation("MISSING_COMPANY_UUID", "company_uuid is required"))
		return
	}

	resp, err := h.sessionSvc.SelectCompany(
		r.Context(),
		req.SelectionToken,
		req.CompanyUUID,
		strings.TrimSpace(r.Header.Get("X-Device-ID")),
		extractClientIP(r),
		r.UserAgent(),
	)
	if err != nil {
		writeJSONFailure(w, err)
		return
	}
	writeJSONSuccess(w, http.StatusOK, resp)
}

func (h *Handler) Refresh(w http.ResponseWriter, r *http.Request) {
	var req refreshBody
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSONFailure(w, apperr.Validation("INVALID_BODY", "invalid JSON body"))
		return
	}

	resp, err := h.sessionSvc.Refresh(
		r.Context(),
		req.RefreshToken,
		strings.TrimSpace(r.Header.Get("X-Device-ID")),
		extractClientIP(r),
		r.UserAgent(),
	)
	if err != nil {
		writeJSONFailure(w, err)
		return
	}
	writeJSONSuccess(w, http.StatusOK, resp)
}

func (h *Handler) ChangePassword(w http.ResponseWriter, r *http.Request) {
	var req changePasswordBody
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSONFailure(w, apperr.Validation("INVALID_BODY", "invalid JSON body"))
		return
	}
	actor := MustFromContext(r.Context())
	if err := h.passSvc.ChangeOwnPassword(r.Context(), actor, req.CurrentPassword, req.NewPassword); err != nil {
		writeJSONFailure(w, err)
		return
	}
	writeJSONSuccess(w, http.StatusOK, map[string]any{"password_changed": true})
}

func (h *Handler) Logout(w http.ResponseWriter, r *http.Request) {
	actor := MustFromContext(r.Context())
	if err := h.sessionSvc.Logout(r.Context(), actor); err != nil {
		writeJSONFailure(w, apperr.Internal(err))
		return
	}
	writeJSONSuccess(w, http.StatusOK, map[string]any{"logged_out": true})
}

func (h *Handler) Me(w http.ResponseWriter, r *http.Request) {
	actor := MustFromContext(r.Context())
	var cu *uuid.UUID
	id := actor.AdminID
	if actor.IsCompanyUser() {
		id = actor.UserID
		c := actor.CompanyUUID
		cu = &c
	}
	writeJSONSuccess(w, http.StatusOK, ActorSummary{
		ActorType:         actor.Kind.String(),
		ID:                id,
		Username:          actor.Username,
		RoleName:          actor.RoleName,
		CompanyUUID:       cu,
		PrimaryLocationID: actor.PrimaryLocationID,
		LocationScope:     actor.LocationScope,
		Permissions:       NamesFromMask(actor.Mask),
	})
}

func (h *Handler) ValidateSessionInternal(w http.ResponseWriter, r *http.Request) {
	var req validateSessionBody
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSONFailure(w, apperr.Validation("INVALID_BODY", "invalid JSON body"))
		return
	}
	actor := Actor{
		Kind:     ActorKindCompanyUser,
		DeviceID: req.DeviceID,
		JTI:      req.JTI,
	}
	if req.SessionType == SessionTypePlatformAdmin {
		actor.Kind = ActorKindPlatformAdmin
		actor.AdminID, _ = uuid.Parse(req.AdminID)
	}
	err := h.sessionSvc.IsSessionActive(r.Context(), actor)
	if err != nil {
		if err == ErrSessionRevoked || err == ErrSessionInvalid {
			writeJSONSuccess(w, http.StatusOK, map[string]any{"active": false})
			return
		}
		writeJSONFailure(w, apperr.Internal(err))
		return
	}
	writeJSONSuccess(w, http.StatusOK, map[string]any{"active": true})
}

func writeJSONSuccess(w http.ResponseWriter, status int, data any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "data": data})
}

func writeJSONFailure(w http.ResponseWriter, err error) {
	status := apperr.StatusOf(err)
	if status >= 500 {
		slog.Error("auth request failed", "code", apperr.CodeOf(err), "status", status, "err", err)
	} else {
		slog.Warn("auth request failed", "code", apperr.CodeOf(err), "status", status, "err", err)
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"success": false,
		"error": map[string]any{
			"code":    apperr.CodeOf(err),
			"message": apperr.MessageOf(err),
		},
	})
}

func extractClientIP(r *http.Request) string {
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		if idx := strings.Index(xff, ","); idx > 0 {
			xff = xff[:idx]
		}
		ip := strings.TrimSpace(xff)
		if net.ParseIP(ip) != nil {
			return ip
		}
	}
	if xri := r.Header.Get("X-Real-IP"); xri != "" {
		if net.ParseIP(xri) != nil {
			return xri
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}