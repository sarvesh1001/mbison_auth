// Package handler provides the Base struct that every HTTP handler embeds.
// It centralizes the response envelope, request parsing, and actor lookup
// so individual handlers stay focused on business flow.
package handler

import (
	"context"
	"encoding/json"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/bhavikachhabra/mbison-auth/internal/apperr"
	"github.com/bhavikachhabra/mbison-auth/internal/auth"
)

// Base is embedded in every handler struct. It has no state.
type Base struct{}

// ============================================================
// Response writers — everything goes through the {success, data} envelope
// ============================================================

func (b *Base) WriteJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

func (b *Base) Success(w http.ResponseWriter, data any) {
	b.WriteJSON(w, http.StatusOK, map[string]any{"success": true, "data": data})
}

func (b *Base) Created(w http.ResponseWriter, location string, data any) {
	if location != "" {
		w.Header().Set("Location", location)
	}
	b.WriteJSON(w, http.StatusCreated, map[string]any{"success": true, "data": data})
}

func (b *Base) Message(w http.ResponseWriter, status int, msg string) {
	b.WriteJSON(w, status, map[string]any{"success": true, "message": msg})
}

// Fail maps err through apperr (status/code/message) and writes the envelope.
func (b *Base) Fail(w http.ResponseWriter, err error) {
	status := apperr.StatusOf(err)
	if status >= 500 {
		slog.Error("request failed",
			"code", apperr.CodeOf(err),
			"status", status,
			"err", err,
		)
	} else {
		slog.Warn("request failed",
			"code", apperr.CodeOf(err),
			"status", status,
			"err", err,
		)
	}
	b.WriteJSON(w, status, map[string]any{
		"success": false,
		"error": map[string]any{
			"code":    apperr.CodeOf(err),
			"message": apperr.MessageOf(err),
		},
	})
}

func (b *Base) FailMsg(w http.ResponseWriter, status int, code, msg string) {
	if status >= 500 {
		slog.Error("request failed", "code", code, "status", status, "msg", msg)
	}
	b.WriteJSON(w, status, map[string]any{
		"success": false,
		"error":   map[string]any{"code": code, "message": msg},
	})
}

// ============================================================
// Request helpers
// ============================================================

// UUIDParam parses a URL path parameter as a UUID. Writes 400 and returns
// (uuid.Nil, false) if the param is missing or invalid.
func (b *Base) UUIDParam(w http.ResponseWriter, r *http.Request, name string) (uuid.UUID, bool) {
	s := chi.URLParam(r, name)
	if s == "" {
		b.FailMsg(w, http.StatusBadRequest, "MISSING_PARAM", name+" is required")
		return uuid.Nil, false
	}
	id, err := uuid.Parse(s)
	if err != nil {
		b.FailMsg(w, http.StatusBadRequest, "INVALID_UUID", name+" must be a UUID")
		return uuid.Nil, false
	}
	return id, true
}

// IntParam parses a URL path parameter as int64.
func (b *Base) IntParam(w http.ResponseWriter, r *http.Request, name string) (int64, bool) {
	s := chi.URLParam(r, name)
	if s == "" {
		b.FailMsg(w, http.StatusBadRequest, "MISSING_PARAM", name+" is required")
		return 0, false
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		b.FailMsg(w, http.StatusBadRequest, "INVALID_INT", name+" must be an integer")
		return 0, false
	}
	return n, true
}

func (b *Base) QueryInt(r *http.Request, name string, def int) int {
	if v := r.URL.Query().Get(name); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			return n
		}
	}
	return def
}

func (b *Base) QueryString(r *http.Request, name, def string) string {
	if v := r.URL.Query().Get(name); v != "" {
		return v
	}
	return def
}

func (b *Base) QueryUUIDPtr(r *http.Request, name string) *uuid.UUID {
	v := r.URL.Query().Get(name)
	if v == "" {
		return nil
	}
	id, err := uuid.Parse(v)
	if err != nil {
		return nil
	}
	return &id
}

func (b *Base) QueryBoolPtr(r *http.Request, name string) *bool {
	v := r.URL.Query().Get(name)
	if v == "" {
		return nil
	}
	bv, err := strconv.ParseBool(v)
	if err != nil {
		return nil
	}
	return &bv
}

// ============================================================
// Context helpers
// ============================================================

func (b *Base) Actor(ctx context.Context) (auth.Actor, bool) {
	return auth.FromContext(ctx)
}

// MustActor is safe only inside handlers behind RequireAuth — panics if
// called without an actor, which surfaces programming errors immediately.
func (b *Base) MustActor(ctx context.Context) auth.Actor {
	return auth.MustFromContext(ctx)
}

// ============================================================
// Request metadata — used for audit rows
// ============================================================

// ClientIP extracts the client IP through the standard proxy chain.
func (b *Base) ClientIP(r *http.Request) string {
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

func (b *Base) UserAgent(r *http.Request) string { return r.UserAgent() }

func (b *Base) DeviceID(r *http.Request) string { return r.Header.Get("X-Device-ID") }
