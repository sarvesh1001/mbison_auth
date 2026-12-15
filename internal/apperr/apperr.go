// Package apperr provides the error vocabulary for the entire API:
// sentinel errors, an AppError struct with HTTP status, and a single
// WriteError helper that produces a consistent JSON envelope.
//
// Rule: handlers NEVER construct HTTP error responses directly. They
// return errors from services, and WriteError decides the status code.
package apperr

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
)

// Sentinel errors — every layer returns these, handlers map to HTTP codes.
var (
	ErrNotFound     = errors.New("not found")
	ErrConflict     = errors.New("conflict")
	ErrUnauthorized = errors.New("unauthorized")
	ErrForbidden    = errors.New("forbidden")
	ErrValidation   = errors.New("validation failed")
)

// AppError is a structured error with a machine code, human message, and
// HTTP status. Services construct these via the helper functions.
type AppError struct {
	Code    string // "ADMIN_NOT_FOUND", "DUPLICATE_SLUG"
	Message string // "admin user not found"
	Status  int    // http.StatusNotFound
	Cause   error  // wrapped cause — never exposed to clients
}

func (e *AppError) Error() string {
	if e.Cause != nil {
		return fmt.Sprintf("%s: %v", e.Code, e.Cause)
	}
	return e.Code
}

func (e *AppError) Unwrap() error { return e.Cause }

// Wrapped returns a copy with the cause attached.
func (e *AppError) Wrapped(cause error) *AppError {
	cp := *e
	cp.Cause = cause
	return &cp
}

// ============================================================
// Constructors
// ============================================================

func NotFound(code, msg string) *AppError {
	return &AppError{Code: code, Message: msg, Status: http.StatusNotFound}
}
func Conflict(code, msg string) *AppError {
	return &AppError{Code: code, Message: msg, Status: http.StatusConflict}
}
func Validation(code, msg string) *AppError {
	return &AppError{Code: code, Message: msg, Status: http.StatusBadRequest}
}
func Unauthorized(code, msg string) *AppError {
	return &AppError{Code: code, Message: msg, Status: http.StatusUnauthorized}
}
func Forbidden(code, msg string) *AppError {
	return &AppError{Code: code, Message: msg, Status: http.StatusForbidden}
}
func Internal(cause error) *AppError {
	return &AppError{
		Code:    "INTERNAL_ERROR",
		Message: "an unexpected error occurred",
		Status:  http.StatusInternalServerError,
		Cause:   cause,
	}
}

// ============================================================
// Error → HTTP mapping
// ============================================================

func StatusOf(err error) int {
	if err == nil {
		return http.StatusOK
	}
	var ae *AppError
	if errors.As(err, &ae) {
		return ae.Status
	}
	switch {
	case errors.Is(err, ErrNotFound):
		return http.StatusNotFound
	case errors.Is(err, ErrConflict):
		return http.StatusConflict
	case errors.Is(err, ErrUnauthorized):
		return http.StatusUnauthorized
	case errors.Is(err, ErrForbidden):
		return http.StatusForbidden
	case errors.Is(err, ErrValidation):
		return http.StatusBadRequest
	}
	return http.StatusInternalServerError
}

func CodeOf(err error) string {
	var ae *AppError
	if errors.As(err, &ae) {
		return ae.Code
	}
	switch {
	case errors.Is(err, ErrNotFound):
		return "NOT_FOUND"
	case errors.Is(err, ErrConflict):
		return "CONFLICT"
	case errors.Is(err, ErrUnauthorized):
		return "UNAUTHORIZED"
	case errors.Is(err, ErrForbidden):
		return "FORBIDDEN"
	case errors.Is(err, ErrValidation):
		return "VALIDATION_FAILED"
	}
	return "INTERNAL_ERROR"
}

// MessageOf returns a client-safe message. Unknown errors never leak
// internal strings — always "an unexpected error occurred".
func MessageOf(err error) string {
	var ae *AppError
	if errors.As(err, &ae) {
		return ae.Message
	}
	return "an unexpected error occurred"
}

// ============================================================
// HTTP response helper
// ============================================================

// WriteError writes a consistent JSON error response. Handlers call this
// once and are done — no switches, no repeated status logic.
//
// Response shape:
//
//	{"error": {"code": "ADMIN_NOT_FOUND", "message": "..."}}
func WriteError(w http.ResponseWriter, err error) {
	// Log every non-2xx at WARN (or ERROR for 5xx) so 500s are never silent.
	status := StatusOf(err)
	logLevel := slog.LevelWarn
	if status >= 500 {
		logLevel = slog.LevelError
	}
	slog.Log(context.Background(), logLevel, "request failed",
		"code", CodeOf(err),
		"status", status,
		"err", err,
	)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"error": map[string]any{
			"code":    CodeOf(err),
			"message": MessageOf(err),
		},
	})
}

// WriteJSON writes a JSON 2xx response. Every success handler calls this
// so the Content-Type header is always set consistently.
func WriteJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

func TooManyRequests(code, msg string) *AppError {
	return &AppError{Code: code, Message: msg, Status: http.StatusTooManyRequests}
}
func PaymentRequired(code, msg string) *AppError {
	return &AppError{Code: code, Message: msg, Status: http.StatusPaymentRequired}
}
