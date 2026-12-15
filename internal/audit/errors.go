package audit

import "github.com/bhavikachhabra/mbison-auth/internal/apperr"

var (
	ErrLogNotFound = apperr.NotFound("AUDIT_LOG_NOT_FOUND", "audit log entry not found")
)
