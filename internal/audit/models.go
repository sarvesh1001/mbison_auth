package audit

import (
	"encoding/json"
	"time"

	"github.com/google/uuid"
)

// Log is one row of audit_log. Field types match the DB schema exactly.
// `ID` is int64 because audit_log.id is BIGSERIAL (high volume — sequential
// is faster than UUID for audit rows).
type Log struct {
	ID              int64            `json:"id"`
	CompanyID       *int64           `json:"company_id,omitempty"`
	PlatformAdminID *uuid.UUID       `json:"platform_admin_id,omitempty"`
	CompanyUserID   *uuid.UUID       `json:"company_user_id,omitempty"`
	DeviceID        *string          `json:"device_id,omitempty"`
	Action          string           `json:"action"`
	EntityType      string           `json:"entity_type"`
	EntityID        *string          `json:"entity_id,omitempty"`
	BeforeJSON      *json.RawMessage `json:"before_json,omitempty"`
	AfterJSON       *json.RawMessage `json:"after_json,omitempty"`
	IPAddress       *string          `json:"ip_address,omitempty"`
	UserAgent       *string          `json:"user_agent,omitempty"`
	CreatedAt       time.Time        `json:"created_at"`
}
