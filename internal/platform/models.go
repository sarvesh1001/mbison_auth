package platform

import (
	"time"

	"github.com/google/uuid"
)

type AdminUser struct {
	ID                  uuid.UUID
	Username            string
	FullName            string
	Phone               string // decrypted from phone_encrypted; "" if absent
	RoleID              uuid.UUID
	RoleName            string
	RoleType            int
	RoleLevel           int
	ReportsTo           *uuid.UUID
	IsActive            bool
	FailedLoginAttempts int
	LockedUntil         *time.Time
	LastLogin           *time.Time
	CreatedAt           time.Time
	UpdatedAt           time.Time
	CreatedBy           *uuid.UUID
}

// AdminRole is a row in platform_admin_roles.
type AdminRole struct {
	ID              uuid.UUID
	Name            string
	Level           int
	Type            int
	IsSystemRole    bool
	Description     string
	PermissionCount int
	CreatedAt       time.Time
	UpdatedAt       time.Time
}
