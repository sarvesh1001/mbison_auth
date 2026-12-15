package platform

import (
	"time"

	"github.com/google/uuid"
)

// UpdateAdminRequest — every field is optional. Send only what you want to
// change. Empty body `{}` returns 400 NO_FIELDS_TO_UPDATE.
//
// Username and phone changes are validated against the same uniqueness
// constraints as create — 409 ADMIN_DUPLICATE_USERNAME / ADMIN_DUPLICATE_PHONE
// on collision. Phone is re-encrypted + re-hashed on every change.
type UpdateAdminRequest struct {
	Username    *string    `json:"username,omitempty"`
	FullName    *string    `json:"full_name,omitempty"`
	Phone       *string    `json:"phone,omitempty"` // E.164
	AdminRoleID *uuid.UUID `json:"admin_role_id,omitempty"`
	IsActive    *bool      `json:"is_active,omitempty"`
}

type AdminResponse struct {
	ID        uuid.UUID  `json:"id"`
	Username  string     `json:"username"`
	FullName  string     `json:"full_name"`
	Phone     string     `json:"phone,omitempty"`
	Role      RoleBrief  `json:"role"`
	ReportsTo *uuid.UUID `json:"reports_to,omitempty"`
	IsActive  bool       `json:"is_active"`
	LastLogin *time.Time `json:"last_login,omitempty"`
	CreatedAt time.Time  `json:"created_at"`
	UpdatedAt time.Time  `json:"updated_at"`
}

type RoleBrief struct {
	ID   uuid.UUID `json:"id"`
	Name string    `json:"name"`
	Type int       `json:"type"`
}

type ListAdminsResponse struct {
	Items       []AdminResponse `json:"items"`
	Total       int64           `json:"total"`
	Limit       int             `json:"limit"`
	Offset      int             `json:"offset"`
	HasNext     bool            `json:"has_next"`
	HasPrevious bool            `json:"has_previous"`
}

type ListAdminsFilter struct {
	RoleID   *uuid.UUID
	IsActive *bool
	Search   string
	Limit    int
	Offset   int
}

type AdminRoleResponse struct {
	ID              uuid.UUID `json:"id"`
	Name            string    `json:"name"`
	Level           int       `json:"level"`
	Type            int       `json:"type"`
	IsSystemRole    bool      `json:"is_system_role"`
	Description     string    `json:"description,omitempty"`
	PermissionCount int       `json:"permission_count"`
}
type CreateAdminRequest struct {
	Username    string     `json:"username"`
	FullName    string     `json:"full_name"`
	Phone       string     `json:"phone"`
	Password    string     `json:"password"`
	AdminRoleID uuid.UUID  `json:"admin_role_id"`
	ReportsTo   *uuid.UUID `json:"reports_to,omitempty"`
}

type ResetAdminPasswordRequest struct {
	NewPassword        string `json:"new_password"`
	MustChangePassword *bool  `json:"must_change_password,omitempty"`
}
