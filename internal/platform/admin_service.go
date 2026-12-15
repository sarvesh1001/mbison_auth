package platform

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/bhavikachhabra/mbison-auth/internal/apperr"
	"github.com/bhavikachhabra/mbison-auth/internal/audit"
	"github.com/bhavikachhabra/mbison-auth/internal/auth"
	"github.com/bhavikachhabra/mbison-auth/internal/crypto"
	"github.com/bhavikachhabra/mbison-auth/internal/db"
	"github.com/bhavikachhabra/mbison-auth/internal/idempotency"
	"github.com/bhavikachhabra/mbison-auth/internal/phone"
)

type AdminService struct {
	db     *db.Client
	repo   *AdminRepository
	audit  *audit.Service
	idem   idempotency.Store
	crypto *crypto.Manager
	log    *slog.Logger
}

func NewAdminService(
	db *db.Client,
	repo *AdminRepository,
	auditSvc *audit.Service,
	idem idempotency.Store,
	cm *crypto.Manager,
	log *slog.Logger,
) *AdminService {
	return &AdminService{
		db: db, repo: repo, audit: auditSvc, idem: idem, crypto: cm, log: log,
	}
}

// ---------------------------------------------------------------------------
// Audit projection — PII-free
// ---------------------------------------------------------------------------

type adminAuditView struct {
	ID        uuid.UUID  `json:"id"`
	Username  string     `json:"username"`
	RoleID    uuid.UUID  `json:"role_id"`
	RoleName  string     `json:"role_name"`
	RoleType  int        `json:"role_type"`
	RoleLevel int        `json:"role_level"`
	ReportsTo *uuid.UUID `json:"reports_to,omitempty"`
	IsActive  bool       `json:"is_active"`
	CreatedAt time.Time  `json:"created_at"`
	UpdatedAt time.Time  `json:"updated_at"`
}

func toAuditView(a *AdminUser) *adminAuditView {
	if a == nil {
		return nil
	}
	return &adminAuditView{
		ID:        a.ID,
		Username:  a.Username,
		RoleID:    a.RoleID,
		RoleName:  a.RoleName,
		RoleType:  a.RoleType,
		RoleLevel: a.RoleLevel,
		ReportsTo: a.ReportsTo,
		IsActive:  a.IsActive,
		CreatedAt: a.CreatedAt,
		UpdatedAt: a.UpdatedAt,
	}
}

// ---------------------------------------------------------------------------
// Idempotency — lock-first pattern
// ---------------------------------------------------------------------------

func (s *AdminService) reserveIdemKey(ctx context.Context, tx pgx.Tx, key string) (bool, *AdminUser, error) {
	if key == "" {
		return false, nil, nil
	}
	var status int
	var body []byte
	err := tx.QueryRow(ctx, `
		INSERT INTO idempotency_keys (key, status_code, response, expires_at)
		VALUES ($1, 0, '{}'::jsonb, now() + interval '24 hours')
		ON CONFLICT (key) DO UPDATE SET key = idempotency_keys.key
		RETURNING status_code, response
	`, key).Scan(&status, &body)
	if err != nil {
		return false, nil, fmt.Errorf("reserve idempotency key: %w", err)
	}
	if status == 0 {
		return false, nil, nil
	}
	var cached AdminUser
	if err := json.Unmarshal(body, &cached); err != nil {
		s.log.Warn("idem replay unmarshal failed — treating as miss", "key", key, "err", err)
		return false, nil, nil
	}
	return true, &cached, nil
}

func (s *AdminService) finalizeIdemKey(ctx context.Context, tx pgx.Tx, key string, statusCode int, a *AdminUser) {
	if key == "" || a == nil {
		return
	}
	body, err := json.Marshal(a)
	if err != nil {
		s.log.Warn("idem response marshal failed", "key", key, "err", err)
		return
	}
	if _, err := tx.Exec(ctx, `
		UPDATE idempotency_keys SET status_code = $1, response = $2 WHERE key = $3
	`, statusCode, body, key); err != nil {
		s.log.Warn("idem finalize failed", "key", key, "err", err)
	}
}

// ---------------------------------------------------------------------------
// Create
// ---------------------------------------------------------------------------

func (s *AdminService) Create(ctx context.Context, req CreateAdminRequest, actor auth.Actor, ip, ua string) (*AdminUser, error) {
	if err := validateCreateAdmin(req); err != nil {
		return nil, err
	}

	passHash, err := auth.HashPassword(req.Password)
	if err != nil {
		return nil, err
	}

	idemKey := idempotency.KeyFromContext(ctx)
	var result *AdminUser

	err = s.db.WithTx(ctx, func(tx pgx.Tx) error {
		if hit, cached, err := s.reserveIdemKey(ctx, tx, idemKey); err != nil {
			return err
		} else if hit {
			result = cached
			return nil
		}

		role, err := s.repo.GetRoleByID(ctx, tx, req.AdminRoleID)
		if err != nil {
			return err
		}
		if role.Type == auth.RoleTypeSuperAdmin {
			return apperr.Forbidden("CANNOT_CREATE_SUPER_ADMIN", "super_admin cannot be created via API")
		}
		if actor.RoleType != auth.RoleTypeSuperAdmin && role.Type > actor.RoleType {
			return apperr.Forbidden("INSUFFICIENT_ROLE_LEVEL", "cannot create admin with higher role than yourself")
		}

		fullNameSealed, err := s.crypto.Encrypt([]byte(req.FullName), "full_name")
		if err != nil {
			return apperr.Internal(fmt.Errorf("encrypt full_name: %w", err))
		}
		phoneSealed, err := s.crypto.Encrypt([]byte(req.Phone), "phone")
		if err != nil {
			return apperr.Internal(fmt.Errorf("encrypt phone: %w", err))
		}
		phoneHash := s.crypto.Hash([]byte(req.Phone))

		adminID, err := s.repo.Create(ctx, tx, CreateAdminParams{
			Username:          req.Username,
			FullName:          req.FullName,
			FullNameEncrypted: fullNameSealed.Ciphertext,
			FullNameDEK:       fullNameSealed.WrappedDEK,
			FullNameKeyID:     fullNameSealed.KeyID,
			PhoneHash:         phoneHash,
			PhoneEncrypted:    phoneSealed.Ciphertext,
			PhoneDEK:          phoneSealed.WrappedDEK,
			PhoneKeyID:        phoneSealed.KeyID,
			PasswordHash:      passHash,
			AdminRoleID:       req.AdminRoleID,
			RoleType:          role.Type,
			ReportsTo:         req.ReportsTo,
			CreatedBy:         &actor.AdminID,
		})
		if err != nil {
			return err
		}

		admin, err := s.repo.GetByID(ctx, tx, adminID)
		if err != nil {
			return err
		}
		result = admin

		if err := s.audit.Log(ctx, tx, audit.Entry{
			Action:     "admin.create",
			EntityType: "platform_admin_user",
			EntityID:   adminID.String(),
			Actor:      actor,
			After:      audit.JSONOf(toAuditView(admin)),
			IPAddress:  ip,
			UserAgent:  ua,
		}); err != nil {
			return err
		}

		s.finalizeIdemKey(ctx, tx, idemKey, 201, result)
		return nil
	})
	return result, err
}

// ---------------------------------------------------------------------------
// Update
// ---------------------------------------------------------------------------

func (s *AdminService) Update(ctx context.Context, adminIDStr string, req UpdateAdminRequest, actor auth.Actor, ip, ua string) (*AdminUser, error) {
	adminID, err := parseUUID(adminIDStr, "admin id")
	if err != nil {
		return nil, err
	}
	if isUpdateEmpty(req) {
		return nil, apperr.Validation("NO_FIELDS_TO_UPDATE", "at least one field must be provided")
	}
	if err := validateUpdateAdmin(req); err != nil {
		return nil, err
	}

	idemKey := idempotency.KeyFromContext(ctx)
	var result *AdminUser

	err = s.db.WithTx(ctx, func(tx pgx.Tx) error {
		if hit, cached, err := s.reserveIdemKey(ctx, tx, idemKey); err != nil {
			return err
		} else if hit {
			result = cached
			return nil
		}

		before, err := s.repo.GetByID(ctx, tx, adminID)
		if err != nil {
			return err
		}

		if before.RoleType == auth.RoleTypeSuperAdmin && adminID != actor.AdminID {
			return apperr.Forbidden("CANNOT_MODIFY_SUPER_ADMIN", "super_admin cannot be modified by others")
		}

		if req.IsActive != nil && !*req.IsActive && adminID == actor.AdminID {
			return apperr.Forbidden("CANNOT_DEACTIVATE_SELF", "cannot deactivate your own account")
		}

		var newRoleType *int
		if req.AdminRoleID != nil {
			newRole, err := s.repo.GetRoleByID(ctx, tx, *req.AdminRoleID)
			if err != nil {
				return err
			}
			if newRole.Type == auth.RoleTypeSuperAdmin && before.RoleType != auth.RoleTypeSuperAdmin {
				return apperr.Forbidden("CANNOT_PROMOTE_TO_SUPER_ADMIN", "cannot promote to super_admin via API")
			}
			if actor.RoleType != auth.RoleTypeSuperAdmin && newRole.Type > actor.RoleType {
				return apperr.Forbidden("INSUFFICIENT_ROLE_LEVEL", "cannot assign a role more privileged than your own")
			}
			if adminID == actor.AdminID && newRole.Type > before.RoleType {
				return apperr.Forbidden("CANNOT_SELF_PROMOTE", "cannot promote your own account; ask another admin")
			}
			t := newRole.Type
			newRoleType = &t
		}

		var fnCipher []byte
		var fnDEK *string
		var fnKeyID *uuid.UUID
		if req.FullName != nil {
			sealed, err := s.crypto.Encrypt([]byte(*req.FullName), "full_name")
			if err != nil {
				return apperr.Internal(fmt.Errorf("encrypt full_name: %w", err))
			}
			fnCipher = sealed.Ciphertext
			dek := sealed.WrappedDEK
			fnDEK = &dek
			kid := sealed.KeyID
			fnKeyID = &kid
		}

		var phoneHash *string
		var phoneCipher []byte
		var phoneDEK *string
		var phoneKeyID *uuid.UUID
		if req.Phone != nil {
			sealed, err := s.crypto.Encrypt([]byte(*req.Phone), "phone")
			if err != nil {
				return apperr.Internal(fmt.Errorf("encrypt phone: %w", err))
			}
			phoneCipher = sealed.Ciphertext
			dek := sealed.WrappedDEK
			phoneDEK = &dek
			kid := sealed.KeyID
			phoneKeyID = &kid
			hash := s.crypto.Hash([]byte(*req.Phone))
			phoneHash = &hash
		}

		if err := s.repo.Update(ctx, tx, adminID, UpdateAdminParams{
			Username:          req.Username,
			FullName:          req.FullName,
			FullNameEncrypted: fnCipher,
			FullNameDEK:       fnDEK,
			FullNameKeyID:     fnKeyID,
			PhoneHash:         phoneHash,
			PhoneEncrypted:    phoneCipher,
			PhoneDEK:          phoneDEK,
			PhoneKeyID:        phoneKeyID,
			AdminRoleID:       req.AdminRoleID,
			RoleType:          newRoleType,
			IsActive:          req.IsActive,
		}); err != nil {
			return err
		}

		after, err := s.repo.GetByID(ctx, tx, adminID)
		if err != nil {
			return err
		}
		result = after

		if err := s.audit.Log(ctx, tx, audit.Entry{
			Action:     "admin.update",
			EntityType: "platform_admin_user",
			EntityID:   adminID.String(),
			Actor:      actor,
			Before:     audit.JSONOf(toAuditView(before)),
			After:      audit.JSONOf(toAuditView(after)),
			IPAddress:  ip,
			UserAgent:  ua,
		}); err != nil {
			return err
		}

		s.finalizeIdemKey(ctx, tx, idemKey, 200, result)
		return nil
	})
	return result, err
}

// ---------------------------------------------------------------------------
// ResetPassword
// ---------------------------------------------------------------------------

func (s *AdminService) ResetPassword(
	ctx context.Context,
	adminIDStr string,
	req ResetAdminPasswordRequest,
	actor auth.Actor,
	ip, ua string,
) error {
	adminID, err := parseUUID(adminIDStr, "admin id")
	if err != nil {
		return err
	}
	newHash, err := auth.HashPassword(req.NewPassword)
	if err != nil {
		return err
	}
	mustChange := true
	if req.MustChangePassword != nil {
		mustChange = *req.MustChangePassword
	}

	return s.db.WithTx(ctx, func(tx pgx.Tx) error {
		target, err := s.repo.GetByID(ctx, tx, adminID)
		if err != nil {
			return err
		}
		if target.RoleType == auth.RoleTypeSuperAdmin && adminID != actor.AdminID {
			return apperr.Forbidden("CANNOT_MODIFY_SUPER_ADMIN", "super_admin password cannot be reset by others")
		}
		if actor.RoleType != auth.RoleTypeSuperAdmin && target.RoleType >= actor.RoleType && adminID != actor.AdminID {
			return apperr.Forbidden("INSUFFICIENT_ROLE_LEVEL", "cannot reset password for an admin with equal or higher role")
		}

		if _, err := tx.Exec(ctx, `
			UPDATE platform_admin_users
			SET password_hash = $2,
			    password_updated_at = now(),
			    must_change_password = $3,
			    failed_login_attempts = 0,
			    locked_until = NULL,
			    updated_at = now()
			WHERE admin_id = $1
		`, adminID, newHash, mustChange); err != nil {
			return apperr.Internal(err)
		}

		if _, err := tx.Exec(ctx, `
			UPDATE platform_admin_sessions
			SET revoked_at = now()
			WHERE admin_id = $1 AND revoked_at IS NULL
		`, adminID); err != nil {
			return apperr.Internal(err)
		}

		return s.audit.Log(ctx, tx, audit.Entry{
			Action:     "admin.password_reset",
			EntityType: "platform_admin_user",
			EntityID:   adminID.String(),
			Actor:      actor,
			After:      audit.JSONOf(map[string]any{"must_change_password": mustChange}),
			IPAddress:  ip,
			UserAgent:  ua,
		})
	})
}

// ---------------------------------------------------------------------------
// Read
// ---------------------------------------------------------------------------

func (s *AdminService) GetByID(ctx context.Context, adminIDStr string) (*AdminUser, error) {
	adminID, err := parseUUID(adminIDStr, "admin id")
	if err != nil {
		return nil, err
	}
	return s.repo.GetByID(ctx, s.db.DBTX(), adminID)
}

func (s *AdminService) List(ctx context.Context, f ListAdminsFilter) ([]*AdminUser, int64, error) {
	return s.repo.List(ctx, s.db.DBTX(), f)
}

func (s *AdminService) ListRoles(ctx context.Context) ([]AdminRole, error) {
	return s.repo.ListRoles(ctx, s.db.DBTX())
}

// ---------------------------------------------------------------------------
// Validation
// ---------------------------------------------------------------------------

func validateCreateAdmin(req CreateAdminRequest) error {
	if len(req.Username) < 3 || len(req.Username) > 100 {
		return apperr.Validation("INVALID_USERNAME", "username must be 3-100 characters")
	}
	if len(req.FullName) > 255 {
		return apperr.Validation("INVALID_FULL_NAME", "full_name must be at most 255 characters")
	}
	if req.AdminRoleID == uuid.Nil {
		return apperr.Validation("MISSING_ROLE_ID", "admin_role_id is required")
	}
	if !phone.IsValidIndiaMobile(req.Phone) {
		return apperr.Validation("INVALID_PHONE",
			"phone must be a valid India mobile in E.164: +91 followed by 10 digits starting 6-9 (e.g. +919876543210)")
	}
	if err := auth.ValidatePasswordStrength(req.Password); err != nil {
		return err
	}
	return nil
}

func isUpdateEmpty(req UpdateAdminRequest) bool {
	return req.Username == nil && req.FullName == nil && req.Phone == nil &&
		req.AdminRoleID == nil && req.IsActive == nil
}

func validateUpdateAdmin(req UpdateAdminRequest) error {
	if req.Username != nil {
		if len(*req.Username) < 3 || len(*req.Username) > 100 {
			return apperr.Validation("INVALID_USERNAME", "username must be 3-100 characters")
		}
	}
	if req.FullName != nil {
		if len(*req.FullName) < 1 || len(*req.FullName) > 255 {
			return apperr.Validation("INVALID_FULL_NAME", "full_name must be 1-255 characters")
		}
	}
	if req.Phone != nil {
		if !phone.IsValidIndiaMobile(*req.Phone) {
			return apperr.Validation("INVALID_PHONE",
				"phone must be a valid India mobile in E.164: +91 followed by 10 digits starting 6-9 (e.g. +919876543210)")
		}
	}
	if req.AdminRoleID != nil && *req.AdminRoleID == uuid.Nil {
		return apperr.Validation("INVALID_ROLE_ID", "admin_role_id must be a valid UUID")
	}
	return nil
}

func parseUUID(s, label string) (uuid.UUID, error) {
	id, err := uuid.Parse(s)
	if err != nil {
		return uuid.Nil, apperr.Validation("INVALID_UUID", fmt.Sprintf("%s must be a UUID", label))
	}
	return id, nil
}
