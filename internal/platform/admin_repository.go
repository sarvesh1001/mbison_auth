package platform

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/bhavikachhabra/mbison-auth/internal/apperr"
	"github.com/bhavikachhabra/mbison-auth/internal/auth"
	"github.com/bhavikachhabra/mbison-auth/internal/crypto"
	"github.com/bhavikachhabra/mbison-auth/internal/db"
)

var (
	ErrAdminNotFound          = apperr.NotFound("ADMIN_NOT_FOUND", "admin user not found")
	ErrAdminDuplicateUsername = apperr.Conflict("ADMIN_DUPLICATE_USERNAME", "username already exists")
	ErrAdminDuplicatePhone    = apperr.Conflict("ADMIN_DUPLICATE_PHONE", "phone number already registered")
	ErrRoleNotFound           = apperr.NotFound("ROLE_NOT_FOUND", "role not found")
)

type AdminRepository struct {
	client *db.Client
	crypto *crypto.Manager
}

func NewAdminRepository(client *db.Client, cm *crypto.Manager) *AdminRepository {
	return &AdminRepository{client: client, crypto: cm}
}

func (r *AdminRepository) Client() *db.Client { return r.client }

// ============================================================
// Create
// ============================================================

type CreateAdminParams struct {
	Username          string
	FullName          string
	FullNameEncrypted []byte
	FullNameDEK       string
	FullNameKeyID     uuid.UUID
	PhoneHash         string
	PhoneEncrypted    []byte
	PhoneDEK          string
	PhoneKeyID        uuid.UUID
	PasswordHash      string
	AdminRoleID       uuid.UUID
	RoleType          int
	ReportsTo         *uuid.UUID
	CreatedBy         *uuid.UUID
}

func (r *AdminRepository) Create(ctx context.Context, q db.DBTX, p CreateAdminParams) (uuid.UUID, error) {
	var adminID uuid.UUID
	err := q.QueryRow(ctx, `
		INSERT INTO platform_admin_users (
			username, full_name,
			full_name_encrypted, full_name_encrypted_dek, full_name_key_id,
			phone_hash, phone_encrypted, phone_encrypted_dek, phone_key_id,
			password_hash, password_updated_at,
			admin_role_id, role_type, reports_to, is_active, created_by
		) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10, now(), $11,$12,$13,true,$14)
		RETURNING admin_id
	`,
		p.Username, p.FullName,
		p.FullNameEncrypted, p.FullNameDEK, p.FullNameKeyID,
		p.PhoneHash, p.PhoneEncrypted, p.PhoneDEK, p.PhoneKeyID,
		p.PasswordHash,
		p.AdminRoleID, p.RoleType, p.ReportsTo, p.CreatedBy,
	).Scan(&adminID)
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			switch {
			case strings.Contains(pgErr.ConstraintName, "username"):
				return uuid.Nil, ErrAdminDuplicateUsername
			case strings.Contains(pgErr.ConstraintName, "phone_hash"):
				return uuid.Nil, ErrAdminDuplicatePhone
			}
		}
		return uuid.Nil, fmt.Errorf("insert admin: %w", err)
	}
	return adminID, nil
}

// ============================================================
// SELECT column list
// ============================================================

const adminSelectColumns = `
	u.admin_id, u.username, u.full_name,
	u.full_name_encrypted, u.full_name_encrypted_dek, u.full_name_key_id,
	u.phone_hash, u.phone_encrypted, u.phone_encrypted_dek, u.phone_key_id,
	u.admin_role_id, u.role_type, r.role_name, r.role_level,
	u.reports_to, u.is_active, u.failed_login_attempts,
	u.locked_until, u.last_login, u.created_at, u.updated_at, u.created_by
`

// ============================================================
// GetByID
// ============================================================

func (r *AdminRepository) GetByID(ctx context.Context, q db.DBTX, adminID uuid.UUID) (*AdminUser, error) {
	row := q.QueryRow(ctx, `
		SELECT `+adminSelectColumns+`
		FROM platform_admin_users u
		JOIN platform_admin_roles r ON r.admin_role_id = u.admin_role_id
		WHERE u.admin_id = $1
	`, adminID)
	return r.scanAdmin(row)
}

// ============================================================
// List
// ============================================================

func (r *AdminRepository) List(ctx context.Context, q db.DBTX, f ListAdminsFilter) ([]*AdminUser, int64, error) {
	if f.Limit <= 0 {
		f.Limit = 20
	}
	if f.Limit > 100 {
		f.Limit = 100
	}

	where := []string{"1=1"}
	args := []any{}
	idx := 1

	if f.RoleID != nil {
		where = append(where, fmt.Sprintf("u.admin_role_id = $%d", idx))
		args = append(args, *f.RoleID)
		idx++
	}
	if f.IsActive != nil {
		where = append(where, fmt.Sprintf("u.is_active = $%d", idx))
		args = append(args, *f.IsActive)
		idx++
	}
	if f.Search != "" {
		where = append(where, fmt.Sprintf("(u.username ILIKE $%d OR u.full_name ILIKE $%d)", idx, idx))
		args = append(args, "%"+f.Search+"%")
		idx++
	}
	whereSQL := strings.Join(where, " AND ")

	var total int64
	if err := q.QueryRow(ctx,
		"SELECT COUNT(*) FROM platform_admin_users u WHERE "+whereSQL, args...,
	).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("count admins: %w", err)
	}
	if total == 0 {
		return []*AdminUser{}, 0, nil
	}

	listSQL := fmt.Sprintf(`
		SELECT `+adminSelectColumns+`
		FROM platform_admin_users u
		JOIN platform_admin_roles r ON r.admin_role_id = u.admin_role_id
		WHERE %s
		ORDER BY u.created_at DESC
		LIMIT $%d OFFSET $%d
	`, whereSQL, idx, idx+1)
	args = append(args, f.Limit, f.Offset)

	rows, err := q.Query(ctx, listSQL, args...)
	if err != nil {
		return nil, 0, fmt.Errorf("list admins: %w", err)
	}
	defer rows.Close()

	out := make([]*AdminUser, 0, f.Limit)
	for rows.Next() {
		a, err := r.scanAdmin(rows)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, a)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, fmt.Errorf("iterate admins: %w", err)
	}
	return out, total, nil
}

// ============================================================
// Update
// ============================================================
//
// Every field is optional. nil = skip. When changing the phone, the caller
// must supply PhoneHash + PhoneEncrypted + PhoneDEK + PhoneKeyID together —
// the schema requires phone_hash NOT NULL, so a partial phone update would
// silently leave the old hash pointing at different ciphertext.
//
// pgx v5 maps nil pointers → SQL NULL and nil []byte → SQL NULL, so the
// COALESCE pattern handles "skip this column" without dynamic SQL.

type UpdateAdminParams struct {
	Username          *string
	FullName          *string
	FullNameEncrypted []byte     // nil = skip
	FullNameDEK       *string    // nil = skip
	FullNameKeyID     *uuid.UUID // nil = skip

	PhoneHash      *string    // nil = skip
	PhoneEncrypted []byte     // nil = skip
	PhoneDEK       *string    // nil = skip
	PhoneKeyID     *uuid.UUID // nil = skip

	AdminRoleID *uuid.UUID
	RoleType    *int
	IsActive    *bool
}

func (r *AdminRepository) Update(ctx context.Context, q db.DBTX, adminID uuid.UUID, p UpdateAdminParams) error {
	tag, err := q.Exec(ctx, `
		UPDATE platform_admin_users SET
		    username                = COALESCE($2,  username),
		    full_name               = COALESCE($3,  full_name),
		    full_name_encrypted     = COALESCE($4,  full_name_encrypted),
		    full_name_encrypted_dek = COALESCE($5,  full_name_encrypted_dek),
		    full_name_key_id        = COALESCE($6,  full_name_key_id),
		    phone_hash              = COALESCE($7,  phone_hash),
		    phone_encrypted         = COALESCE($8,  phone_encrypted),
		    phone_encrypted_dek     = COALESCE($9,  phone_encrypted_dek),
		    phone_key_id            = COALESCE($10, phone_key_id),
		    admin_role_id           = COALESCE($11, admin_role_id),
		    role_type               = COALESCE($12, role_type),
		    is_active               = COALESCE($13, is_active),
		    updated_at              = now()
		WHERE admin_id = $1
	`,
		adminID,
		p.Username,
		p.FullName,
		p.FullNameEncrypted,
		p.FullNameDEK,
		p.FullNameKeyID,
		p.PhoneHash,
		p.PhoneEncrypted,
		p.PhoneDEK,
		p.PhoneKeyID,
		p.AdminRoleID,
		p.RoleType,
		p.IsActive,
	)
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			switch {
			case strings.Contains(pgErr.ConstraintName, "username"):
				return ErrAdminDuplicateUsername
			case strings.Contains(pgErr.ConstraintName, "phone_hash"):
				return ErrAdminDuplicatePhone
			}
		}
		return fmt.Errorf("update admin: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return ErrAdminNotFound
	}
	return nil
}

// ============================================================
// Permissions
// ============================================================

func (r *AdminRepository) GetPermissionsByAdminID(ctx context.Context, q db.DBTX, adminID uuid.UUID) (auth.Mask, error) {
	rows, err := q.Query(ctx, `
		SELECT p.bit_index
		FROM platform_admin_users u
		JOIN platform_admin_role_permissions rp ON rp.admin_role_id = u.admin_role_id
		JOIN permissions p ON p.permission_id = rp.permission_id
		WHERE u.admin_id = $1
	`, adminID)
	if err != nil {
		return 0, fmt.Errorf("query permissions: %w", err)
	}
	defer rows.Close()

	var mask auth.Mask
	for rows.Next() {
		var bit int
		if err := rows.Scan(&bit); err != nil {
			return 0, fmt.Errorf("scan bit_index: %w", err)
		}
		mask |= auth.Mask(1) << uint(bit)
	}
	return mask, nil
}

// ============================================================
// Roles
// ============================================================

func (r *AdminRepository) GetRoleByID(ctx context.Context, q db.DBTX, roleID uuid.UUID) (*AdminRole, error) {
	row := q.QueryRow(ctx, `
		SELECT admin_role_id, role_name, role_level, role_type,
		       is_system_role, COALESCE(description, ''),
		       created_at, updated_at
		FROM platform_admin_roles WHERE admin_role_id = $1
	`, roleID)
	var a AdminRole
	err := row.Scan(&a.ID, &a.Name, &a.Level, &a.Type, &a.IsSystemRole, &a.Description, &a.CreatedAt, &a.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrRoleNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("get role: %w", err)
	}
	return &a, nil
}

func (r *AdminRepository) ListRoles(ctx context.Context, q db.DBTX) ([]AdminRole, error) {
	rows, err := q.Query(ctx, `
		SELECT r.admin_role_id, r.role_name, r.role_level, r.role_type,
		       r.is_system_role, COALESCE(r.description, ''),
		       COUNT(rp.permission_id),
		       r.created_at, r.updated_at
		FROM platform_admin_roles r
		LEFT JOIN platform_admin_role_permissions rp ON rp.admin_role_id = r.admin_role_id
		GROUP BY r.admin_role_id, r.role_name, r.role_level, r.role_type,
		         r.is_system_role, r.description, r.created_at, r.updated_at
		ORDER BY r.role_level ASC, r.role_name ASC
	`)
	if err != nil {
		return nil, fmt.Errorf("list roles: %w", err)
	}
	defer rows.Close()

	out := make([]AdminRole, 0, 5)
	for rows.Next() {
		var a AdminRole
		if err := rows.Scan(&a.ID, &a.Name, &a.Level, &a.Type, &a.IsSystemRole,
			&a.Description, &a.PermissionCount, &a.CreatedAt, &a.UpdatedAt); err != nil {
			return nil, fmt.Errorf("scan role: %w", err)
		}
		out = append(out, a)
	}
	return out, nil
}

// ============================================================
// scanAdmin — decrypts phone and full_name
// ============================================================

func (r *AdminRepository) scanAdmin(row interface{ Scan(...any) error }) (*AdminUser, error) {
	var a AdminUser
	var legacyFullName *string
	var fnCipher []byte
	var fnDEK *string
	var fnKeyID *uuid.UUID
	var phoneHash *string
	var phoneCipher []byte
	var phoneDEK *string
	var phoneKeyID *uuid.UUID
	var reportsTo, createdBy *uuid.UUID
	var lockedUntil, lastLogin *time.Time

	err := row.Scan(
		&a.ID, &a.Username, &legacyFullName,
		&fnCipher, &fnDEK, &fnKeyID,
		&phoneHash, &phoneCipher, &phoneDEK, &phoneKeyID,
		&a.RoleID, &a.RoleType, &a.RoleName, &a.RoleLevel,
		&reportsTo, &a.IsActive, &a.FailedLoginAttempts,
		&lockedUntil, &lastLogin, &a.CreatedAt, &a.UpdatedAt, &createdBy,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrAdminNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("scan admin: %w", err)
	}

	if len(fnCipher) > 0 && fnDEK != nil && fnKeyID != nil {
		if plain, decErr := r.crypto.Decrypt(crypto.SealedBytes{
			Ciphertext: fnCipher, WrappedDEK: *fnDEK, KeyID: *fnKeyID,
		}, "full_name"); decErr == nil {
			a.FullName = string(plain)
		} else {
			slog.Warn("decrypt full_name failed", "admin_id", a.ID, "err", decErr)
		}
	} else if legacyFullName != nil {
		a.FullName = *legacyFullName
	}

	if len(phoneCipher) > 0 && phoneDEK != nil && phoneKeyID != nil {
		if plain, decErr := r.crypto.Decrypt(crypto.SealedBytes{
			Ciphertext: phoneCipher, WrappedDEK: *phoneDEK, KeyID: *phoneKeyID,
		}, "phone"); decErr == nil {
			a.Phone = string(plain)
		} else {
			slog.Warn("decrypt phone failed", "admin_id", a.ID, "err", decErr)
		}
	}

	a.ReportsTo = reportsTo
	a.CreatedBy = createdBy
	a.LockedUntil = lockedUntil
	a.LastLogin = lastLogin
	return &a, nil
}
