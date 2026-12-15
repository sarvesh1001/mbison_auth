package identity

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
	"github.com/bhavikachhabra/mbison-auth/internal/audit"
	"github.com/bhavikachhabra/mbison-auth/internal/auth"
	"github.com/bhavikachhabra/mbison-auth/internal/crypto"
	"github.com/bhavikachhabra/mbison-auth/internal/db"
	"github.com/bhavikachhabra/mbison-auth/internal/phone"
)

type Service struct {
	db     *db.Client
	crypto *crypto.Manager
	audit  *audit.Service
	log    *slog.Logger
}

func NewService(dbClient *db.Client, cm *crypto.Manager, auditSvc *audit.Service, log *slog.Logger) *Service {
	return &Service{db: dbClient, crypto: cm, audit: auditSvc, log: log}
}

type CreateCompanyInput struct {
	Name         string  `json:"name"`
	Slug         string  `json:"slug"`
	GSTIN        *string `json:"gstin,omitempty"`
	ContactName  *string `json:"contact_name,omitempty"`
	ContactPhone *string `json:"contact_phone,omitempty"`
	ContactEmail *string `json:"contact_email,omitempty"`
	Owner        struct {
		Username string `json:"username"`
		FullName string `json:"full_name"`
		Phone    string `json:"phone"`
		Password string `json:"password"`
	} `json:"owner"`
}

type CreatedCompany struct {
	CompanyID   int64     `json:"company_id"`
	CompanyUUID uuid.UUID `json:"company_uuid"`
	Name        string    `json:"name"`
	Slug        string    `json:"slug"`
	OwnerUserID uuid.UUID `json:"owner_user_id"`
	ReusedOwner bool      `json:"reused_owner"`
}

// CreateCompany creates an app-agnostic company + owner membership (no Store plan required).
// Used when onboarding HR-only or Proforma-only customers.
func (s *Service) CreateCompany(ctx context.Context, req CreateCompanyInput, actor auth.Actor, ip, ua string) (*CreatedCompany, error) {
	req.Name = strings.TrimSpace(req.Name)
	req.Slug = strings.ToLower(strings.TrimSpace(req.Slug))
	if len(req.Name) < 2 || len(req.Slug) < 2 {
		return nil, apperr.Validation("INVALID_INPUT", "name and slug must be at least 2 characters")
	}
	if !phone.IsValidIndiaMobile(req.Owner.Phone) {
		return nil, apperr.Validation("INVALID_OWNER_PHONE", "owner phone must be valid +91 mobile")
	}
	if req.Owner.Password == "" {
		return nil, apperr.Validation("MISSING_PASSWORD", "owner password is required")
	}
	passHash, err := auth.HashPassword(req.Owner.Password)
	if err != nil {
		return nil, err
	}

	var out *CreatedCompany
	err = s.db.WithTx(ctx, func(tx pgx.Tx) error {
		var (
			companyID   int64
			companyUUID uuid.UUID
		)
		createdBy := actor.AdminID.String()
		err := tx.QueryRow(ctx, `
			INSERT INTO companies (name, slug, gstin, status, plan, contact_name, contact_phone, contact_email, created_by)
			VALUES ($1, $2, $3, 'active', NULL, $4, $5, $6, $7)
			RETURNING id, company_uuid
		`, req.Name, req.Slug, req.GSTIN, req.ContactName, req.ContactPhone, req.ContactEmail, &createdBy).
			Scan(&companyID, &companyUUID)
		if err != nil {
			var pgErr *pgconn.PgError
			if errors.As(err, &pgErr) && pgErr.Code == "23505" {
				return apperr.Conflict("DUPLICATE_COMPANY", "company name or slug already exists")
			}
			return fmt.Errorf("insert company: %w", err)
		}

		_, _ = tx.Exec(ctx, `
			INSERT INTO company_settings (company_id, timezone, currency, locale, fy_start_month)
			VALUES ($1, 'Asia/Kolkata', 'INR', 'en', 4) ON CONFLICT DO NOTHING
		`, companyID)

		userID, reused, err := s.ensureUserInTx(ctx, tx, EnsureUserInput{
			CompanyID: companyID,
			Username:  req.Owner.Username,
			FullName:  req.Owner.FullName,
			Phone:     req.Owner.Phone,
			Password:  &passHash,
			IsOwner:   true,
			IsHashed:  true,
		})
		if err != nil {
			return err
		}

		_ = s.audit.Log(ctx, tx, audit.Entry{
			Action:     "identity.company_create",
			EntityType: "company",
			EntityID:   companyUUID.String(),
			CompanyID:  &companyID,
			Actor:      actor,
			IPAddress:  ip,
			UserAgent:  ua,
		})

		out = &CreatedCompany{
			CompanyID:   companyID,
			CompanyUUID: companyUUID,
			Name:        req.Name,
			Slug:        req.Slug,
			OwnerUserID: userID,
			ReusedOwner: reused,
		}
		return nil
	})
	return out, err
}

type EnsureUserInput struct {
	CompanyID int64   `json:"company_id"`
	Username  string  `json:"username"`
	FullName  string  `json:"full_name"`
	Phone     string  `json:"phone"`
	Password  *string `json:"password,omitempty"`
	IsOwner   bool    `json:"is_owner"`
	IsHashed  bool    `json:"-"`
}

type EnsureUserResult struct {
	UserID uuid.UUID `json:"user_id"`
	Reused bool      `json:"reused"`
}

// EnsureCompanyUser is called internally by HR / Invoice when creating an employee/staff login.
func (s *Service) EnsureCompanyUser(ctx context.Context, in EnsureUserInput) (*EnsureUserResult, error) {
	if in.CompanyID <= 0 || !phone.IsValidIndiaMobile(in.Phone) {
		return nil, apperr.Validation("INVALID_INPUT", "valid company_id and +91 phone are required")
	}
	var out *EnsureUserResult
	err := s.db.WithTx(ctx, func(tx pgx.Tx) error {
		uid, reused, err := s.ensureUserInTx(ctx, tx, in)
		if err != nil {
			return err
		}
		out = &EnsureUserResult{UserID: uid, Reused: reused}
		return nil
	})
	return out, err
}

func (s *Service) ensureUserInTx(ctx context.Context, tx pgx.Tx, in EnsureUserInput) (uuid.UUID, bool, error) {
	phoneHash := s.crypto.Hash([]byte(in.Phone))

	var existingID uuid.UUID
	err := tx.QueryRow(ctx, `SELECT user_id FROM company_users WHERE phone_hash = $1`, phoneHash).Scan(&existingID)
	reused := false
	if err == nil {
		reused = true
	} else if errors.Is(err, pgx.ErrNoRows) {
		if strings.TrimSpace(in.Username) == "" {
			in.Username = "u_" + strings.TrimPrefix(in.Phone, "+")
		}
		var passHash *string
		if in.Password != nil && *in.Password != "" {
			if in.IsHashed {
				passHash = in.Password
			} else {
				h, err := auth.HashPassword(*in.Password)
				if err != nil {
					return uuid.Nil, false, err
				}
				passHash = &h
			}
		}
		nameSealed, err := s.crypto.Encrypt([]byte(in.FullName), "full_name")
		if err != nil {
			return uuid.Nil, false, apperr.Internal(err)
		}
		phoneSealed, err := s.crypto.Encrypt([]byte(in.Phone), "phone")
		if err != nil {
			return uuid.Nil, false, apperr.Internal(err)
		}
		err = tx.QueryRow(ctx, `
			INSERT INTO company_users (
				username, full_name,
				full_name_encrypted, full_name_encrypted_dek, full_name_key_id,
				phone_hash, phone_encrypted, phone_encrypted_dek, phone_key_id,
				password_hash, password_updated_at
			) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10, CASE WHEN $10::text IS NOT NULL THEN now() ELSE NULL END)
			RETURNING user_id
		`, in.Username, in.FullName,
			nameSealed.Ciphertext, nameSealed.WrappedDEK, nameSealed.KeyID,
			phoneHash, phoneSealed.Ciphertext, phoneSealed.WrappedDEK, phoneSealed.KeyID,
			passHash,
		).Scan(&existingID)
		if err != nil {
			var pgErr *pgconn.PgError
			if errors.As(err, &pgErr) && pgErr.Code == "23505" {
				return uuid.Nil, false, apperr.Conflict("USER_ALREADY_EXISTS", "username or phone already exists")
			}
			return uuid.Nil, false, fmt.Errorf("insert company_user: %w", err)
		}
	} else {
		return uuid.Nil, false, fmt.Errorf("lookup company_user: %w", err)
	}

	_, err = tx.Exec(ctx, `
		INSERT INTO company_memberships (company_id, user_id, is_owner, is_active)
		VALUES ($1, $2, $3, true)
		ON CONFLICT (company_id, user_id) DO UPDATE
			SET is_owner = company_memberships.is_owner OR EXCLUDED.is_owner,
			    is_active = true,
			    updated_at = now()
	`, in.CompanyID, existingID, in.IsOwner)
	if err != nil {
		return uuid.Nil, false, fmt.Errorf("upsert company_membership: %w", err)
	}
	return existingID, reused, nil
}

type AuthCompanyRow struct {
	CompanyID     int64     `json:"company_id"`
	CompanyUUID   uuid.UUID `json:"company_uuid"`
	Name          string    `json:"name"`
	Slug          string    `json:"slug"`
	Status        string    `json:"status"`
	Plan          *string   `json:"plan,omitempty"`
	OwnerUserID   *uuid.UUID `json:"owner_user_id,omitempty"`
	OwnerUsername *string   `json:"owner_username,omitempty"`
	CreatedAt     string    `json:"created_at"`
}

func (s *Service) ListCompanies(ctx context.Context, search string, limit, offset int) ([]AuthCompanyRow, error) {
	if limit <= 0 || limit > 100 {
		limit = 50
	}
	if offset < 0 {
		offset = 0
	}
	where := "c.plan IS NULL"
	args := []any{}
	idx := 1
	if q := strings.TrimSpace(search); q != "" {
		where = fmt.Sprintf("(c.name ILIKE $%d OR c.slug ILIKE $%d)", idx, idx)
		args = append(args, "%"+q+"%")
		idx++
	}
	args = append(args, limit, offset)
	rows, err := s.db.ReadDBTX().Query(ctx, fmt.Sprintf(`
		SELECT c.id, c.company_uuid, c.name, c.slug, c.status, c.plan,
		       m.user_id, u.username, to_char(c.created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"')
		FROM companies c
		LEFT JOIN LATERAL (
			SELECT user_id FROM company_memberships
			WHERE company_id = c.id AND is_owner = true AND is_active = true
			ORDER BY created_at ASC LIMIT 1
		) m ON true
		LEFT JOIN company_users u ON u.user_id = m.user_id
		WHERE %s
		ORDER BY c.id DESC
		LIMIT $%d OFFSET $%d
	`, where, idx, idx+1), args...)
	if err != nil {
		return nil, apperr.Internal(err)
	}
	defer rows.Close()
	out := []AuthCompanyRow{}
	for rows.Next() {
		var r AuthCompanyRow
		if err := rows.Scan(&r.CompanyID, &r.CompanyUUID, &r.Name, &r.Slug, &r.Status, &r.Plan, &r.OwnerUserID, &r.OwnerUsername, &r.CreatedAt); err != nil {
			return nil, apperr.Internal(err)
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

type CompanyUserSummary struct {
	UserID    uuid.UUID  `json:"user_id"`
	Username  string     `json:"username"`
	FullName  string     `json:"full_name"`
	Phone     string     `json:"phone"`
	IsOwner   bool       `json:"is_owner"`
	IsActive  bool       `json:"is_active"`
	LastLogin *time.Time `json:"last_login,omitempty"`
	CreatedAt time.Time  `json:"created_at"`
}

type UpdateCompanyUserInput struct {
	Username *string `json:"username,omitempty"`
	FullName *string `json:"full_name,omitempty"`
	Phone    *string `json:"phone,omitempty"`
}

type ResetOwnerPasswordInput struct {
	NewPassword        string `json:"new_password"`
	MustChangePassword *bool  `json:"must_change_password,omitempty"`
}

func (s *Service) ListCompanyUsers(ctx context.Context, companyUUID uuid.UUID) ([]CompanyUserSummary, error) {
	var companyID int64
	err := s.db.ReadDBTX().QueryRow(ctx, `SELECT id FROM companies WHERE company_uuid = $1`, companyUUID).Scan(&companyID)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, apperr.NotFound("COMPANY_NOT_FOUND", "company not found")
	}
	if err != nil {
		return nil, apperr.Internal(err)
	}

	rows, err := s.db.ReadDBTX().Query(ctx, `
		SELECT cu.user_id, cu.username, cu.full_name,
		       cu.full_name_encrypted, cu.full_name_encrypted_dek, cu.full_name_key_id,
		       cu.phone_encrypted, cu.phone_encrypted_dek, cu.phone_key_id,
		       m.is_owner, m.is_active, cu.last_login, m.created_at
		FROM company_memberships m
		JOIN company_users cu ON cu.user_id = m.user_id
		WHERE m.company_id = $1
		ORDER BY m.is_owner DESC, m.created_at ASC
	`, companyID)
	if err != nil {
		return nil, apperr.Internal(err)
	}
	defer rows.Close()

	out := []CompanyUserSummary{}
	for rows.Next() {
		var u CompanyUserSummary
		var legacyName string
		var fnCipher, phoneCipher []byte
		var fnDEK, phoneDEK *string
		var fnKeyID, phoneKeyID *uuid.UUID

		if err := rows.Scan(
			&u.UserID, &u.Username, &legacyName,
			&fnCipher, &fnDEK, &fnKeyID,
			&phoneCipher, &phoneDEK, &phoneKeyID,
			&u.IsOwner, &u.IsActive, &u.LastLogin, &u.CreatedAt,
		); err != nil {
			return nil, apperr.Internal(err)
		}

		u.FullName = legacyName
		if len(fnCipher) > 0 && fnDEK != nil && fnKeyID != nil {
			if plain, decErr := s.crypto.Decrypt(crypto.SealedBytes{
				Ciphertext: fnCipher, WrappedDEK: *fnDEK, KeyID: *fnKeyID,
			}, "full_name"); decErr == nil {
				u.FullName = string(plain)
			}
		}
		if len(phoneCipher) > 0 && phoneDEK != nil && phoneKeyID != nil {
			if plain, decErr := s.crypto.Decrypt(crypto.SealedBytes{
				Ciphertext: phoneCipher, WrappedDEK: *phoneDEK, KeyID: *phoneKeyID,
			}, "phone"); decErr == nil {
				u.Phone = string(plain)
			}
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

func (s *Service) UpdateCompanyUser(ctx context.Context, companyUUID, userID uuid.UUID, req UpdateCompanyUserInput, actor auth.Actor, ip, ua string) error {
	if req.Username == nil && req.FullName == nil && req.Phone == nil {
		return apperr.Validation("NO_FIELDS", "at least one field is required")
	}

	var companyID int64
	err := s.db.ReadDBTX().QueryRow(ctx, `SELECT id FROM companies WHERE company_uuid = $1`, companyUUID).Scan(&companyID)
	if errors.Is(err, pgx.ErrNoRows) {
		return apperr.NotFound("COMPANY_NOT_FOUND", "company not found")
	}
	if err != nil {
		return apperr.Internal(err)
	}

	var username *string
	if req.Username != nil {
		u := strings.TrimSpace(*req.Username)
		if len(u) < 3 || len(u) > 100 {
			return apperr.Validation("INVALID_USERNAME", "username must be 3-100 characters")
		}
		username = &u
	}

	var fullName *string
	var fnCipher []byte
	var fnDEK *string
	var fnKeyID *uuid.UUID
	if req.FullName != nil {
		fn := strings.TrimSpace(*req.FullName)
		if len(fn) < 1 || len(fn) > 255 {
			return apperr.Validation("INVALID_FULL_NAME", "full_name must be 1-255 characters")
		}
		sealed, err := s.crypto.Encrypt([]byte(fn), "full_name")
		if err != nil {
			return apperr.Internal(err)
		}
		fullName = &fn
		fnCipher = sealed.Ciphertext
		fnDEK = &sealed.WrappedDEK
		fnKeyID = &sealed.KeyID
	}

	var phoneHash *string
	var phoneCipher []byte
	var phoneDEK *string
	var phoneKeyID *uuid.UUID
	if req.Phone != nil {
		norm, ok := phone.NormalizeIndiaMobile(strings.TrimSpace(*req.Phone))
		if !ok {
			return apperr.Validation("INVALID_PHONE", "phone must be valid +91 mobile")
		}
		sealed, err := s.crypto.Encrypt([]byte(norm), "phone")
		if err != nil {
			return apperr.Internal(err)
		}
		h := s.crypto.Hash([]byte(norm))
		phoneHash = &h
		phoneCipher = sealed.Ciphertext
		phoneDEK = &sealed.WrappedDEK
		phoneKeyID = &sealed.KeyID
	}

	return s.db.WithTx(ctx, func(tx pgx.Tx) error {
		var exists bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM company_memberships WHERE company_id = $1 AND user_id = $2)`, companyID, userID).Scan(&exists); err != nil {
			return apperr.Internal(err)
		}
		if !exists {
			return apperr.NotFound("USER_NOT_FOUND", "user is not a member of this company")
		}

		_, err := tx.Exec(ctx, `
			UPDATE company_users SET
				username                = COALESCE($2, username),
				full_name               = COALESCE($3, full_name),
				full_name_encrypted     = COALESCE($4, full_name_encrypted),
				full_name_encrypted_dek = COALESCE($5, full_name_encrypted_dek),
				full_name_key_id        = COALESCE($6, full_name_key_id),
				phone_hash              = COALESCE($7, phone_hash),
				phone_encrypted         = COALESCE($8, phone_encrypted),
				phone_encrypted_dek     = COALESCE($9, phone_encrypted_dek),
				phone_key_id            = COALESCE($10, phone_key_id),
				updated_at              = now()
			WHERE user_id = $1
		`, userID, username, fullName, fnCipher, fnDEK, fnKeyID, phoneHash, phoneCipher, phoneDEK, phoneKeyID)
		if err != nil {
			var pgErr *pgconn.PgError
			if errors.As(err, &pgErr) && pgErr.Code == "23505" {
				return apperr.Conflict("DUPLICATE_USER", "username or phone already exists")
			}
			return apperr.Internal(err)
		}

		_ = s.audit.Log(ctx, tx, audit.Entry{
			Action: "identity.user_update", EntityType: "company_user", EntityID: userID.String(),
			CompanyID: &companyID, Actor: actor, IPAddress: ip, UserAgent: ua,
		})
		return nil
	})
}

func (s *Service) ResetOwnerPassword(ctx context.Context, companyUUID uuid.UUID, req ResetOwnerPasswordInput, actor auth.Actor, ip, ua string) (uuid.UUID, error) {
	if err := auth.ValidatePasswordStrength(req.NewPassword); err != nil {
		return uuid.Nil, err
	}
	newHash, err := auth.HashPassword(req.NewPassword)
	if err != nil {
		return uuid.Nil, err
	}
	mustChange := true
	if req.MustChangePassword != nil {
		mustChange = *req.MustChangePassword
	}

	var ownerID uuid.UUID
	err = s.db.WithTx(ctx, func(tx pgx.Tx) error {
		var companyID int64
		err := tx.QueryRow(ctx, `SELECT id FROM companies WHERE company_uuid = $1`, companyUUID).Scan(&companyID)
		if errors.Is(err, pgx.ErrNoRows) {
			return apperr.NotFound("COMPANY_NOT_FOUND", "company not found")
		}
		if err != nil {
			return apperr.Internal(err)
		}

		err = tx.QueryRow(ctx, `
			SELECT user_id FROM company_memberships
			WHERE company_id = $1 AND is_owner = true AND is_active = true
			ORDER BY created_at ASC LIMIT 1
		`, companyID).Scan(&ownerID)
		if errors.Is(err, pgx.ErrNoRows) {
			return apperr.NotFound("OWNER_NOT_FOUND", "company owner not found")
		}
		if err != nil {
			return apperr.Internal(err)
		}

		if _, err := tx.Exec(ctx, `
			UPDATE company_users
			SET password_hash = $2,
			    password_updated_at = now(),
			    must_change_password = $3,
			    failed_login_attempts = 0,
			    locked_until = NULL,
			    updated_at = now()
			WHERE user_id = $1
		`, ownerID, newHash, mustChange); err != nil {
			return apperr.Internal(err)
		}

		_ = s.audit.Log(ctx, tx, audit.Entry{
			Action: "identity.owner_password_reset", EntityType: "company_user", EntityID: ownerID.String(),
			CompanyID: &companyID, Actor: actor, After: audit.JSONOf(map[string]any{"must_change_password": mustChange}),
			IPAddress: ip, UserAgent: ua,
		})
		return nil
	})
	return ownerID, err
}