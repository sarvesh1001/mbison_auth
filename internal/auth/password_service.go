package auth

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/bhavikachhabra/mbison-auth/internal/apperr"
	"github.com/bhavikachhabra/mbison-auth/internal/crypto"
	"github.com/bhavikachhabra/mbison-auth/internal/db"
	"github.com/bhavikachhabra/mbison-auth/internal/phone"
)

const (
	loginMaxFailedAttempts = 5
	loginLockDuration      = 15 * time.Minute
)

var (
	ErrInvalidCredentials = apperr.Unauthorized("INVALID_CREDENTIALS", "invalid username/phone or password")
	ErrAccountLocked      = apperr.TooManyRequests("ACCOUNT_LOCKED", "account temporarily locked due to failed login attempts; try again later")
	ErrPasswordNotSet     = apperr.Forbidden("PASSWORD_NOT_SET", "password is not set for this account; contact administrator")
)

type PasswordService struct {
	db         *db.Client
	deviceRepo *DeviceRepository
	sessionSvc *SessionService
	crypto     *crypto.Manager
	log        *slog.Logger
}

func NewPasswordService(
	dbClient *db.Client,
	deviceRepo *DeviceRepository,
	sessionSvc *SessionService,
	cm *crypto.Manager,
	log *slog.Logger,
) *PasswordService {
	return &PasswordService{
		db: dbClient, deviceRepo: deviceRepo, sessionSvc: sessionSvc, crypto: cm, log: log,
	}
}

type PasswordLoginInput struct {
	Identifier  string
	Password    string
	ActorType   string // "company_user" | "platform_admin"
	AppCode     string // "store" (default) | "hr" | "invoice"
	CompanyUUID *uuid.UUID
	Device      DeviceInfo
	IPAddress   string
	UserAgent   string
}

func (s *PasswordService) Login(ctx context.Context, in PasswordLoginInput) (*LoginResponse, error) {
	identifier := strings.TrimSpace(in.Identifier)
	if identifier == "" || in.Password == "" {
		return nil, apperr.Validation("MISSING_CREDENTIALS", "identifier and password are required")
	}
	if in.ActorType == "" {
		in.ActorType = SessionTypeCompanyUser
	}
	if in.ActorType != SessionTypeCompanyUser && in.ActorType != SessionTypePlatformAdmin {
		return nil, apperr.Validation("INVALID_ACTOR_TYPE", "actor_type must be company_user or platform_admin")
	}

	if in.ActorType == SessionTypeCompanyUser {
		if err := validateDeviceInfo(in.Device); err != nil {
			return nil, err
		}
		return s.loginCompanyUser(ctx, identifier, in)
	}
	return s.loginPlatformAdmin(ctx, identifier, in)
}

func (s *PasswordService) loginCompanyUser(ctx context.Context, identifier string, in PasswordLoginInput) (*LoginResponse, error) {
	var (
		userID       uuid.UUID
		passwordHash *string
		mustChange   bool
		isActive     bool
		failedCount  int
		lockedUntil  *time.Time
		err          error
	)

	if normalized, ok := phone.NormalizeIndiaMobile(identifier); ok {
		phoneHash := s.crypto.Hash([]byte(normalized))
		err = s.db.DBTX().QueryRow(ctx, `
			SELECT user_id, password_hash, must_change_password, is_active, failed_login_attempts, locked_until
			FROM company_users WHERE phone_hash = $1
		`, phoneHash).Scan(&userID, &passwordHash, &mustChange, &isActive, &failedCount, &lockedUntil)
	} else {
		err = s.db.DBTX().QueryRow(ctx, `
			SELECT user_id, password_hash, must_change_password, is_active, failed_login_attempts, locked_until
			FROM company_users WHERE username = $1
		`, identifier).Scan(&userID, &passwordHash, &mustChange, &isActive, &failedCount, &lockedUntil)
	}

	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrInvalidCredentials
	}
	if err != nil {
		return nil, apperr.Internal(err)
	}
	if !isActive {
		return nil, ErrUserInactive
	}
	if lockedUntil != nil && time.Now().UTC().Before(*lockedUntil) {
		return nil, ErrAccountLocked
	}
	if passwordHash == nil || *passwordHash == "" {
		return nil, ErrPasswordNotSet
	}

	ok, err := VerifyPassword(in.Password, *passwordHash)
	if err != nil {
		return nil, apperr.Internal(err)
	}
	if !ok {
		s.recordCompanyLoginFailure(ctx, userID, failedCount)
		return nil, ErrInvalidCredentials
	}

	if _, err := s.db.DBTX().Exec(ctx, `
		UPDATE company_users SET failed_login_attempts = 0, locked_until = NULL WHERE user_id = $1
	`, userID); err != nil {
		return nil, apperr.Internal(err)
	}

	resp, err := s.sessionSvc.CompleteCompanyUserLogin(ctx, userID, in.CompanyUUID, in.AppCode, in.Device, in.IPAddress, in.UserAgent)
	if err != nil {
		return nil, err
	}
	if resp.Actor != nil {
		resp.Actor.MustChangePassword = mustChange
	}
	return resp, nil
}

func (s *PasswordService) loginPlatformAdmin(ctx context.Context, identifier string, in PasswordLoginInput) (*LoginResponse, error) {
	var (
		adminID      uuid.UUID
		passwordHash *string
		mustChange   bool
		isActive     bool
		failedCount  int
		lockedUntil  *time.Time
		err          error
	)

	if normalized, ok := phone.NormalizeIndiaMobile(identifier); ok {
		phoneHash := s.crypto.Hash([]byte(normalized))
		err = s.db.DBTX().QueryRow(ctx, `
			SELECT admin_id, password_hash, must_change_password, is_active, failed_login_attempts, locked_until
			FROM platform_admin_users WHERE phone_hash = $1
		`, phoneHash).Scan(&adminID, &passwordHash, &mustChange, &isActive, &failedCount, &lockedUntil)
	} else {
		err = s.db.DBTX().QueryRow(ctx, `
			SELECT admin_id, password_hash, must_change_password, is_active, failed_login_attempts, locked_until
			FROM platform_admin_users WHERE username = $1
		`, identifier).Scan(&adminID, &passwordHash, &mustChange, &isActive, &failedCount, &lockedUntil)
	}

	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrInvalidCredentials
	}
	if err != nil {
		return nil, apperr.Internal(err)
	}
	if !isActive {
		return nil, ErrUserInactive
	}
	if lockedUntil != nil && time.Now().UTC().Before(*lockedUntil) {
		return nil, ErrAccountLocked
	}
	if passwordHash == nil || *passwordHash == "" {
		return nil, ErrPasswordNotSet
	}

	ok, err := VerifyPassword(in.Password, *passwordHash)
	if err != nil {
		return nil, apperr.Internal(err)
	}
	if !ok {
		s.recordAdminLoginFailure(ctx, adminID, failedCount)
		return nil, ErrInvalidCredentials
	}

	if _, err := s.db.DBTX().Exec(ctx, `
		UPDATE platform_admin_users SET failed_login_attempts = 0, locked_until = NULL WHERE admin_id = $1
	`, adminID); err != nil {
		return nil, apperr.Internal(err)
	}

	devID := in.Device.DeviceID
	if devID == "" {
		devID = "web-admin"
	}
	resp, err := s.sessionSvc.CompletePlatformAdminLogin(ctx, adminID, devID, in.IPAddress, in.UserAgent)
	if err != nil {
		return nil, err
	}
	if resp.Actor != nil {
		resp.Actor.MustChangePassword = mustChange
	}
	return resp, nil
}

func (s *PasswordService) ChangeOwnPassword(ctx context.Context, actor Actor, currentPassword, newPassword string) error {
	if currentPassword == "" || newPassword == "" {
		return apperr.Validation("MISSING_PASSWORD", "current_password and new_password are required")
	}
	if currentPassword == newPassword {
		return apperr.Validation("SAME_PASSWORD", "new_password must differ from current_password")
	}
	newHash, err := HashPassword(newPassword)
	if err != nil {
		return err
	}

	return s.db.WithTx(ctx, func(tx pgx.Tx) error {
		var storedHash *string
		if actor.IsPlatformAdmin() {
			err := tx.QueryRow(ctx, `
				SELECT password_hash FROM platform_admin_users WHERE admin_id = $1 FOR UPDATE
			`, actor.AdminID).Scan(&storedHash)
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrUserInactive
			}
			if err != nil {
				return apperr.Internal(err)
			}
			if storedHash == nil {
				return ErrPasswordNotSet
			}
			ok, err := VerifyPassword(currentPassword, *storedHash)
			if err != nil {
				return apperr.Internal(err)
			}
			if !ok {
				return ErrInvalidCredentials
			}
			_, err = tx.Exec(ctx, `
				UPDATE platform_admin_users
				SET password_hash = $2, password_updated_at = now(), must_change_password = false, updated_at = now()
				WHERE admin_id = $1
			`, actor.AdminID, newHash)
			if err != nil {
				return apperr.Internal(err)
			}
			return nil
		}

		err := tx.QueryRow(ctx, `
			SELECT password_hash FROM company_users WHERE user_id = $1 FOR UPDATE
		`, actor.UserID).Scan(&storedHash)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrUserInactive
		}
		if err != nil {
			return apperr.Internal(err)
		}
		if storedHash == nil {
			return ErrPasswordNotSet
		}
		ok, err := VerifyPassword(currentPassword, *storedHash)
		if err != nil {
			return apperr.Internal(err)
		}
		if !ok {
			return ErrInvalidCredentials
		}
		_, err = tx.Exec(ctx, `
			UPDATE company_users
			SET password_hash = $2, password_updated_at = now(), must_change_password = false, updated_at = now()
			WHERE user_id = $1
		`, actor.UserID, newHash)
		if err != nil {
			return apperr.Internal(err)
		}
		return nil
	})
}

func (s *PasswordService) recordCompanyLoginFailure(ctx context.Context, userID uuid.UUID, prev int) {
	next := prev + 1
	var locked *time.Time
	if next >= loginMaxFailedAttempts {
		t := time.Now().UTC().Add(loginLockDuration)
		locked = &t
	}
	if _, err := s.db.DBTX().Exec(ctx, `
		UPDATE company_users
		SET failed_login_attempts = $2, locked_until = COALESCE($3, locked_until)
		WHERE user_id = $1
	`, userID, next, locked); err != nil && s.log != nil {
		s.log.Warn("failed to record company user login failure", "user_id", userID, "err", err)
	}
}

func (s *PasswordService) recordAdminLoginFailure(ctx context.Context, adminID uuid.UUID, prev int) {
	next := prev + 1
	var locked *time.Time
	if next >= loginMaxFailedAttempts {
		t := time.Now().UTC().Add(loginLockDuration)
		locked = &t
	}
	if _, err := s.db.DBTX().Exec(ctx, `
		UPDATE platform_admin_users
		SET failed_login_attempts = $2, locked_until = COALESCE($3, locked_until)
		WHERE admin_id = $1
	`, adminID, next, locked); err != nil && s.log != nil {
		s.log.Warn("failed to record admin login failure", "admin_id", adminID, "err", err)
	}
}