package auth

import (
	"context"
	"errors"
	"fmt"
	"net"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/bhavikachhabra/mbison-auth/internal/db"
)

type DeviceInfo struct {
	DeviceID   string
	Platform   string // "android" | "ios" | "web"
	DeviceName string
	AppVersion string
	OSVersion  string
}

type CompanyDevice struct {
	ID           string     `json:"id"`
	CompanyID    int64      `json:"company_id"`
	UserID       *uuid.UUID `json:"user_id,omitempty"`
	Platform     string     `json:"platform"`
	DeviceName   *string    `json:"device_name,omitempty"`
	AppVersion   *string    `json:"app_version,omitempty"`
	OSVersion    *string    `json:"os_version,omitempty"`
	BoundAt      time.Time  `json:"bound_at"`
	LastSeenAt   time.Time  `json:"last_seen_at"`
	RevokedAt    *time.Time `json:"revoked_at,omitempty"`
	RevokedBy    *uuid.UUID `json:"revoked_by,omitempty"`
	RevokeReason *string    `json:"revoke_reason,omitempty"`
}

type CompanyMembership struct {
	CompanyID          int64
	CompanyUUID        uuid.UUID
	CompanyName        string
	CompanySlug        string
	CompanyStatus      string
	SubscriptionStatus string
	CurrentPeriodEnd   *time.Time
	GracePeriodEndsAt  *time.Time
	UserID             uuid.UUID
	Username           string
	IsOwner            bool
	RoleID             uuid.UUID
	RoleName           string
	PrimaryLocationID  int64
	LocationScope      string
	Mask               Mask
}

type PlatformAdminAuth struct {
	AdminID  uuid.UUID
	Username string
	RoleID   uuid.UUID
	RoleName string
	RoleType int
	Mask     Mask
}

type DeviceSessionRecord struct {
	ID               uuid.UUID
	DeviceID         string
	UserID           uuid.UUID
	CompanyID        int64
	AppCode          string
	RefreshTokenHash string
	JTI              *uuid.UUID
	IssuedAt         time.Time
	ExpiresAt        time.Time
	RevokedAt        *time.Time
}

type AdminSessionRecord struct {
	ID               uuid.UUID
	AdminID          uuid.UUID
	DeviceID         string
	JTI              uuid.UUID
	RefreshTokenHash string
	IssuedAt         time.Time
	ExpiresAt        time.Time
	RevokedAt        *time.Time
}

type DeviceRepository struct{}

func NewDeviceRepository() *DeviceRepository { return &DeviceRepository{} }

func (r *DeviceRepository) BindCompanyDeviceInTx(
	ctx context.Context,
	tx pgx.Tx,
	companyID int64,
	userID uuid.UUID,
	info DeviceInfo,
) error {
	var (
		existingCompanyID int64
		existingUserID    *uuid.UUID
		revokedAt         *time.Time
	)
	err := tx.QueryRow(ctx, `
		SELECT company_id, user_id, revoked_at
		FROM company_devices
		WHERE id = $1
		FOR UPDATE
	`, info.DeviceID).Scan(&existingCompanyID, &existingUserID, &revokedAt)

	if errors.Is(err, pgx.ErrNoRows) {
		_, err = tx.Exec(ctx, `
			INSERT INTO company_devices (
				id, company_id, user_id, platform, device_name, app_version, os_version
			) VALUES ($1, $2, $3, $4, $5, $6, $7)
		`,
			info.DeviceID, companyID, userID, info.Platform,
			nullIfEmpty(info.DeviceName), nullIfEmpty(info.AppVersion), nullIfEmpty(info.OSVersion),
		)
		if err != nil {
			return fmt.Errorf("insert company_device: %w", err)
		}
		return nil
	}
	if err != nil {
		return fmt.Errorf("lock company_device: %w", err)
	}

	if revokedAt != nil {
		return ErrDeviceRevoked
	}

	// Only revoke prior sessions if the device switched company or user.
	// Same user using Store PWA + HR PWA on the same device keeps both app sessions alive.
	if existingCompanyID != companyID || existingUserID == nil || *existingUserID != userID {
		if _, err := tx.Exec(ctx, `
			UPDATE device_sessions
			SET revoked_at = now()
			WHERE device_id = $1 AND revoked_at IS NULL
		`, info.DeviceID); err != nil {
			return fmt.Errorf("revoke prior device sessions: %w", err)
		}
	}

	_, err = tx.Exec(ctx, `
		UPDATE company_devices SET
			company_id   = $2,
			user_id      = $3,
			platform     = $4,
			device_name  = COALESCE($5, device_name),
			app_version  = COALESCE($6, app_version),
			os_version   = COALESCE($7, os_version),
			last_seen_at = now()
		WHERE id = $1
	`,
		info.DeviceID, companyID, userID, info.Platform,
		nullIfEmpty(info.DeviceName), nullIfEmpty(info.AppVersion), nullIfEmpty(info.OSVersion),
	)
	if err != nil {
		return fmt.Errorf("update company_device: %w", err)
	}
	return nil
}

func (r *DeviceRepository) IsCompanyDeviceActive(ctx context.Context, q db.DBTX, deviceID string, companyID int64, userID uuid.UUID) (bool, error) {
	var ok bool
	err := q.QueryRow(ctx, `
		SELECT EXISTS (
			SELECT 1 FROM company_devices
			WHERE id = $1
			  AND company_id = $2
			  AND user_id = $3
			  AND revoked_at IS NULL
		)
	`, deviceID, companyID, userID).Scan(&ok)
	if err != nil {
		return false, fmt.Errorf("check company_device active: %w", err)
	}
	return ok, nil
}

func (r *DeviceRepository) RevokeCompanyDevice(ctx context.Context, q db.DBTX, deviceID string, adminID uuid.UUID, reason string) error {
	tag, err := q.Exec(ctx, `
		UPDATE company_devices
		SET revoked_at = now(), revoked_by = $2, revoke_reason = $3
		WHERE id = $1 AND revoked_at IS NULL
	`, deviceID, adminID, nullIfEmpty(reason))
	if err != nil {
		return fmt.Errorf("revoke company_device: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return ErrDeviceNotFound
	}
	_, err = q.Exec(ctx, `
		UPDATE device_sessions
		SET revoked_at = now()
		WHERE device_id = $1 AND revoked_at IS NULL
	`, deviceID)
	if err != nil {
		return fmt.Errorf("revoke sessions for device: %w", err)
	}
	return nil
}

func (r *DeviceRepository) ListCompanyDevices(ctx context.Context, q db.DBTX, companyID int64) ([]*CompanyDevice, error) {
	rows, err := q.Query(ctx, `
		SELECT id, company_id, user_id, platform, device_name, app_version, os_version,
		       bound_at, last_seen_at, revoked_at, revoked_by, revoke_reason
		FROM company_devices
		WHERE company_id = $1
		ORDER BY last_seen_at DESC
	`, companyID)
	if err != nil {
		return nil, fmt.Errorf("list company devices: %w", err)
	}
	defer rows.Close()

	out := []*CompanyDevice{}
	for rows.Next() {
		var d CompanyDevice
		if err := rows.Scan(
			&d.ID, &d.CompanyID, &d.UserID, &d.Platform, &d.DeviceName, &d.AppVersion, &d.OSVersion,
			&d.BoundAt, &d.LastSeenAt, &d.RevokedAt, &d.RevokedBy, &d.RevokeReason,
		); err != nil {
			return nil, fmt.Errorf("scan company device: %w", err)
		}
		out = append(out, &d)
	}
	return out, rows.Err()
}

// ListBaseMemberships lists companies a user belongs to (app-agnostic).
// Used for HR / Invoice / multi-app login flows.
func (r *DeviceRepository) ListBaseMemberships(ctx context.Context, q db.DBTX, userID uuid.UUID) ([]*CompanyMembership, error) {
	rows, err := q.Query(ctx, `
		SELECT c.id, c.company_uuid, c.name, c.slug, c.status,
		       COALESCE(c.subscription_status, ''), c.current_period_end, c.grace_period_ends_at,
		       u.user_id, u.username, cm.is_owner
		FROM company_memberships cm
		JOIN company_users u ON u.user_id = cm.user_id
		JOIN companies c ON c.id = cm.company_id
		WHERE cm.user_id = $1
		  AND cm.is_active = true
		  AND u.is_active = true
		  AND c.status <> 'closed'
		ORDER BY cm.joined_at ASC
	`, userID)
	if err != nil {
		return nil, fmt.Errorf("list base memberships: %w", err)
	}
	defer rows.Close()

	out := []*CompanyMembership{}
	for rows.Next() {
		var m CompanyMembership
		if err := rows.Scan(
			&m.CompanyID, &m.CompanyUUID, &m.CompanyName, &m.CompanySlug, &m.CompanyStatus,
			&m.SubscriptionStatus, &m.CurrentPeriodEnd, &m.GracePeriodEndsAt,
			&m.UserID, &m.Username, &m.IsOwner,
		); err != nil {
			return nil, fmt.Errorf("scan base membership: %w", err)
		}
		out = append(out, &m)
	}
	return out, rows.Err()
}

func (r *DeviceRepository) LoadBaseMembershipByID(ctx context.Context, q db.DBTX, userID uuid.UUID, companyID int64) (*CompanyMembership, error) {
	var m CompanyMembership
	err := q.QueryRow(ctx, `
		SELECT c.id, c.company_uuid, c.name, c.slug, c.status,
		       COALESCE(c.subscription_status, ''), c.current_period_end, c.grace_period_ends_at,
		       u.user_id, u.username, cm.is_owner
		FROM company_memberships cm
		JOIN company_users u ON u.user_id = cm.user_id
		JOIN companies c ON c.id = cm.company_id
		WHERE cm.user_id = $1
		  AND cm.company_id = $2
		  AND cm.is_active = true
		  AND u.is_active = true
	`, userID, companyID).Scan(
		&m.CompanyID, &m.CompanyUUID, &m.CompanyName, &m.CompanySlug, &m.CompanyStatus,
		&m.SubscriptionStatus, &m.CurrentPeriodEnd, &m.GracePeriodEndsAt,
		&m.UserID, &m.Username, &m.IsOwner,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNoCompanyMembership
	}
	if err != nil {
		return nil, fmt.Errorf("load base membership by id: %w", err)
	}
	return &m, nil
}

// ListUserMemberships preserves exact Store Manager login memberships & roles.
func (r *DeviceRepository) ListUserMemberships(ctx context.Context, q db.DBTX, userID uuid.UUID) ([]*CompanyMembership, error) {
	rows, err := q.Query(ctx, `
		SELECT c.id, c.company_uuid, c.name, c.slug, c.status,
		       COALESCE(c.subscription_status, ''), c.current_period_end, c.grace_period_ends_at,
		       u.user_id, u.username, cr.role_id, cr.role_name,
		       COALESCE(ce.primary_location_id, 0), ce.location_access_scope,
		       (cr.role_name = 'owner') AS is_owner
		FROM company_employees ce
		JOIN company_users u ON u.user_id = ce.user_id
		JOIN companies c ON c.id = ce.company_id
		JOIN company_roles cr ON cr.role_id = ce.role_id
		WHERE ce.user_id = $1
		  AND ce.is_active = true
		  AND u.is_active = true
		  AND c.status <> 'closed'
		ORDER BY ce.joined_at ASC
	`, userID)
	if err != nil {
		return nil, fmt.Errorf("list user memberships: %w", err)
	}
	defer rows.Close()

	out := []*CompanyMembership{}
	for rows.Next() {
		var m CompanyMembership
		if err := rows.Scan(
			&m.CompanyID, &m.CompanyUUID, &m.CompanyName, &m.CompanySlug, &m.CompanyStatus,
			&m.SubscriptionStatus, &m.CurrentPeriodEnd, &m.GracePeriodEndsAt,
			&m.UserID, &m.Username, &m.RoleID, &m.RoleName,
			&m.PrimaryLocationID, &m.LocationScope, &m.IsOwner,
		); err != nil {
			return nil, fmt.Errorf("scan membership: %w", err)
		}
		out = append(out, &m)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for _, m := range out {
		mask, err := r.LoadCompanyRoleMask(ctx, q, m.RoleID)
		if err != nil {
			return nil, err
		}
		m.Mask = mask
	}
	return out, nil
}

func (r *DeviceRepository) LoadCompanyMembershipByID(ctx context.Context, q db.DBTX, userID uuid.UUID, companyID int64) (*CompanyMembership, error) {
	var m CompanyMembership
	err := q.QueryRow(ctx, `
		SELECT c.id, c.company_uuid, c.name, c.slug, c.status,
		       COALESCE(c.subscription_status, ''), c.current_period_end, c.grace_period_ends_at,
		       u.user_id, u.username, cr.role_id, cr.role_name,
		       COALESCE(ce.primary_location_id, 0), ce.location_access_scope,
		       (cr.role_name = 'owner') AS is_owner
		FROM company_employees ce
		JOIN company_users u ON u.user_id = ce.user_id
		JOIN companies c ON c.id = ce.company_id
		JOIN company_roles cr ON cr.role_id = ce.role_id
		WHERE ce.user_id = $1
		  AND ce.company_id = $2
		  AND ce.is_active = true
		  AND u.is_active = true
	`, userID, companyID).Scan(
		&m.CompanyID, &m.CompanyUUID, &m.CompanyName, &m.CompanySlug, &m.CompanyStatus,
		&m.SubscriptionStatus, &m.CurrentPeriodEnd, &m.GracePeriodEndsAt,
		&m.UserID, &m.Username, &m.RoleID, &m.RoleName,
		&m.PrimaryLocationID, &m.LocationScope, &m.IsOwner,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNoCompanyMembership
	}
	if err != nil {
		return nil, fmt.Errorf("load company membership by id: %w", err)
	}
	mask, err := r.LoadCompanyRoleMask(ctx, q, m.RoleID)
	if err != nil {
		return nil, err
	}
	m.Mask = mask
	return &m, nil
}

func (r *DeviceRepository) LoadCompanyRoleMask(ctx context.Context, q db.DBTX, roleID uuid.UUID) (Mask, error) {
	rows, err := q.Query(ctx, `
		SELECT p.bit_index
		FROM company_role_permissions crp
		JOIN permissions p ON p.permission_id = crp.permission_id
		WHERE crp.role_id = $1
	`, roleID)
	if err != nil {
		return 0, fmt.Errorf("load company role permissions: %w", err)
	}
	defer rows.Close()

	var mask Mask
	for rows.Next() {
		var bit int
		if err := rows.Scan(&bit); err != nil {
			return 0, fmt.Errorf("scan bit_index: %w", err)
		}
		if bit >= 0 && bit < 64 {
			mask |= Mask(1) << uint(bit)
		}
	}
	return mask, rows.Err()
}

func (r *DeviceRepository) LoadPlatformAdminAuth(ctx context.Context, q db.DBTX, adminID uuid.UUID) (*PlatformAdminAuth, error) {
	var a PlatformAdminAuth
	err := q.QueryRow(ctx, `
		SELECT u.admin_id, u.username, r.admin_role_id, r.role_name, u.role_type
		FROM platform_admin_users u
		JOIN platform_admin_roles r ON r.admin_role_id = u.admin_role_id
		WHERE u.admin_id = $1
		  AND u.is_active = true
		  AND (u.locked_until IS NULL OR u.locked_until <= now())
	`, adminID).Scan(&a.AdminID, &a.Username, &a.RoleID, &a.RoleName, &a.RoleType)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrUserInactive
	}
	if err != nil {
		return nil, fmt.Errorf("load platform admin auth: %w", err)
	}

	rows, err := q.Query(ctx, `
		SELECT p.bit_index
		FROM platform_admin_role_permissions rp
		JOIN permissions p ON p.permission_id = rp.permission_id
		WHERE rp.admin_role_id = $1
	`, a.RoleID)
	if err != nil {
		return nil, fmt.Errorf("load admin permissions: %w", err)
	}
	defer rows.Close()

	var mask Mask
	for rows.Next() {
		var bit int
		if err := rows.Scan(&bit); err != nil {
			return nil, fmt.Errorf("scan admin bit_index: %w", err)
		}
		if bit >= 0 && bit < 64 {
			mask |= Mask(1) << uint(bit)
		}
	}
	a.Mask = mask
	return &a, rows.Err()
}

func (r *DeviceRepository) CreateDeviceSession(
	ctx context.Context,
	q db.DBTX,
	deviceID string,
	userID uuid.UUID,
	companyID int64,
	appCode string,
	jti uuid.UUID,
	refreshHash string,
	expiresAt time.Time,
	ip, ua string,
) (uuid.UUID, error) {
	if appCode == "" {
		appCode = AppStore
	}
	var id uuid.UUID
	err := q.QueryRow(ctx, `
		INSERT INTO device_sessions (
			device_id, user_id, company_id, app_code, jti, refresh_token_hash, expires_at, ip_address, user_agent
		) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)
		RETURNING id
	`, deviceID, userID, companyID, appCode, jti, refreshHash, expiresAt, validIPOrNil(ip), nullIfEmpty(ua)).Scan(&id)
	if err != nil {
		return uuid.Nil, fmt.Errorf("insert device_session: %w", err)
	}
	return id, nil
}

func (r *DeviceRepository) CreateAdminSession(
	ctx context.Context,
	q db.DBTX,
	adminID uuid.UUID,
	deviceID string,
	jti uuid.UUID,
	refreshHash string,
	expiresAt time.Time,
	ip, ua string,
) (uuid.UUID, error) {
	var id uuid.UUID
	err := q.QueryRow(ctx, `
		INSERT INTO platform_admin_sessions (
			admin_id, device_id, jti, refresh_token_hash, expires_at, ip_address, user_agent
		) VALUES ($1,$2,$3,$4,$5,$6,$7)
		RETURNING id
	`, adminID, deviceID, jti, refreshHash, expiresAt, validIPOrNil(ip), nullIfEmpty(ua)).Scan(&id)
	if err != nil {
		return uuid.Nil, fmt.Errorf("insert platform_admin_session: %w", err)
	}
	return id, nil
}

func (r *DeviceRepository) GetDeviceSessionByRefreshHashForUpdate(ctx context.Context, tx pgx.Tx, refreshHash string) (*DeviceSessionRecord, error) {
	var rec DeviceSessionRecord
	err := tx.QueryRow(ctx, `
		SELECT id, device_id, user_id, company_id, COALESCE(app_code, 'store'),
		       refresh_token_hash, jti, issued_at, expires_at, revoked_at
		FROM device_sessions
		WHERE refresh_token_hash = $1
		FOR UPDATE
	`, refreshHash).Scan(
		&rec.ID, &rec.DeviceID, &rec.UserID, &rec.CompanyID, &rec.AppCode,
		&rec.RefreshTokenHash, &rec.JTI, &rec.IssuedAt, &rec.ExpiresAt, &rec.RevokedAt,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrSessionInvalid
	}
	if err != nil {
		return nil, fmt.Errorf("lock device_session: %w", err)
	}
	return &rec, nil
}

func (r *DeviceRepository) GetAdminSessionByRefreshHashForUpdate(ctx context.Context, tx pgx.Tx, refreshHash string) (*AdminSessionRecord, error) {
	var rec AdminSessionRecord
	err := tx.QueryRow(ctx, `
		SELECT id, admin_id, device_id, jti, refresh_token_hash, issued_at, expires_at, revoked_at
		FROM platform_admin_sessions
		WHERE refresh_token_hash = $1
		FOR UPDATE
	`, refreshHash).Scan(
		&rec.ID, &rec.AdminID, &rec.DeviceID, &rec.JTI,
		&rec.RefreshTokenHash, &rec.IssuedAt, &rec.ExpiresAt, &rec.RevokedAt,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrSessionInvalid
	}
	if err != nil {
		return nil, fmt.Errorf("lock platform_admin_session: %w", err)
	}
	return &rec, nil
}

func (r *DeviceRepository) RevokeDeviceSessionByID(ctx context.Context, q db.DBTX, sessionID uuid.UUID) error {
	_, err := q.Exec(ctx, `
		UPDATE device_sessions SET revoked_at = now(), last_used_at = now()
		WHERE id = $1 AND revoked_at IS NULL
	`, sessionID)
	return err
}

func (r *DeviceRepository) RevokeAllDeviceSessionsForUserDevice(ctx context.Context, q db.DBTX, userID uuid.UUID, deviceID string) error {
	_, err := q.Exec(ctx, `
		UPDATE device_sessions SET revoked_at = now()
		WHERE user_id = $1 AND device_id = $2 AND revoked_at IS NULL
	`, userID, deviceID)
	return err
}

func (r *DeviceRepository) RevokeAdminSessionByID(ctx context.Context, q db.DBTX, sessionID uuid.UUID) error {
	_, err := q.Exec(ctx, `
		UPDATE platform_admin_sessions SET revoked_at = now(), last_used_at = now()
		WHERE id = $1 AND revoked_at IS NULL
	`, sessionID)
	return err
}

func (r *DeviceRepository) RevokeAllAdminSessions(ctx context.Context, q db.DBTX, adminID uuid.UUID) error {
	_, err := q.Exec(ctx, `
		UPDATE platform_admin_sessions SET revoked_at = now()
		WHERE admin_id = $1 AND revoked_at IS NULL
	`, adminID)
	return err
}

func (r *DeviceRepository) RevokeByJTI(ctx context.Context, q db.DBTX, actor Actor) error {
	jti, err := uuid.Parse(actor.JTI)
	if err != nil {
		return nil
	}
	if actor.IsPlatformAdmin() {
		_, err = q.Exec(ctx, `
			UPDATE platform_admin_sessions SET revoked_at = now()
			WHERE jti = $1 AND revoked_at IS NULL
		`, jti)
		return err
	}
	_, err = q.Exec(ctx, `
		UPDATE device_sessions SET revoked_at = now()
		WHERE jti = $1 AND revoked_at IS NULL
	`, jti)
	return err
}

func (r *DeviceRepository) IsCompanyJTIActive(ctx context.Context, q db.DBTX, jti uuid.UUID, deviceID string) (bool, error) {
	var ok bool
	err := q.QueryRow(ctx, `
		SELECT EXISTS (
			SELECT 1
			FROM device_sessions ds
			JOIN company_devices cd ON cd.id = ds.device_id
			WHERE ds.jti = $1
			  AND ds.device_id = $2
			  AND ds.revoked_at IS NULL
			  AND ds.expires_at > now()
			  AND cd.revoked_at IS NULL
		)
	`, jti, deviceID).Scan(&ok)
	if err != nil {
		return false, fmt.Errorf("check company jti: %w", err)
	}
	return ok, nil
}

func (r *DeviceRepository) IsAdminJTIActive(ctx context.Context, q db.DBTX, jti uuid.UUID) (bool, error) {
	var ok bool
	err := q.QueryRow(ctx, `
		SELECT EXISTS (
			SELECT 1
			FROM platform_admin_sessions pas
			JOIN platform_admin_users u ON u.admin_id = pas.admin_id
			WHERE pas.jti = $1
			  AND pas.revoked_at IS NULL
			  AND pas.expires_at > now()
			  AND u.is_active = true
			  AND (u.locked_until IS NULL OR u.locked_until <= now())
		)
	`, jti).Scan(&ok)
	if err != nil {
		return false, fmt.Errorf("check admin jti: %w", err)
	}
	return ok, nil
}

// EnforceMaxUserSessionsInTx scopes session limits per (user_id, app_code)
// so logging into HR PWA on the same device never revokes Store PWA!
func (r *DeviceRepository) EnforceMaxUserSessionsInTx(
	ctx context.Context,
	tx pgx.Tx,
	userID uuid.UUID,
	currentDeviceID string,
	appCode string,
	maxSessions int,
) (evictedDeviceIDs []string, evictedJTIs []uuid.UUID, err error) {
	if maxSessions <= 0 {
		return nil, nil, nil
	}
	if appCode == "" {
		appCode = AppStore
	}

	if _, err := tx.Exec(ctx, `
		SELECT 1 FROM company_users WHERE user_id = $1 FOR UPDATE
	`, userID); err != nil {
		return nil, nil, fmt.Errorf("lock company_user for session cap: %w", err)
	}

	// Replace only this same device's prior session for THIS app_code.
	if _, err := tx.Exec(ctx, `
		UPDATE device_sessions
		SET revoked_at = now()
		WHERE user_id = $1 AND device_id = $2 AND app_code = $3 AND revoked_at IS NULL
	`, userID, currentDeviceID, appCode); err != nil {
		return nil, nil, fmt.Errorf("revoke same-device prior sessions: %w", err)
	}

	rows, err := tx.Query(ctx, `
		SELECT id, device_id, jti
		FROM device_sessions
		WHERE user_id = $1
		  AND app_code = $2
		  AND device_id <> $3
		  AND revoked_at IS NULL
		  AND expires_at > now()
		ORDER BY COALESCE(last_used_at, issued_at) DESC, issued_at DESC
	`, userID, appCode, currentDeviceID)
	if err != nil {
		return nil, nil, fmt.Errorf("list active user sessions: %w", err)
	}
	defer rows.Close()

	keepSlots := maxSessions - 1
	seen := 0
	var evictIDs []uuid.UUID

	for rows.Next() {
		var (
			id       uuid.UUID
			deviceID string
			jti      *uuid.UUID
		)
		if err := rows.Scan(&id, &deviceID, &jti); err != nil {
			return nil, nil, fmt.Errorf("scan active user session: %w", err)
		}
		seen++
		if seen > keepSlots {
			evictIDs = append(evictIDs, id)
			evictedDeviceIDs = append(evictedDeviceIDs, deviceID)
			if jti != nil && *jti != uuid.Nil {
				evictedJTIs = append(evictedJTIs, *jti)
			}
		}
	}
	if err := rows.Err(); err != nil {
		return nil, nil, err
	}
	rows.Close()

	if len(evictIDs) > 0 {
		if _, err := tx.Exec(ctx, `
			UPDATE device_sessions
			SET revoked_at = now()
			WHERE id = ANY($1::uuid[]) AND revoked_at IS NULL
		`, evictIDs); err != nil {
			return nil, nil, fmt.Errorf("revoke excess user sessions: %w", err)
		}
	}

	return evictedDeviceIDs, evictedJTIs, nil
}

func validIPOrNil(ip string) *string {
	if ip == "" || net.ParseIP(ip) == nil {
		return nil
	}
	return &ip
}

func nullIfEmpty(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}