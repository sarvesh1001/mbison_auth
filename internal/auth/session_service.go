package auth

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/bhavikachhabra/mbison-auth/internal/apperr"
	"github.com/bhavikachhabra/mbison-auth/internal/db"
)

var (
	ErrDeviceNotFound      = apperr.NotFound("DEVICE_NOT_FOUND", "device not found")
	ErrDeviceRevoked       = apperr.Forbidden("DEVICE_REVOKED", "this device has been revoked; contact support")
	ErrDeviceMismatch      = apperr.Unauthorized("DEVICE_MISMATCH", "device does not match session")
	ErrSessionInvalid      = apperr.Unauthorized("SESSION_INVALID", "invalid or expired session")
	ErrSessionRevoked      = apperr.Unauthorized("SESSION_REVOKED", "session has been revoked")
	ErrUserInactive        = apperr.Forbidden("USER_INACTIVE", "user account is inactive or locked")
	ErrNoCompanyMembership = apperr.Forbidden("NO_COMPANY_MEMBERSHIP", "user does not belong to any active company")
	ErrCompanySuspended    = apperr.Forbidden("COMPANY_SUSPENDED", "company account is suspended")
	ErrCompanyClosed       = apperr.Forbidden("COMPANY_CLOSED", "company account is closed")
	ErrSubscriptionExpired = apperr.PaymentRequired("SUBSCRIPTION_EXPIRED", "company subscription has expired; renew to continue")
)

const sessionJTICacheTTL = 15 * time.Second
const maxConcurrentCompanySessions = 2

type jtiCacheEntry struct {
	active   bool
	isAdmin  bool
	deviceID string
	adminID  uuid.UUID
}

type TokenPair struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int    `json:"expires_in"`
}

type CompanyBrief struct {
	CompanyUUID   uuid.UUID `json:"company_uuid"`
	Name          string    `json:"name"`
	Slug          string    `json:"slug"`
	Status        string    `json:"status"`
	RoleName      string    `json:"role_name,omitempty"`
	LocationScope string    `json:"location_scope,omitempty"`
}

type LoginResponse struct {
	RequiresCompanySelection bool           `json:"requires_company_selection,omitempty"`
	SelectionToken           string         `json:"selection_token,omitempty"`
	Companies                []CompanyBrief `json:"companies,omitempty"`
	Tokens                   *TokenPair     `json:"tokens,omitempty"`
	Actor                    *ActorSummary  `json:"actor,omitempty"`
}

type ActorSummary struct {
	ActorType          string     `json:"actor_type"`
	ID                 uuid.UUID  `json:"id"`
	Username           string     `json:"username"`
	RoleName           string     `json:"role_name"`
	CompanyUUID        *uuid.UUID `json:"company_uuid,omitempty"`
	CompanyStatus      string     `json:"company_status,omitempty"`
	PrimaryLocationID  int64      `json:"primary_location_id,omitempty"`
	LocationScope      string     `json:"location_scope,omitempty"`
	MustChangePassword bool       `json:"must_change_password,omitempty"`
	Permissions        []string   `json:"permissions"`
}

type SessionService struct {
	db             *db.Client
	repo           *DeviceRepository
	jwt            *JWTService
	claimsProvider AppClaimsProvider
	log            *slog.Logger
	jtiCache       *ttlCache[uuid.UUID, jtiCacheEntry]
}

func NewSessionService(
	dbClient *db.Client,
	repo *DeviceRepository,
	jwtSvc *JWTService,
	claimsProvider AppClaimsProvider,
	log *slog.Logger,
) *SessionService {
	return &SessionService{
		db:             dbClient,
		repo:           repo,
		jwt:            jwtSvc,
		claimsProvider: claimsProvider,
		log:            log,
		jtiCache:       newTTLCache[uuid.UUID, jtiCacheEntry](sessionJTICacheTTL, hashUUID),
	}
}

func (s *SessionService) evictJTI(jti uuid.UUID) { s.jtiCache.delete(jti) }

func (s *SessionService) evictDeviceJTIs(deviceID string) {
	if deviceID == "" {
		return
	}
	s.jtiCache.deleteIf(func(_ uuid.UUID, v jtiCacheEntry) bool {
		return !v.isAdmin && v.deviceID == deviceID
	})
}

func (s *SessionService) evictAdminJTIs(adminID uuid.UUID) {
	if adminID == uuid.Nil {
		return
	}
	s.jtiCache.deleteIf(func(_ uuid.UUID, v jtiCacheEntry) bool {
		return v.isAdmin && v.adminID == adminID
	})
}

func (s *SessionService) CompleteCompanyUserLogin(
	ctx context.Context,
	userID uuid.UUID,
	companyUUID *uuid.UUID,
	appCode string,
	dev DeviceInfo,
	ip, ua string,
) (*LoginResponse, error) {
	if err := validateDeviceInfo(dev); err != nil {
		return nil, err
	}
	appCode = NormalizeAppCode(appCode)
	if appCode == "" {
		return nil, apperr.Validation("INVALID_APP", "app must be store, hr, or invoice")
	}

	var (
		memberships []*CompanyMembership
		err         error
	)
	if appCode == AppStore {
		memberships, err = s.repo.ListUserMemberships(ctx, s.db.DBTX(), userID)
	} else {
		memberships, err = s.repo.ListBaseMemberships(ctx, s.db.DBTX(), userID)
	}
	if err != nil {
		return nil, apperr.Internal(err)
	}
	if len(memberships) == 0 {
		return nil, ErrNoCompanyMembership
	}

	var chosen *CompanyMembership
	if companyUUID != nil && *companyUUID != uuid.Nil {
		for _, m := range memberships {
			if m.CompanyUUID == *companyUUID {
				chosen = m
				break
			}
		}
		if chosen == nil {
			return nil, ErrNoCompanyMembership
		}
	} else if len(memberships) == 1 {
		chosen = memberships[0]
	} else {
		briefs := make([]CompanyBrief, len(memberships))
		for i, m := range memberships {
			briefs[i] = CompanyBrief{
				CompanyUUID:   m.CompanyUUID,
				Name:          m.CompanyName,
				Slug:          m.CompanySlug,
				Status:        m.CompanyStatus,
				RoleName:      m.RoleName,
				LocationScope: m.LocationScope,
			}
		}
		selTok, err := s.jwt.CreateSelectionToken(userID, appCode, dev)
		if err != nil {
			return nil, apperr.Internal(err)
		}
		return &LoginResponse{
			RequiresCompanySelection: true,
			SelectionToken:           selTok,
			Companies:                briefs,
		}, nil
	}

	resolved, err := s.claimsProvider.ResolveClaims(ctx, appCode, chosen)
	if err != nil {
		return nil, err
	}

	tokens, err := s.issueCompanySession(ctx, chosen, appCode, resolved, dev, ip, ua)
	if err != nil {
		return nil, err
	}

	cu := chosen.CompanyUUID
	return &LoginResponse{
		Tokens: tokens,
		Actor: &ActorSummary{
			ActorType:         SessionTypeCompanyUser,
			ID:                chosen.UserID,
			Username:          chosen.Username,
			RoleName:          resolved.RoleName,
			CompanyUUID:       &cu,
			CompanyStatus:     chosen.CompanyStatus,
			PrimaryLocationID: resolved.PrimaryLocationID,
			LocationScope:     resolved.LocationScope,
			Permissions:       resolved.Permissions,
		},
	}, nil
}

func (s *SessionService) SelectCompany(
	ctx context.Context,
	selectionToken string,
	companyUUID uuid.UUID,
	clientDeviceID string,
	ip, ua string,
) (*LoginResponse, error) {
	claims, err := s.jwt.ValidateSelectionToken(selectionToken)
	if err != nil {
		return nil, apperr.Unauthorized("INVALID_SELECTION_TOKEN", "selection token is invalid or expired")
	}
	if clientDeviceID != "" && clientDeviceID != claims.DeviceID {
		return nil, ErrDeviceMismatch
	}
	userID, _ := uuid.Parse(claims.UserID)
	dev := DeviceInfo{
		DeviceID:   claims.DeviceID,
		Platform:   claims.Platform,
		DeviceName: claims.DeviceName,
		AppVersion: claims.AppVersion,
		OSVersion:  claims.OSVersion,
	}
	return s.CompleteCompanyUserLogin(ctx, userID, &companyUUID, claims.AppCode, dev, ip, ua)
}

func (s *SessionService) CompletePlatformAdminLogin(
	ctx context.Context,
	adminID uuid.UUID,
	deviceID string,
	ip, ua string,
) (*LoginResponse, error) {
	if deviceID == "" {
		deviceID = "web-admin"
	}
	admin, err := s.repo.LoadPlatformAdminAuth(ctx, s.db.DBTX(), adminID)
	if err != nil {
		if errors.Is(err, ErrUserInactive) {
			return nil, err
		}
		return nil, apperr.Internal(err)
	}

	tokens, err := s.issueAdminSession(ctx, admin, deviceID, ip, ua)
	if err != nil {
		return nil, err
	}

	return &LoginResponse{
		Tokens: tokens,
		Actor: &ActorSummary{
			ActorType:   SessionTypePlatformAdmin,
			ID:          admin.AdminID,
			Username:    admin.Username,
			RoleName:    admin.RoleName,
			Permissions: NamesFromMask(admin.Mask),
		},
	}, nil
}

func (s *SessionService) Refresh(ctx context.Context, rawRefreshToken, deviceID, ip, ua string) (*LoginResponse, error) {
	if rawRefreshToken == "" {
		return nil, apperr.Validation("MISSING_REFRESH_TOKEN", "refresh_token is required")
	}
	hash := HashRefreshToken(rawRefreshToken)

	var companyResp *LoginResponse
	var foundCompany bool
	var revokedCompanyJTI *uuid.UUID
	var reusedDeviceID string

	err := s.db.WithTx(ctx, func(tx pgx.Tx) error {
		rec, err := s.repo.GetDeviceSessionByRefreshHashForUpdate(ctx, tx, hash)
		if errors.Is(err, ErrSessionInvalid) {
			return nil
		}
		if err != nil {
			return err
		}
		foundCompany = true

		if rec.RevokedAt != nil {
			_ = s.repo.RevokeAllDeviceSessionsForUserDevice(ctx, tx, rec.UserID, rec.DeviceID)
			reusedDeviceID = rec.DeviceID
			return ErrSessionRevoked
		}
		if time.Now().UTC().After(rec.ExpiresAt) {
			return ErrSessionInvalid
		}
		if deviceID != "" && deviceID != rec.DeviceID {
			return ErrDeviceMismatch
		}

		devActive, err := s.repo.IsCompanyDeviceActive(ctx, tx, rec.DeviceID, rec.CompanyID, rec.UserID)
		if err != nil {
			return err
		}
		if !devActive {
			return ErrDeviceRevoked
		}

		appCode := NormalizeAppCode(rec.AppCode)
		if appCode == "" {
			appCode = AppStore
		}

		var m *CompanyMembership
		if appCode == AppStore {
			m, err = s.repo.LoadCompanyMembershipByID(ctx, tx, rec.UserID, rec.CompanyID)
		} else {
			m, err = s.repo.LoadBaseMembershipByID(ctx, tx, rec.UserID, rec.CompanyID)
		}
		if err != nil {
			return err
		}

		resolved, err := s.claimsProvider.ResolveClaims(ctx, appCode, m)
		if err != nil {
			return err
		}

		if err := s.repo.RevokeDeviceSessionByID(ctx, tx, rec.ID); err != nil {
			return err
		}
		revokedCompanyJTI = rec.JTI

		accessTok, jti, _, err := s.jwt.CreateAccessToken(CreateAccessTokenInput{
			AppCode:           appCode,
			SessionType:       SessionTypeCompanyUser,
			ActorID:           m.UserID,
			Username:          m.Username,
			RoleName:          resolved.RoleName,
			RoleType:          resolved.RoleType,
			CompanyID:         m.CompanyID,
			CompanyUUID:       m.CompanyUUID,
			DeviceID:          rec.DeviceID,
			Mask:              Mask(resolved.Mask),
			PrimaryLocationID: resolved.PrimaryLocationID,
			LocationScope:     resolved.LocationScope,
			IsCompanyOwner:    m.IsOwner,
		})
		if err != nil {
			return err
		}
		newRawRefresh, newRefreshHash, err := GenerateRefreshToken()
		if err != nil {
			return err
		}
		refreshExp := time.Now().UTC().Add(s.jwt.RefreshTTL())
		if _, err := s.repo.CreateDeviceSession(ctx, tx, rec.DeviceID, m.UserID, m.CompanyID, appCode, jti, newRefreshHash, refreshExp, ip, ua); err != nil {
			return err
		}
		_, _ = tx.Exec(ctx, `UPDATE company_devices SET last_seen_at = now() WHERE id = $1`, rec.DeviceID)

		cu := m.CompanyUUID
		companyResp = &LoginResponse{
			Tokens: &TokenPair{
				AccessToken:  accessTok,
				RefreshToken: newRawRefresh,
				TokenType:    "Bearer",
				ExpiresIn:    int(s.jwt.AccessTTL().Seconds()),
			},
			Actor: &ActorSummary{
				ActorType:         SessionTypeCompanyUser,
				ID:                m.UserID,
				Username:          m.Username,
				RoleName:          resolved.RoleName,
				CompanyUUID:       &cu,
				CompanyStatus:     m.CompanyStatus,
				PrimaryLocationID: resolved.PrimaryLocationID,
				LocationScope:     resolved.LocationScope,
				Permissions:       resolved.Permissions,
			},
		}
		return nil
	})
	if reusedDeviceID != "" {
		s.evictDeviceJTIs(reusedDeviceID)
	}
	if err != nil {
		return nil, err
	}
	if revokedCompanyJTI != nil {
		s.evictJTI(*revokedCompanyJTI)
	}
	if foundCompany {
		return companyResp, nil
	}

	// Fallback to platform_admin_sessions.
	var adminResp *LoginResponse
	var revokedAdminJTI uuid.UUID
	var reusedAdminID uuid.UUID
	err = s.db.WithTx(ctx, func(tx pgx.Tx) error {
		rec, err := s.repo.GetAdminSessionByRefreshHashForUpdate(ctx, tx, hash)
		if err != nil {
			return err
		}
		if rec.RevokedAt != nil {
			_ = s.repo.RevokeAllAdminSessions(ctx, tx, rec.AdminID)
			reusedAdminID = rec.AdminID
			return ErrSessionRevoked
		}
		if time.Now().UTC().After(rec.ExpiresAt) {
			return ErrSessionInvalid
		}
		if deviceID != "" && deviceID != rec.DeviceID {
			return ErrDeviceMismatch
		}

		admin, err := s.repo.LoadPlatformAdminAuth(ctx, tx, rec.AdminID)
		if err != nil {
			return err
		}
		if err := s.repo.RevokeAdminSessionByID(ctx, tx, rec.ID); err != nil {
			return err
		}
		revokedAdminJTI = rec.JTI

		accessTok, jti, _, err := s.jwt.CreateAccessToken(CreateAccessTokenInput{
			SessionType: SessionTypePlatformAdmin,
			ActorID:     admin.AdminID,
			Username:    admin.Username,
			RoleName:    admin.RoleName,
			RoleType:    admin.RoleType,
			DeviceID:    rec.DeviceID,
			Mask:        admin.Mask,
		})
		if err != nil {
			return err
		}
		newRawRefresh, newRefreshHash, err := GenerateRefreshToken()
		if err != nil {
			return err
		}
		refreshExp := time.Now().UTC().Add(s.jwt.RefreshTTL())
		if _, err := s.repo.CreateAdminSession(ctx, tx, admin.AdminID, rec.DeviceID, jti, newRefreshHash, refreshExp, ip, ua); err != nil {
			return err
		}

		adminResp = &LoginResponse{
			Tokens: &TokenPair{
				AccessToken:  accessTok,
				RefreshToken: newRawRefresh,
				TokenType:    "Bearer",
				ExpiresIn:    int(s.jwt.AccessTTL().Seconds()),
			},
			Actor: &ActorSummary{
				ActorType:   SessionTypePlatformAdmin,
				ID:          admin.AdminID,
				Username:    admin.Username,
				RoleName:    admin.RoleName,
				Permissions: NamesFromMask(admin.Mask),
			},
		}
		return nil
	})
	if reusedAdminID != uuid.Nil {
		s.evictAdminJTIs(reusedAdminID)
	}
	if err != nil {
		return nil, err
	}
	if revokedAdminJTI != uuid.Nil {
		s.evictJTI(revokedAdminJTI)
	}
	return adminResp, nil
}

func (s *SessionService) Logout(ctx context.Context, actor Actor) error {
	if err := s.repo.RevokeByJTI(ctx, s.db.DBTX(), actor); err != nil {
		return err
	}
	if jti, err := uuid.Parse(actor.JTI); err == nil {
		s.evictJTI(jti)
	}
	return nil
}

func (s *SessionService) IsSessionActive(ctx context.Context, actor Actor) error {
	jti, err := uuid.Parse(actor.JTI)
	if err != nil {
		return ErrSessionInvalid
	}

	if ent, ok := s.jtiCache.get(jti); ok && ent.isAdmin == actor.IsPlatformAdmin() && (ent.isAdmin || ent.deviceID == actor.DeviceID) {
		if !ent.active {
			return ErrSessionRevoked
		}
		return nil
	}

	if actor.IsPlatformAdmin() {
		ok, err := s.repo.IsAdminJTIActive(ctx, s.db.DBTX(), jti)
		if err != nil {
			return err
		}
		s.jtiCache.set(jti, jtiCacheEntry{active: ok, isAdmin: true, adminID: actor.AdminID})
		if !ok {
			return ErrSessionRevoked
		}
		return nil
	}

	ok, err := s.repo.IsCompanyJTIActive(ctx, s.db.DBTX(), jti, actor.DeviceID)
	if err != nil {
		return err
	}
	s.jtiCache.set(jti, jtiCacheEntry{active: ok, isAdmin: false, deviceID: actor.DeviceID})
	if !ok {
		return ErrSessionRevoked
	}
	return nil
}

func (s *SessionService) RevokeDevice(ctx context.Context, deviceID string, adminID uuid.UUID, reason string) error {
	if deviceID == "" {
		return apperr.Validation("MISSING_DEVICE_ID", "device_id is required")
	}
	err := s.db.WithTx(ctx, func(tx pgx.Tx) error {
		return s.repo.RevokeCompanyDevice(ctx, tx, deviceID, adminID, reason)
	})
	if err == nil {
		s.evictDeviceJTIs(deviceID)
	}
	return err
}

func (s *SessionService) ListCompanyDevices(ctx context.Context, companyID int64) ([]*CompanyDevice, error) {
	return s.repo.ListCompanyDevices(ctx, s.db.DBTX(), companyID)
}

func (s *SessionService) issueCompanySession(
	ctx context.Context,
	m *CompanyMembership,
	appCode string,
	resolved *AppClaimsResponse,
	dev DeviceInfo,
	ip, ua string,
) (*TokenPair, error) {
	var (
		pair           *TokenPair
		evictedDevices []string
		evictedJTIs    []uuid.UUID
	)
	err := s.db.WithTx(ctx, func(tx pgx.Tx) error {
		if err := s.repo.BindCompanyDeviceInTx(ctx, tx, m.CompanyID, m.UserID, dev); err != nil {
			return err
		}

		var err error
		evictedDevices, evictedJTIs, err = s.repo.EnforceMaxUserSessionsInTx(
			ctx, tx, m.UserID, dev.DeviceID, appCode, maxConcurrentCompanySessions,
		)
		if err != nil {
			return err
		}

		accessTok, jti, _, err := s.jwt.CreateAccessToken(CreateAccessTokenInput{
			AppCode:           appCode,
			SessionType:       SessionTypeCompanyUser,
			ActorID:           m.UserID,
			Username:          m.Username,
			RoleName:          resolved.RoleName,
			RoleType:          resolved.RoleType,
			CompanyID:         m.CompanyID,
			CompanyUUID:       m.CompanyUUID,
			DeviceID:          dev.DeviceID,
			Mask:              Mask(resolved.Mask),
			PrimaryLocationID: resolved.PrimaryLocationID,
			LocationScope:     resolved.LocationScope,
			IsCompanyOwner:    m.IsOwner,
		})
		if err != nil {
			return err
		}
		rawRefresh, refreshHash, err := GenerateRefreshToken()
		if err != nil {
			return err
		}
		refreshExp := time.Now().UTC().Add(s.jwt.RefreshTTL())
		if _, err := s.repo.CreateDeviceSession(ctx, tx, dev.DeviceID, m.UserID, m.CompanyID, appCode, jti, refreshHash, refreshExp, ip, ua); err != nil {
			return err
		}
		_, _ = tx.Exec(ctx, `UPDATE company_users SET last_login = now() WHERE user_id = $1`, m.UserID)

		pair = &TokenPair{
			AccessToken:  accessTok,
			RefreshToken: rawRefresh,
			TokenType:    "Bearer",
			ExpiresIn:    int(s.jwt.AccessTTL().Seconds()),
		}
		return nil
	})
	if err == nil {
		s.evictDeviceJTIs(dev.DeviceID)
		for _, did := range evictedDevices {
			s.evictDeviceJTIs(did)
		}
		for _, jti := range evictedJTIs {
			s.evictJTI(jti)
		}
		if len(evictedDevices) > 0 && s.log != nil {
			s.log.Info("evicted oldest user sessions",
				"user_id", m.UserID, "app_code", appCode, "evicted_devices", len(evictedDevices))
		}
	}
	return pair, err
}

func (s *SessionService) issueAdminSession(
	ctx context.Context,
	admin *PlatformAdminAuth,
	deviceID, ip, ua string,
) (*TokenPair, error) {
	var pair *TokenPair
	err := s.db.WithTx(ctx, func(tx pgx.Tx) error {
		accessTok, jti, _, err := s.jwt.CreateAccessToken(CreateAccessTokenInput{
			SessionType: SessionTypePlatformAdmin,
			ActorID:     admin.AdminID,
			Username:    admin.Username,
			RoleName:    admin.RoleName,
			RoleType:    admin.RoleType,
			DeviceID:    deviceID,
			Mask:        admin.Mask,
		})
		if err != nil {
			return err
		}
		rawRefresh, refreshHash, err := GenerateRefreshToken()
		if err != nil {
			return err
		}
		refreshExp := time.Now().UTC().Add(s.jwt.RefreshTTL())
		if _, err := s.repo.CreateAdminSession(ctx, tx, admin.AdminID, deviceID, jti, refreshHash, refreshExp, ip, ua); err != nil {
			return err
		}
		_, _ = tx.Exec(ctx, `UPDATE platform_admin_users SET last_login = now() WHERE admin_id = $1`, admin.AdminID)

		pair = &TokenPair{
			AccessToken:  accessTok,
			RefreshToken: rawRefresh,
			TokenType:    "Bearer",
			ExpiresIn:    int(s.jwt.AccessTTL().Seconds()),
		}
		return nil
	})
	return pair, err
}

func validateDeviceInfo(dev DeviceInfo) error {
	if dev.DeviceID == "" || len(dev.DeviceID) > 256 {
		return apperr.Validation("INVALID_DEVICE_ID", "device_id is required (max 256 chars)")
	}
	switch dev.Platform {
	case "android", "ios", "web":
		return nil
	default:
		return apperr.Validation("INVALID_PLATFORM", "platform must be android, ios, or web")
	}
}

func checkCompanyAllowLogin(m *CompanyMembership) error {
	now := time.Now().UTC()
	switch m.CompanyStatus {
	case "suspended":
		return ErrCompanySuspended
	case "closed":
		return ErrCompanyClosed
	case "expired":
		return ErrSubscriptionExpired
	case "trial":
		if m.CurrentPeriodEnd != nil && now.After(*m.CurrentPeriodEnd) {
			return ErrSubscriptionExpired
		}
	case "past_due":
		if m.GracePeriodEndsAt != nil && now.After(*m.GracePeriodEndsAt) {
			return ErrSubscriptionExpired
		}
	}
	return nil
}